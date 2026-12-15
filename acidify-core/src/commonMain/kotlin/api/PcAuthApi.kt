package org.ntqqrev.acidify.api

import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.http.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import org.ntqqrev.acidify.AcidifyClient
import org.ntqqrev.acidify.exception.WtLoginException
import org.ntqqrev.acidify.internal.json.NTLoginGetFaceRequest
import org.ntqqrev.acidify.internal.json.NTLoginGetFaceResponse
import org.ntqqrev.acidify.internal.service.system.*
import org.ntqqrev.acidify.model.PcAppInfo
import org.ntqqrev.acidify.model.PcSessionStore

/**
 * Primitive authentication steps for PC NTQQ accounts (QR code login and NTLogin ticket renewal).
 *
 * Callers compose these steps explicitly without hidden fallback or retry loops.
 */
public class PcAuthApi internal constructor(
    private val client: AcidifyClient<*>,
) : AuthApi {
    private val pcSession: PcSessionStore
        get() = client.session as PcSessionStore

    private val pcAppInfo: PcAppInfo
        get() = client.appInfo as PcAppInfo

    public suspend fun fetchQrCode(unusualSig: ByteArray? = null): QrCodeSession {
        client.driver.securityChannel?.beforeQrLogin()
        val result = client.callService(
            WtLogin.TransEmp.FetchQRCode,
            WtLogin.TransEmp.FetchQRCode.Req(unusualSig),
            authenticating = true,
        )
        pcSession.qrSig = result.qrSig
        return QrCodeSession(
            url = result.qrCodeUrl,
            png = result.qrCodePng,
            qrSig = result.qrSig,
            qrCodeString = result.qrCodeString,
        )
    }

    public suspend fun queryQrCodeState(
        session: QrCodeSession,
        resolveScannedUin: Boolean = true,
    ): QrCodePollResult {
        val result = client.callService(
            WtLogin.TransEmp.QueryQRCodeState,
            session.qrSig,
            authenticating = true,
        )
        return when (result) {
            is WtLogin.TransEmp.QueryQRCodeState.Result.Confirmed -> QrCodePollResult.Confirmed(
                uin = result.uin,
                tgtgt = result.tgtgt,
                encryptedA1 = result.encryptedA1,
                noPicSig = result.noPicSig,
            )

            is WtLogin.TransEmp.QueryQRCodeState.Result.Other -> {
                val scannedUin = if (resolveScannedUin && result.status == QrCodeStatus.WAITING_FOR_CONFIRMATION) {
                    fetchScannedUin(session.qrCodeString)
                } else {
                    null
                }
                QrCodePollResult.Pending(status = result.status, scannedUin = scannedUin)
            }
        }
    }

    public suspend fun completeQrLogin(
        confirmed: QrCodePollResult.Confirmed,
        unusualSig: ByteArray? = null,
    ): PcSessionStore {
        pcSession.apply {
            uin = confirmed.uin
            tgtgt = confirmed.tgtgt
            encryptedA1 = confirmed.encryptedA1
            noPicSig = confirmed.noPicSig
        }

        if (unusualSig == null) {
            val loginResult = client.callService(WtLogin.PCLogin, authenticating = true)
            withContext(NonCancellable) {
                pcSession.uid = loginResult.uid
                pcSession.updateCredentials(
                    a1 = loginResult.encryptedA1,
                    a2 = loginResult.a2,
                    d2 = loginResult.d2,
                    d2Key = loginResult.d2Key,
                )
                client.emitSessionUpdated()
            }
        } else {
            when (val result = client.callService(NTLogin.UnusualEasyLogin, authenticating = true)) {
                is NTLogin.UnusualEasyLogin.Result.Success -> {
                    withContext(NonCancellable) {
                        pcSession.updateCredentials(
                            a1 = result.tickets.a1,
                            a2 = result.tickets.a2,
                            d2 = result.tickets.d2,
                            d2Key = result.tickets.d2Key,
                        )
                        client.emitSessionUpdated()
                    }
                }

                is NTLogin.UnusualEasyLogin.Result.Failure -> throw WtLoginException(
                    code = result.error.errCode.toInt(),
                    tag = result.error.strTipsTitle,
                    msg = result.error.strTipsContent,
                )
            }
        }
        return pcSession
    }

    /**
     * Renews A2/D2 tickets on the current connection using the stored encrypted A1 via NTLogin EasyLogin.
     */
    public suspend fun renewTickets(): TicketRenewalResult {
        if (pcSession.encryptedA1.isEmpty()) {
            return TicketRenewalResult.Rejected(-1, "MissingA1", "No A1 credential available for renewal")
        }
        // 清理已失效的 A2/D2 票据，防止续期握手期间误用过期 D2Key 加密安全通道包
        pcSession.a2 = ByteArray(0)
        pcSession.d2 = ByteArray(0)
        pcSession.d2Key = ByteArray(16)

        val keyExchange = client.callService(KeyExchange, authenticating = true)
        pcSession.keySig = keyExchange.sessionTicket
        pcSession.exchangeKey = keyExchange.sessionKey
        pcSession.unusualCookies = null

        return when (val result = client.callService(NTLogin.EasyLogin, authenticating = true)) {
            is NTLogin.EasyLogin.Result.Success -> {
                withContext(NonCancellable) {
                    pcSession.updateCredentials(
                        a1 = result.tickets.a1,
                        a2 = result.tickets.a2,
                        d2 = result.tickets.d2,
                        d2Key = result.tickets.d2Key,
                    )
                    client.emitSessionUpdated()
                }
                TicketRenewalResult.Success(pcSession)
            }

            is NTLogin.EasyLogin.Result.UnusualDevice ->
                TicketRenewalResult.UnusualDevice(result.unusualSig)

            is NTLogin.EasyLogin.Result.Failure -> TicketRenewalResult.Rejected(
                code = result.error.errCode.toInt(),
                title = result.error.strTipsTitle,
                message = result.error.strTipsContent,
            )
        }
    }

    /** 扫码登录等用户主动上线：RegisterProxy.SsoInfoSync 按 userTriggered=true 注册。 */
    override suspend fun online() {
        registerOnline(userTriggered = true)
    }

    /**
     * PC 上线注册（对齐 DeepSukiQQNT）。
     * 扫码上线传 true；已保存票据恢复 / 断线重连传 false。
     */
    public suspend fun registerOnline(userTriggered: Boolean) {
        client.driver.securityChannel?.beforeOnline()
        client.callService(PcOnline(userTriggered = userTriggered))
        client.markOnline()
    }

    override suspend fun offline() {
        try {
            client.stopHeartbeat()
            client.callService(Offline, Offline.Req(userTrigger = true))
        } finally {
            withContext(NonCancellable) {
                client.markOffline()
            }
        }
    }

    private suspend fun fetchScannedUin(qrCodeString: String): Long? = try {
        val resp = client.httpClient.post("https://ntlogin.qq.com/qr/getFace") {
            contentType(ContentType.Application.Json)
            setBody(
                NTLoginGetFaceRequest(
                    appId = pcAppInfo.appId,
                    faceUpdateTime = 0,
                    qrSig = qrCodeString,
                ),
            )
        }.body<NTLoginGetFaceResponse>()
        resp.uin.takeIf { resp.retCode == 0 && it > 0L }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        client.logger.w(e) { "Failed to query scanned QR user uin" }
        null
    }
}
