package org.ntqqrev.acidify.deepsuki

import io.ktor.client.*
import io.ktor.client.engine.*
import io.ktor.client.plugins.auth.*
import io.ktor.client.plugins.auth.providers.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import org.ntqqrev.acidify.logging.Logger
import org.ntqqrev.acidify.spi.*
import kotlin.time.Duration.Companion.seconds

private const val CMD_TRANS_EMP = "wtlogin.trans_emp"
private const val CMD_ESTABLISH_SHARE_KEY = "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
private const val CMD_SSO_REPORT = "trpc.o3.report.Report.SsoReport"
private const val CMD_SSO_HEARTBEAT = "trpc.qq_new_tech.status_svc.StatusService.SsoHeartBeat"

private val securityKeyEstablishmentCommands = setOf(
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish",
    CMD_ESTABLISH_SHARE_KEY,
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess",
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Access",
)

private val easyLoginCommands = setOf(
    "trpc.login.ecdh.EcdhService.SsoNTLoginEasyLogin",
    "trpc.login.ecdh.EcdhService.SsoNTLoginEasyLoginUnusualDevice",
    "trpc.login.ecdh.EcdhService.SsoNTLoginRefreshTicket",
    "trpc.login.ecdh.EcdhService.SsoNTLoginRefreshA2",
)

// 对齐 DeepSukiQQNT (qqnt/src/sign/whitelist.cpp) 针对 Linux 3.2.36-55173 / Windows 9.9.38 的全量签名白名单
private val deepSukiCommandWhitelist: Set<String> =
    linuxCommandWhitelist +
        macAndWinCommandWhitelist +
        androidSignRequiredCommands +
        setOf(
            "OidbSvcTrpcTcp.0x102a_3",
            "OidbSvcTrpcTcp.0x6d8_1",
            "OidbSvcTrpcTcp.0x7c1_1",
            "OidbSvcTrpcTcp.0x8a0_1",
            "OidbSvcTrpcTcp.0x9082_1",
            "OidbSvcTrpcTcp.0x9082_2",
            "OidbSvcTrpcTcp.0x929b_0",
            "QQAIOMediaSvc.share_trans_check",
            "QQLBSShareSvc.room_operation",
            "trpc.qq_new_tech.status_svc.StatusService.SetStatus",
        )

/**
 * [SecurityChannelSignProvider] implementation backed by a self-hosted DeepSuki-QSign server.
 *
 * Handles standard packet signing (`POST /sign`) and relays the bidirectional `trpc.o3.*`
 * security channel (`/channel/session`, `/channel/complete`, `/channel/poll`, `/channel/close`).
 */
public class DeepSukiSignProvider(
    public val url: String,
    public val token: String = "",
    public val fallbackUin: Long = 0L,
    public val qimei: String = "",
    public val httpProxy: String? = null,
    public val channelPollIntervalSeconds: Long = 15L,
    public val beforeOnlineWaitMillis: Long = 15_000L,
    httpClient: HttpClient? = null,
) : SecurityChannelSignProvider {
    private val ownsHttpClient: Boolean = httpClient == null
    private val jsonModule = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val client: HttpClient = httpClient ?: HttpClient {
        install(ContentNegotiation) {
            json(jsonModule)
        }
        if (token.isNotEmpty()) {
            install(Auth) {
                bearer {
                    loadTokens {
                        BearerTokens(token, null)
                    }
                }
            }
        }
        engine {
            if (!httpProxy.isNullOrEmpty()) {
                proxy = ProxyBuilder.http(Url(httpProxy))
            }
        }
    }

    private val api = DeepSukiQSignApi(url, client)
    private val stateMutex = Mutex()
    private val inFlightCount = MutableStateFlow(0)

    private var transport: SecurityChannelTransport? = null
    private var scope: CoroutineScope? = null
    private var logger: Logger? = null

    private var generation: Long = 0L
    private var channelSupported: Boolean = true
    private var pollJob: Job? = null
    private val activeRequestIds = mutableSetOf<Long>()
    private val deferredAuthenticatedRequests = mutableListOf<QSignChannelRequest>()

    public override fun attach(transport: SecurityChannelTransport, scope: CoroutineScope) {
        this.transport = transport
        this.scope = scope
        this.logger = transport.createLogger("DeepSukiQSign")
    }

    public override suspend fun sign(request: SignRequest): SignResult? {
        if (request.cmd !in deepSukiCommandWhitelist) {
            return null
        }

        // 若前序 SsoKeyExchange 触发了安全通道密钥建立，等待完成后再签 EasyLogin，避免 token=0 抢跑导致 140022015
        if (request.cmd in easyLoginCommands && inFlightCount.value > 0) {
            withTimeoutOrNull(5_000L) {
                inFlightCount.first { it == 0 }
            }
        }

        // 扫码获取/轮询二维码阶段 (wtlogin.trans_emp) 保持与 beforeQrLogin 一致的 uin=0，避免提前使用 fallbackUin 导致 worker 重启串号
        val effectiveUin = if (request.cmd == CMD_TRANS_EMP) {
            0L
        } else {
            request.uin.takeIf { it != 0L }
                ?: transport?.uin?.takeIf { it != 0L }
                ?: fallbackUin
        }

        val resp = api.sign(
            QSignRequestBody(
                cmd = request.cmd,
                seq = request.seq,
                src = request.payload.toHexString(),
                uin = effectiveUin.toString(),
                machineId = request.guid.toHexString(),
                qimei = qimei,
            ),
        )
        val value = resp.value!!
        if (resp.channelRequests.isNotEmpty()) {
            val currentScope = scope
            if (currentScope != null) {
                val gen = stateMutex.withLock { generation }
                currentScope.launch {
                    relayRequests(gen, resp.channelRequests)
                }
            }
        }
        return SignResult(
            sign = value.sign.hexToByteArray(),
            token = value.token.hexToByteArray(),
            extra = value.extra.hexToByteArray(),
        )
    }

    public override suspend fun beforeQrLogin() {
        val t = transport ?: return
        val gen = stateMutex.withLock {
            channelSupported = true
            generation
        }
        syncSession(gen, uin = "0", machineId = t.guid.toHexString())
    }

    public override suspend fun beforeOnline() {
        val t = transport ?: return
        val (gen, deferred) = stateMutex.withLock {
            channelSupported = true
            val pending = deferredAuthenticatedRequests.toList()
            deferredAuthenticatedRequests.clear()
            generation to pending
        }
        if (deferred.isNotEmpty()) {
            logger?.d { "补发暂存的认证后安全通道请求: ${deferred.size} 条" }
            relayRequests(gen, deferred)
        }
        val effectiveUin = t.uin.takeIf { it != 0L } ?: fallbackUin
        syncSession(gen, uin = effectiveUin.toString(), machineId = t.guid.toHexString())

        if (beforeOnlineWaitMillis > 0L) {
            val completed = withTimeoutOrNull(beforeOnlineWaitMillis) {
                inFlightCount.first { it == 0 }
                true
            }
            if (completed != true) {
                logger?.w { "等待安全通道建立超时 (${beforeOnlineWaitMillis}ms)，继续上线注册" }
            }
        }
    }

    public override fun onOnline() {
        val currentScope = scope ?: return
        val t = transport ?: return
        if (channelPollIntervalSeconds <= 0L) return

        currentScope.launch {
            val gen = stateMutex.withLock {
                if (!channelSupported) return@launch
                pollJob?.cancel()
                generation
            }

            // 对齐 DeepSukiQQNT startSsoHeartbeat：上线后立即发一次带签名的 SsoHeartBeat
            currentScope.launch {
                try {
                    if (t.isOnline && t.isAuthenticated) {
                        t.sendChannelPacket(
                            cmd = CMD_SSO_HEARTBEAT,
                            payload = byteArrayOf(0x08, 0x01),
                            authenticated = true,
                        )
                    }
                } catch (_: Exception) {
                }
            }

            val job = currentScope.launch {
                val machineId = t.guid.toHexString()
                var pollFailed = false
                while (isActive) {
                    delay(channelPollIntervalSeconds.seconds)
                    if (!t.isOnline) continue
                    val supported = stateMutex.withLock { channelSupported && generation == gen }
                    if (!supported) break
                    try {
                        val effectiveUin = (t.uin.takeIf { it != 0L } ?: fallbackUin).toString()
                        val batch = api.updateSession(
                            uin = effectiveUin,
                            machineId = machineId,
                            qimei = qimei,
                            waitMs = 0,
                        )
                        if (pollFailed) {
                            logger?.i { "安全通道轮询已恢复" }
                            pollFailed = false
                        }
                        if (!batch.supported) {
                            disableChannel("签名服务不支持 /channel/session")
                            break
                        }
                        if (batch.requests.isNotEmpty()) {
                            relayRequests(gen, batch.requests)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        if (!pollFailed) {
                            logger?.w(e) { "安全通道轮询失败，将继续重试" }
                            pollFailed = true
                        }
                    }
                }
            }
            stateMutex.withLock {
                if (generation == gen) {
                    pollJob = job
                } else {
                    job.cancel()
                }
            }
        }
    }

    public override fun onOffline(kicked: Boolean) {
        val currentScope = scope
        currentScope?.launch {
            stateMutex.withLock {
                generation++
                pollJob?.cancel()
                pollJob = null
                activeRequestIds.clear()
                deferredAuthenticatedRequests.clear()
                inFlightCount.value = 0
            }
            if (kicked) {
                logger?.i { "收到踢下线通知，停止当前安全通道轮询并保留设备签名上下文" }
            }
        }
    }

    public override fun close() {
        pollJob?.cancel()
        pollJob = null
        if (ownsHttpClient) {
            client.close()
        }
    }

    private suspend fun syncSession(gen: Long, uin: String, machineId: String) {
        val supported = stateMutex.withLock { channelSupported && generation == gen }
        if (!supported) return
        try {
            val batch = api.updateSession(
                uin = uin,
                machineId = machineId,
                qimei = qimei,
                waitMs = 100,
            )
            if (!batch.supported) {
                disableChannel("签名服务未提供 /channel/session 接口")
                return
            }
            logger?.d { "安全通道初始化完成 (uin=$uin)，待处理请求: ${batch.requests.size}" }
            if (batch.requests.isNotEmpty()) {
                relayRequests(gen, batch.requests)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger?.w(e) { "安全通道初始化失败，继续登录流程" }
        }
    }

    private suspend fun relayRequests(gen: Long, requests: List<QSignChannelRequest>) {
        val t = transport ?: return
        val currentScope = scope ?: return
        val authenticated = t.isAuthenticated
        val waitForTickets = !authenticated && requests.any {
            it.id > 0L && it.cmd in securityKeyEstablishmentCommands
        }

        val toDispatch = mutableListOf<QSignChannelRequest>()
        stateMutex.withLock {
            if (!channelSupported || generation != gen) return
            for (req in requests) {
                if (req.id <= 0L || req.cmd.isEmpty()) continue
                if (waitForTickets) {
                    if (deferredAuthenticatedRequests.none { it.id == req.id }) {
                        if (deferredAuthenticatedRequests.size < 32) {
                            deferredAuthenticatedRequests.add(req)
                            logger?.d { "安全通道请求等待登录票据: ${req.cmd} (id=${req.id})" }
                        } else {
                            logger?.w { "待认证安全通道请求队列已满，忽略 ${req.cmd}" }
                        }
                    }
                    continue
                }
                if (activeRequestIds.size >= 256) {
                    activeRequestIds.clear()
                }
                if (activeRequestIds.add(req.id)) {
                    inFlightCount.value += 1
                    toDispatch.add(req)
                }
            }
        }

        val machineId = t.guid.toHexString()
        for (req in toDispatch) {
            currentScope.launch {
                try {
                    dispatchSingleRequest(gen, t, machineId, req, authenticated)
                } finally {
                    stateMutex.withLock {
                        if (generation == gen) {
                            activeRequestIds.remove(req.id)
                            inFlightCount.value = (inFlightCount.value - 1).coerceAtLeast(0)
                        }
                    }
                }
            }
        }
    }

    private suspend fun dispatchSingleRequest(
        gen: Long,
        t: SecurityChannelTransport,
        machineId: String,
        req: QSignChannelRequest,
        authenticated: Boolean,
    ) {
        var ok = false
        var label = req.cmd
        var responseHex = ""

        try {
            val ssoResp = t.sendChannelPacket(
                cmd = req.cmd,
                payload = req.data.hexToByteArray(),
                authenticated = authenticated,
            )
            if (ssoResp.retCode == 0) {
                ok = true
                responseHex = ssoResp.response.toHexString()
            } else {
                label = "sso_ret_${ssoResp.retCode}"
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            label = e.message?.take(64)?.ifBlank { "error" } ?: "error"
        }

        if (req.cmd in securityKeyEstablishmentCommands || req.cmd == CMD_SSO_REPORT) {
            val tag = if (req.cmd == CMD_SSO_REPORT) "安全通道上报" else "安全通道密钥建立"
            if (ok) logger?.i { "$tag 响应成功 (${req.cmd})" }
            else logger?.w { "$tag 失败 (${req.cmd}: $label)" }
        }

        val stillValid = stateMutex.withLock { channelSupported && generation == gen }
        if (!stillValid) return

        try {
            val waitMs = if (ok && req.cmd == CMD_ESTABLISH_SHARE_KEY) 100 else 20
            val next = api.complete(
                machineId = machineId,
                requestId = req.id,
                ok = ok,
                cmdOrError = label,
                dataHex = responseHex,
                waitMs = waitMs,
            )
            if (!next.supported) {
                disableChannel("签名服务不支持 /channel/complete")
            } else if (next.requests.isNotEmpty()) {
                relayRequests(gen, next.requests)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger?.w(e) { "回传安全通道响应失败 (id=${req.id}, cmd=${req.cmd})" }
        }
    }

    private suspend fun disableChannel(reason: String) {
        stateMutex.withLock {
            if (!channelSupported) return
            channelSupported = false
            pollJob?.cancel()
            pollJob = null
        }
        logger?.w { reason }
    }
}
