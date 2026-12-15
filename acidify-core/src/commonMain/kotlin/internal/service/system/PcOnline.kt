package org.ntqqrev.acidify.internal.service.system

import org.ntqqrev.acidify.exception.OnlineException
import org.ntqqrev.acidify.internal.proto.system.*
import org.ntqqrev.acidify.internal.service.Service
import org.ntqqrev.acidify.internal.service.ServiceContext
import org.ntqqrev.acidify.internal.util.pbDecode
import org.ntqqrev.acidify.internal.util.pbEncode
import org.ntqqrev.acidify.model.PcAppInfo
import kotlin.random.Random

/**
 * PC online registration via RegisterProxy.SsoInfoSync (DeepSukiQQNT new baseline, syncFlag=1759).
 * The legacy [Online] service remains for compatibility but is no longer used by PcAuthApi.online().
 */
internal class PcOnline(
    private val userTriggered: Boolean,
) : Service<Unit, Unit>("trpc.msg.register_proxy.RegisterProxy.SsoInfoSync") {
    override fun build(ctx: ServiceContext, payload: Unit): ByteArray {
        val reqRandom = Random.nextPositiveInt()
        return SsoInfoSyncReq(
            syncFlag = 1759,
            reqRandom = reqRandom,
            curActiveStatus = 2,
            groupLastMsgTime = 0,
            c2cSyncInfo = SsoInfoSyncReq.C2CSyncInfo(
                c2cMsgCookie = SsoInfoSyncReq.C2CSyncInfo.MsgCookie(c2cLastMsgTime = 0),
                c2cLastMsgTime = 0,
                lastC2CMsgCookie = SsoInfoSyncReq.C2CSyncInfo.MsgCookie(c2cLastMsgTime = 0),
            ),
            normalConfig = SsoInfoSyncReq.NormalConfig(intCfg = emptyMap()),
            registerInfo = RegisterInfo(
                guid = ctx.session.guid.toHexString(),
                kickPc = false,
                currentVersion = ctx.appInfo.currentVersion,
                isFirstRegisterProxyOnline = !userTriggered,
                localeId = 2052,
                // 对齐 DeepSukiQQNT buildSsoInfoSyncRequest：devType=kernel，osVer/brand 置空
                device = DeviceInfo(
                    devName = ctx.session.deviceName,
                    devType = (ctx.appInfo as PcAppInfo).kernel,
                    osVer = "",
                    brand = "",
                    vendorOsName = ctx.appInfo.vendorOs,
                ),
                setMute = 0,
                registerVendorType = 6,
                regType = if (userTriggered) 1 else 0,
                businessInfo = OnlineBusinessInfo(
                    notifySwitch = 1,
                    bindUinNotifySwitch = 1,
                ),
                batteryStatus = 0,
                field12 = 1,
                silenceStatus = RegisterSilenceStatus(),
                scene = 0,
                inBackgroundTime = 0,
                isChatOnFocus = 0,
            ),
            unknown = mapOf(0 to 2),
            appState = SsoInfoSyncReq.CurAppState(
                isDelayRequest = 0,
                appStatus = 0,
                silenceStatus = 0,
            ),
        ).pbEncode()
    }

    override fun parse(ctx: ServiceContext, payload: ByteArray) {
        val message = payload.pbDecode<SsoInfoSyncResp>().registerInfoResponse.message
        if (message != "register success") {
            throw OnlineException(message)
        }
    }
}

private fun Random.nextPositiveInt(): Int {
    while (true) {
        val value = nextInt()
        if (value > 0) return value
    }
}
