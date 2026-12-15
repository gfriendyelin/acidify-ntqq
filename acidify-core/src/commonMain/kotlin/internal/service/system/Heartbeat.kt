package org.ntqqrev.acidify.internal.service.system

import org.ntqqrev.acidify.internal.proto.system.SsoHeartBeat
import org.ntqqrev.acidify.internal.proto.system.SsoHeartBeatResp
import org.ntqqrev.acidify.internal.util.pbDecode
import org.ntqqrev.acidify.internal.service.NoInputService
import org.ntqqrev.acidify.internal.service.ServiceContext
import org.ntqqrev.acidify.internal.util.pbEncode

internal object Heartbeat : NoInputService<Long>("trpc.qq_new_tech.status_svc.StatusService.SsoHeartBeat") {
    override fun build(ctx: ServiceContext, payload: Unit): ByteArray =
        SsoHeartBeat(type = 1).pbEncode()

    override fun parse(ctx: ServiceContext, payload: ByteArray): Long =
        payload.pbDecode<SsoHeartBeatResp>().interval
}
