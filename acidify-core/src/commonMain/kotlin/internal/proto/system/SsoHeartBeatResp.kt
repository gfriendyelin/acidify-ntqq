package org.ntqqrev.acidify.internal.proto.system

import kotlinx.serialization.Serializable
import kotlinx.serialization.protobuf.ProtoNumber

/** SsoHeartBeat 响应：field 3 为服务端建议的下一次心跳间隔（秒）。 */
@Serializable
internal class SsoHeartBeatResp(
    @ProtoNumber(3) val interval: Long = 0,
)
