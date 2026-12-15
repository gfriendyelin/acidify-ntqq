package org.ntqqrev.acidify.spi

import kotlinx.coroutines.CoroutineScope
import org.ntqqrev.acidify.logging.Logger
import org.ntqqrev.acidify.model.SsoResponse

/**
 * Minimal transport surface exposed to a [SecurityChannelSignProvider] for relaying
 * out-of-band security channel SSO packets (e.g. `trpc.o3.*`).
 */
public interface SecurityChannelTransport {
    public val uin: Long
    public val guid: ByteArray
    public val isAuthenticated: Boolean
    public val isOnline: Boolean

    public fun createLogger(tag: String): Logger

    public suspend fun sendChannelPacket(
        cmd: String,
        payload: ByteArray,
        authenticated: Boolean,
        timeoutMillis: Long = 10_000L,
    ): SsoResponse
}

/**
 * Optional lifecycle-aware [SignProvider] extension for signing services that require
 * a bidirectional security channel with Tencent servers.
 */
public interface SecurityChannelSignProvider : SignProvider {
    public fun attach(transport: SecurityChannelTransport, scope: CoroutineScope)

    public suspend fun beforeQrLogin() {}

    public suspend fun beforeOnline() {}

    public fun onOnline() {}

    public suspend fun onOffline(kicked: Boolean) {}

    public suspend fun close() {}
}
