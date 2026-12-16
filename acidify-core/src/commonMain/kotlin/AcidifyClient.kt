package org.ntqqrev.acidify

import io.ktor.client.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.serialization.kotlinx.json.*
import kotlinx.atomicfu.atomic
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlinx.serialization.json.Json
import org.ntqqrev.acidify.api.*
import org.ntqqrev.acidify.event.ProtocolEvent
import org.ntqqrev.acidify.event.internal.ProtocolEventDecoder
import org.ntqqrev.acidify.exception.ServiceException
import org.ntqqrev.acidify.exception.UrlSignException
import org.ntqqrev.acidify.internal.context.*
import org.ntqqrev.acidify.internal.proto.system.KickNT
import org.ntqqrev.acidify.internal.proto.system.SsoSecureInfo
import org.ntqqrev.acidify.internal.service.EncryptType
import org.ntqqrev.acidify.internal.service.RequestType
import org.ntqqrev.acidify.internal.service.Service
import org.ntqqrev.acidify.internal.service.ServiceContext
import org.ntqqrev.acidify.internal.service.system.Alive
import org.ntqqrev.acidify.internal.service.system.Heartbeat
import org.ntqqrev.acidify.internal.service.system.Offline
import org.ntqqrev.acidify.internal.util.pbDecode
import org.ntqqrev.acidify.logging.Logger
import org.ntqqrev.acidify.model.*
import org.ntqqrev.acidify.spi.AndroidSignProvider
import org.ntqqrev.acidify.spi.SecurityChannelTransport
import org.ntqqrev.acidify.spi.SignProvider
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

public typealias PcClient = AcidifyClient<PcAuthApi>
public typealias AndroidClient = AcidifyClient<AndroidAuthApi>

private val criticalSignCommands = setOf(
    "wtlogin.trans_emp",
    "wtlogin.login",
    "MessageSvc.PbSendMsg",
)

private const val CMD_KICK_NT = "trpc.qq_new_tech.status_svc.StatusService.KickNT"

/**
 * Stateless NTQQ protocol client core supporting both PC ([PcAuthApi]) and
 * Android / Harmony ([AndroidAuthApi]) protocols through a unified client surface.
 *
 * Construction performs no network I/O and installs no implicit caches or background timers.
 */
public class AcidifyClient<out A : AuthApi> internal constructor(
    internal val driver: ProtocolDriver,
    authFactory: (AcidifyClient<A>) -> A,
    public val scope: CoroutineScope,
    public val config: ClientConfig = ClientConfig(),
) {
    private val ownsHttpClient: Boolean = config.httpClient == null
    internal val logger: Logger = createLogger("AcidifyClient")

    internal val httpClient: HttpClient = config.httpClient ?: HttpClient {
        install(ContentNegotiation) {
            json(
                Json {
                    ignoreUnknownKeys = true
                    coerceInputValues = true
                },
            )
        }
    }

    public val appInfo: AppInfo
        get() = driver.appInfo

    public val session: SessionStore
        get() = driver.session

    public val capabilities: ProtocolCapabilities
        get() = driver.capabilities

    private val connectionStateMut = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    public val connectionState: StateFlow<ConnectionState> = connectionStateMut.asStateFlow()
    private val manualOffline = atomic(false)

    private val eventsMut = MutableSharedFlow<ProtocolEvent>(
        extraBufferCapacity = config.eventBuffer.extraCapacity,
        onBufferOverflow = config.eventBuffer.onOverflow,
    )
    public val events: SharedFlow<ProtocolEvent> = eventsMut.asSharedFlow()

    internal val pushRouter: PushRouter = PushRouter()

    internal val ticket: TicketContext = TicketContext(this)
    internal val highway: HighwayContext = HighwayContext(this)
    internal val flashTransfer: FlashTransferContext = FlashTransferContext(this)
    internal val infoSync: InfoSyncContext = InfoSyncContext(this)

    @OptIn(UnsafeAcidifyApi::class)
    private val rawPacketsMut = MutableSharedFlow<RawSsoPacket>(
        extraBufferCapacity = config.eventBuffer.extraCapacity,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )

    @UnsafeAcidifyApi
    public val rawPackets: SharedFlow<RawSsoPacket> = rawPacketsMut.asSharedFlow()

    @UnsafeAcidifyApi
    public fun subscribePackets(command: String? = null): Flow<RawSsoPacket> =
        if (command == null) rawPackets else rawPackets.filter { it.command == command }

    @UnsafeAcidifyApi
    public fun subscribePushes(command: String? = null): Flow<RawSsoPacket.Push> =
        rawPackets.filterIsInstance<RawSsoPacket.Push>().let { flow ->
            if (command == null) flow else flow.filter { it.command == command }
        }

    internal val serviceContext: ServiceContext = object : ServiceContext {
        override val driver: ProtocolDriver = this@AcidifyClient.driver
    }

    @OptIn(UnsafeAcidifyApi::class)
    internal val transport: PacketTransport = PacketTransport(
        scope = scope,
        config = config.transport,
        driver = driver,
        logger = createLogger("PacketTransport"),
        onOutgoing = { command, sequence, payload ->
            emitRawPacket { RawSsoPacket.Outgoing(command, sequence, payload) }
        },
        onResponse = { sso ->
            emitRawPacket {
                RawSsoPacket.Response(
                    command = sso.command,
                    sequence = sso.sequence,
                    payload = sso.response,
                    retCode = sso.retCode,
                    extra = sso.extra,
                )
            }
        },
        onPush = { push ->
            if (push.command == CMD_KICK_NT) {
                emitRawPacket {
                    RawSsoPacket.Push(
                        command = push.command,
                        sequence = push.sequence,
                        payload = push.payload,
                        handledInternally = true,
                    )
                }
                handleKickPush(push.payload)
            } else {
                val handledInternally = pushRouter.dispatch(push)
                emitRawPacket {
                    if (handledInternally) {
                        RawSsoPacket.Push(
                            command = push.command,
                            sequence = push.sequence,
                            payload = push.payload,
                            handledInternally = true,
                        )
                    } else {
                        push
                    }
                }
                if (!handledInternally) {
                    val decoded = ProtocolEventDecoder.decode(this, push)
                    for (event in decoded) {
                        eventsMut.emit(event)
                    }
                }
            }
        },
        onDisconnect = { reason, cause, kickInfo, reconnectable ->
            val allowReconnect = reconnectable && !manualOffline.value
            connectionStateMut.value = ConnectionState.Disconnected
            if (kickInfo == null) {
                driver.securityChannel?.onOffline(kicked = false)
            }
            clearSessionContexts()
            eventsMut.emit(ProtocolEvent.Disconnected(reason, cause, kickInfo, allowReconnect))
        },
    )

    init {
        driver.securityChannel?.attach(createSecurityChannelTransport(), scope)
    }

    public val auth: A = authFactory(this)
    public val messages: MessageApi = MessageApi(this)
    public val contacts: ContactApi = ContactApi(this)
    public val groups: GroupApi = GroupApi(this)
    public val files: FileApi = FileApi(this)
    public val sync: SyncApi = SyncApi(this)
    public val media: MediaApi = MediaApi(this)
    public val faces: FaceApi = FaceApi(this)
    public val web: WebApi = WebApi(this)

    public val uin: Long
        get() = session.uin.takeIf { it != 0L } ?: error("Client is not authenticated")

    public val uid: String
        get() = session.uid.takeIf { it.isNotEmpty() } ?: error("Client is not authenticated")

    public fun createLogger(tag: String): Logger =
        Logger(tag, config.minLogLevel, config.logHandler)

    public suspend fun connect() {
        infoSync.registerWith(pushRouter)
        connectionStateMut.value = ConnectionState.Connecting
        try {
            transport.connect()
            connectionStateMut.value = ConnectionState.Connected
        } catch (e: Throwable) {
            connectionStateMut.value = ConnectionState.Disconnected
            throw e
        }
    }

    /**
     * 主动断开连接。
     *
     * @param emitEvent 是否发出 [ProtocolEvent.Disconnected] 事件。用户主动下线保持默认 true；
     * 重连等内部清理流程传 false，避免内部断开被事件消费方当成用户主动下线。
     */
    public suspend fun disconnect(reason: String = "Disconnected by client", emitEvent: Boolean = true) {
        connectionStateMut.value = ConnectionState.Closing
        if (emitEvent) manualOffline.value = true
        stopHeartbeat()
        transport.disconnect(reason = reason, reconnectable = false, emitEvent = emitEvent)
        connectionStateMut.value = ConnectionState.Disconnected
    }

    public suspend fun close() {
        disconnect("Client closed")
        driver.securityChannel?.close()
        if (ownsHttpClient) {
            httpClient.close()
        }
    }

    @UnsafeAcidifyApi
    public suspend fun sendPacket(
        cmd: String,
        payload: ByteArray,
        timeoutMillis: Long = 10_000L,
    ): SsoResponse {
        val sequence = transport.nextSequence()
        val deadline = TimeSource.Monotonic.markNow() + timeoutMillis.milliseconds
        val secureInfo = signPacket(cmd, sequence, payload, deadline)
        return transport.sendPacket(
            command = cmd,
            payload = payload,
            sequence = sequence,
            ssoReservedMsgType = 0,
            timeoutMillis = (deadline - TimeSource.Monotonic.markNow()).inWholeMilliseconds,
            ssoSecureInfo = secureInfo,
        )
    }

    internal suspend fun <T, R> callService(
        service: Service<T, R>,
        payload: T,
        timeoutMillis: Long = 10_000L,
        authenticating: Boolean = false,
    ): R {
        val sequence = transport.nextSequence()
        val body = service.build(serviceContext, payload)
        val deadline = TimeSource.Monotonic.markNow() + timeoutMillis.milliseconds
        val secureInfo = signPacket(service.cmd, sequence, body, deadline)
        val response = transport.sendPacket(
            command = service.cmd,
            payload = body,
            sequence = sequence,
            ssoReservedMsgType = service.ssoReservedMsgTypeOverride ?: driver.defaultSsoReservedMsgType,
            timeoutMillis = (deadline - TimeSource.Monotonic.markNow()).inWholeMilliseconds,
            requestType = service.ssoRequestType,
            encryptType = service.ssoEncryptType,
            ssoSecureInfo = secureInfo,
            authenticating = authenticating,
            disconnectOnTimeout = service === Alive || service === Heartbeat,
        )
        if (response.retCode != 0) {
            throw ServiceException(service.cmd, response.retCode, response.extra ?: "")
        }
        return service.parse(serviceContext, response.response)
    }

    internal suspend fun <R> callService(
        service: Service<Unit, R>,
        timeoutMillis: Long = 10_000L,
        authenticating: Boolean = false,
    ): R = callService(service, Unit, timeoutMillis, authenticating)

    internal suspend fun emitSessionUpdated() {
        eventsMut.emit(ProtocolEvent.SessionUpdated(session))
    }

    internal suspend fun markOnline() {
        manualOffline.value = false
        connectionStateMut.value = ConnectionState.Online(session.uin, session.uid)
        startHeartbeat()
        driver.securityChannel?.onOnline()
    }

    internal suspend fun markOffline() {
        manualOffline.value = true
        stopHeartbeat()
        driver.securityChannel?.onOffline(kicked = false)
        clearSessionContexts()
        if (transport.isConnected) {
            connectionStateMut.value = ConnectionState.Connected
        } else {
            connectionStateMut.value = ConnectionState.Disconnected
        }
    }

    private suspend fun clearSessionContexts() {
        infoSync.cancelAll()
        ticket.clear()
        highway.clear()
    }

    internal suspend fun startHeartbeat() {
        transport.startHeartbeat {
            var intervalSec = DEFAULT_HEARTBEAT_INTERVAL_SEC
            var nextHeartbeat = TimeSource.Monotonic.markNow() + intervalSec.seconds
            while (isActive) {
                var shouldStop = false
                try {
                    callService(Alive)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ServiceException) {
                    shouldStop = onHeartbeatInvalidated(e)
                } catch (e: Exception) {
                    logger.w(e) { "心跳保活发送失败" }
                    if (!transport.isConnected) shouldStop = true
                }
                if (shouldStop) break

                if (nextHeartbeat.hasPassedNow()) {
                    try {
                        val reportedInterval = callService(Heartbeat)
                        if (reportedInterval > 0) {
                            val adapted = reportedInterval.coerceIn(15L, 600L)
                            if (adapted != intervalSec) {
                                intervalSec = adapted
                                logger.i { "服务端心跳间隔调整为 ${intervalSec}s" }
                            }
                        }
                        nextHeartbeat = TimeSource.Monotonic.markNow() + intervalSec.seconds
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: ServiceException) {
                        shouldStop = onHeartbeatInvalidated(e)
                    } catch (e: Exception) {
                        logger.w(e) { "心跳发送失败" }
                        if (!transport.isConnected) shouldStop = true
                    }
                }
                if (shouldStop) break
                delay(10.seconds)
            }
        }
    }

    private suspend fun onHeartbeatInvalidated(e: ServiceException): Boolean {
        val reason = e.extra.ifEmpty { "Heartbeat rejected with code ${e.retCode}" }
        logger.e(e) { "Heartbeat invalidated session: $reason" }
        // 心跳被拒不一定是凭据永久失效（可能是服务端瞬时错误），允许上层按重连策略
        // 重新鉴权；凭据确实失效时重连流程会以 PermanentFailure 终止。
        if (transport.markTerminalDisconnect(reason = reason, cause = e, reconnectable = true)) {
            scope.launch {
                transport.disconnect(reason = reason, cause = e, reconnectable = true)
            }
        }
        return true
    }

    internal suspend fun stopHeartbeat() {
        transport.stopHeartbeat()
    }

    private suspend fun signPacket(
        cmd: String,
        sequence: Int,
        body: ByteArray,
        deadline: TimeSource.Monotonic.ValueTimeMark,
    ): SsoSecureInfo? = try {
        // 签名与发送共享同一超时预算，签名 HTTP 慢不再游离于 timeoutMillis 之外。
        withTimeout(deadline - TimeSource.Monotonic.markNow()) {
            try {
                driver.sign(cmd, sequence, body)?.let {
                    SsoSecureInfo(sign = it.sign, token = it.token, extra = it.extra)
                }
            } catch (e: UrlSignException) {
                if (cmd in criticalSignCommands) throw e
                logger.w { "Failed to sign $cmd: ${e.message}" }
                null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                logger.w(e) { "Unexpected error while signing $cmd" }
                null
            }
        }
    } catch (e: TimeoutCancellationException) {
        currentCoroutineContext().ensureActive()
        throw IOException("Signing timed out for $cmd", e)
    }

    @OptIn(UnsafeAcidifyApi::class)
    private inline fun emitRawPacket(packet: () -> RawSsoPacket) {
        if (rawPacketsMut.subscriptionCount.value > 0) {
            val _ = rawPacketsMut.tryEmit(packet())
        }
    }

    private suspend fun handleKickPush(payload: ByteArray) {
        val kickInfo = try {
            val kick = payload.pbDecode<KickNT>()
            KickInfo(
                uin = kick.uin,
                sameDevice = kick.sameDevice == 1,
                title = kick.title,
                tip = kick.tip,
                appId = kick.appId,
                instanceId = kick.instanceId,
                kickedType = KickedType.from(kick.kickedType),
                securityKickedType = kick.securityKickedType,
            )
        } catch (_: Exception) {
            null
        }
        val reason = if (kickInfo != null) {
            listOf(kickInfo.title, kickInfo.tip)
                .filter { it.isNotEmpty() }
                .joinToString(": ")
                .ifEmpty { "Kicked by server" }
        } else {
            "Kicked by server"
        }
        val diagnostic = if (kickInfo != null) {
            "$reason (uin=${kickInfo.uin}, sameDevice=${kickInfo.sameDevice}, kickedType=${kickInfo.kickedType})"
        } else {
            reason
        }
        logger.w { "Received KickNT: $diagnostic" }
        if (!transport.markTerminalDisconnect(reason = reason, kickInfo = kickInfo, reconnectable = false)) {
            return
        }
        driver.securityChannel?.onOffline(kicked = true)
        scope.launch {
            withContext(NonCancellable) {
                stopHeartbeat()
                if (transport.isConnected) {
                    try {
                        callService(
                            Offline,
                            Offline.Req(userTrigger = false),
                            timeoutMillis = 3_000L,
                        )
                    } catch (e: Exception) {
                        logger.d { "被踢后发送 UnRegister 失败（已忽略）: ${e.message}" }
                    }
                }
                transport.disconnect(
                    reason = reason,
                    kickInfo = kickInfo,
                    reconnectable = false,
                )
            }
        }
    }

    private fun createSecurityChannelTransport(): SecurityChannelTransport =
        object : SecurityChannelTransport {
            override val uin: Long
                get() = session.uin
            override val guid: ByteArray
                get() = session.guid
            override val isAuthenticated: Boolean
                get() = session.a2.isNotEmpty() && session.d2.isNotEmpty()
            override val isOnline: Boolean
                get() = connectionStateMut.value is ConnectionState.Online

            override fun createLogger(tag: String): Logger =
                this@AcidifyClient.createLogger(tag)

            override suspend fun sendChannelPacket(
                cmd: String,
                payload: ByteArray,
                authenticated: Boolean,
                timeoutMillis: Long,
            ): SsoResponse {
                val sequence = transport.nextSequence()
                val deadline = TimeSource.Monotonic.markNow() + timeoutMillis.milliseconds
                val secureInfo = signPacket(cmd, sequence, payload, deadline)
                return transport.sendPacket(
                    command = cmd,
                    payload = payload,
                    sequence = sequence,
                    ssoReservedMsgType = driver.defaultSsoReservedMsgType,
                    timeoutMillis = (deadline - TimeSource.Monotonic.markNow()).inWholeMilliseconds,
                    requestType = if (authenticated) RequestType.D2Auth else RequestType.Simple,
                    encryptType = if (authenticated) EncryptType.WithD2Key else EncryptType.WithEmptyKey,
                    ssoSecureInfo = secureInfo,
                    authenticating = !authenticated,
                )
            }
        }

    public companion object {
        private const val DEFAULT_HEARTBEAT_INTERVAL_SEC: Long = 270L

        public fun pc(
            appInfo: PcAppInfo,
            session: PcSessionStore,
            signProvider: SignProvider,
            scope: CoroutineScope,
            config: ClientConfig = ClientConfig(),
        ): PcClient = AcidifyClient(
            driver = PcProtocolDriver(appInfo, session, signProvider),
            authFactory = ::PcAuthApi,
            scope = scope,
            config = config,
        )

        public fun android(
            appInfo: AndroidAppInfo,
            session: AndroidSessionStore,
            signProvider: AndroidSignProvider,
            scope: CoroutineScope,
            config: ClientConfig = ClientConfig(),
        ): AndroidClient = AcidifyClient(
            driver = AndroidProtocolDriver(appInfo, session, signProvider),
            authFactory = ::AndroidAuthApi,
            scope = scope,
            config = config,
        )
    }
}
