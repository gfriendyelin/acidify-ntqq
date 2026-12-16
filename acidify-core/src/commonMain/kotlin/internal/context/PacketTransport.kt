@file:OptIn(UnsafeAcidifyApi::class)

package org.ntqqrev.acidify.internal.context

import io.ktor.network.selector.*
import io.ktor.network.sockets.*
import io.ktor.utils.io.*
import kotlinx.atomicfu.atomic
import kotlinx.coroutines.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.Buffer
import kotlinx.io.IOException
import org.ntqqrev.acidify.TransportConfig
import org.ntqqrev.acidify.UnsafeAcidifyApi
import org.ntqqrev.acidify.internal.proto.system.SsoSecureInfo
import org.ntqqrev.acidify.internal.service.EncryptType
import org.ntqqrev.acidify.internal.service.RequestType
import org.ntqqrev.acidify.internal.util.readUInt32BE
import org.ntqqrev.acidify.logging.Logger
import org.ntqqrev.acidify.model.KickInfo
import org.ntqqrev.acidify.model.RawSsoPacket
import org.ntqqrev.acidify.model.SsoResponse
import kotlin.random.Random
import kotlin.time.Duration.Companion.milliseconds

private const val MAX_SSO_FRAME_SIZE = 16 * 1024 * 1024 // 16MiB

/**
 * Explicit-lifecycle MSF TCP/SSO transport.
 *
 * Construction performs no network I/O. Callers control [connect] and [disconnect] explicitly,
 * and unexpected socket drops are reported via [onDisconnect] rather than reconnecting silently.
 */
internal class PacketTransport(
    private val scope: CoroutineScope,
    private val config: TransportConfig,
    private val driver: ProtocolDriver,
    private val logger: Logger,
    private val onOutgoing: (command: String, sequence: Int, payload: ByteArray) -> Unit,
    private val onResponse: (SsoResponse) -> Unit,
    private val onPush: suspend (RawSsoPacket.Push) -> Unit,
    private val onDisconnect: suspend (
        reason: String,
        cause: Throwable?,
        kickInfo: KickInfo?,
        reconnectable: Boolean,
    ) -> Unit,
) {
    private val lifecycleMutex = Mutex()
    private val sequence = atomic(Random.nextInt(0x10000, 0x20000))
    private val activeSession = atomic<ActiveSession?>(null)

    // Send-time d2Key snapshots so responses encrypted with a pre-rotation key
    // can still be decoded after the session key is hot-swapped. Both keys live
    // in one immutable snapshot so concurrent senders rotate them atomically.
    private val sendKeys = atomic(SendKeySnapshot(last = null, previous = null))

    private class SendKeySnapshot(val last: ByteArray?, val previous: ByteArray?)

    val isConnected: Boolean
        get() = activeSession.value?.isDisconnected == false

    fun nextSequence(): Int = sequence.getAndIncrement()

    suspend fun connect() {
        while (true) {
            val stale = lifecycleMutex.withLock {
                val existing = activeSession.value
                if (existing != null && !existing.isDisconnected) return
                if (existing != null) {
                    existing to activeSession.compareAndSet(existing, null)
                } else {
                    null
                }
            } ?: break
            // Reap the failed session before installing a new one so its teardown
            // cannot race with the new session and leak the selector manager.
            if (stale.second) {
                teardownSession(stale.first, "Reaping failed session", null)
            } else {
                // Another path already owns the teardown; wait for it to finish.
                stale.first.tornDown.await()
            }
        }
        lifecycleMutex.withLock {
            val existing = activeSession.value
            if (existing != null && !existing.isDisconnected) return

            logger.d { "Connecting to ${config.host}:${config.port}" }
            val selectorManager = SelectorManager(scope.coroutineContext)
            val socket = try {
                aSocket(selectorManager).tcp().connect(config.host, config.port) {
                    keepAlive = true
                }
            } catch (e: Throwable) {
                selectorManager.close()
                throw e
            }

            val session = ActiveSession(socket, selectorManager)
            activeSession.value = session
            session.readerJob = scope.launch {
                runReceiveLoop(session)
            }
            logger.d { "Connected to ${config.host}:${config.port}" }
        }
    }

    fun markTerminalDisconnect(
        reason: String,
        cause: Throwable? = null,
        kickInfo: KickInfo? = null,
        reconnectable: Boolean = false,
    ): Boolean {
        val session = activeSession.value ?: return false
        return session.markTerminalDisconnect(
            TerminalDisconnect(
                reason = reason,
                cause = cause,
                kickInfo = kickInfo,
                reconnectable = reconnectable,
            ),
        )
    }

    suspend fun disconnect(
        reason: String = "Disconnected by client",
        cause: Throwable? = null,
        kickInfo: KickInfo? = null,
        reconnectable: Boolean = true,
        emitEvent: Boolean = true,
    ) {
        val session = lifecycleMutex.withLock {
            activeSession.getAndSet(null)
        } ?: return
        teardownSession(
            session = session,
            reason = reason,
            cause = cause,
            kickInfo = kickInfo,
            reconnectable = reconnectable,
            emitEvent = emitEvent,
        )
    }

    suspend fun startHeartbeat(block: suspend CoroutineScope.() -> Unit) {
        val session = activeSession.value ?: throw IOException("Transport is not connected")
        session.startHeartbeat(scope, block)
    }

    suspend fun stopHeartbeat() {
        activeSession.value?.stopHeartbeat()
    }

    suspend fun sendPacket(
        command: String,
        payload: ByteArray,
        sequence: Int = nextSequence(),
        ssoReservedMsgType: Int = driver.defaultSsoReservedMsgType,
        timeoutMillis: Long = 10_000L,
        requestType: RequestType = RequestType.D2Auth,
        encryptType: EncryptType = EncryptType.WithD2Key,
        ssoSecureInfo: SsoSecureInfo? = null,
        authenticating: Boolean = false,
        disconnectOnTimeout: Boolean = false,
    ): SsoResponse {
        val session = activeSession.value ?: throw IOException("Transport is not connected")
        val parameters = packetParameters(authenticating)
        val sendKey = parameters.d2Key
        while (true) {
            val current = sendKeys.value
            val lastKey = current.last
            val rotated = lastKey != null && !lastKey.contentEquals(sendKey)
            val updated = SendKeySnapshot(
                last = sendKey,
                previous = if (rotated) lastKey else current.previous,
            )
            if (sendKeys.compareAndSet(current, updated)) break
        }
        val packet = SsoCodec.encode(
            parameters = parameters,
            request = PacketRequest(
                command = command,
                sequence = sequence,
                payload = payload,
                ssoReservedMsgType = ssoReservedMsgType,
                requestType = requestType,
                encryptType = encryptType,
                ssoSecureInfo = ssoSecureInfo,
            ),
        )
        return try {
            withTimeout(timeoutMillis.milliseconds) {
                session.request(sequence, packet) {
                    logger.v { "[seq=$sequence] -> $command" }
                    onOutgoing(command, sequence, payload)
                }
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            val fatal = when (e) {
                is ClosedByteChannelException,
                is ClosedWriteChannelException,
                is IOException -> true

                is TimeoutCancellationException -> disconnectOnTimeout
                else -> false
            }
            if (fatal) {
                reportTransportFailure(session, "Transport failure while sending $command", e)
            }
            throw e
        }
    }

    private fun packetParameters(authenticating: Boolean): PacketParameters {
        val session = driver.session
        val appInfo = driver.appInfo
        return PacketParameters(
            uin = session.uin,
            uid = session.uid,
            subAppId = appInfo.subAppId,
            currentVersion = appInfo.currentVersion,
            d2 = if (authenticating) ByteArray(0) else session.d2,
            d2Key = if (authenticating) ByteArray(16) else session.d2Key,
            a2 = if (authenticating) ByteArray(0) else session.a2,
            guid = session.guid,
            ntCoreVersion = driver.ntCoreVersion,
        )
    }

    private suspend fun runReceiveLoop(session: ActiveSession) {
        var disconnectReason = "Connection closed"
        var disconnectCause: Throwable? = null
        try {
            while (currentCoroutineContext().isActive) {
                val frame = session.readFrame()
                val sso = decodeFrame(frame)
                logger.v { "[seq=${sso.sequence}] <- ${sso.command} (code=${sso.retCode})" }
                if (session.pending.complete(sso)) {
                    onResponse(sso)
                    continue
                }
                if (session.isTerminating) {
                    continue
                }
                if (session.recentPushSequences.isDuplicate(sso.sequence)) {
                    logger.v { "Ignoring duplicate push [seq=${sso.sequence}] <- ${sso.command}" }
                    continue
                }
                onPush(RawSsoPacket.Push(sso.command, sso.sequence, sso.response))
            }
        } catch (e: CancellationException) {
            disconnectReason = e.message ?: "Connection cancelled"
            disconnectCause = e
        } catch (e: Throwable) {
            disconnectReason = e.message ?: "Receive loop failed"
            disconnectCause = e
        } finally {
            if (activeSession.compareAndSet(session, null)) {
                withContext(NonCancellable) {
                    teardownSession(session, disconnectReason, disconnectCause, fromReader = true)
                }
            }
        }
    }

    private fun decodeFrame(frame: ByteArray): SsoResponse {
        val liveKey = driver.session.d2Key
        try {
            return SsoCodec.decode(frame, liveKey)
        } catch (e: Exception) {
            // A d2Key rotation may leave in-flight responses encrypted with an
            // older key; retry recent send-time keys before failing the loop.
            val snapshot = sendKeys.value
            for (key in listOfNotNull(snapshot.last, snapshot.previous)) {
                if (key.contentEquals(liveKey)) continue
                try {
                    return SsoCodec.decode(frame, key)
                } catch (_: Exception) {
                    // Try the next candidate key.
                }
            }
            throw e
        }
    }

    private suspend fun reportTransportFailure(session: ActiveSession, reason: String, cause: Throwable) {
        if (activeSession.compareAndSet(session, null)) {
            withContext(NonCancellable) {
                teardownSession(session, reason, cause)
            }
        }
    }

    private suspend fun teardownSession(
        session: ActiveSession,
        reason: String,
        cause: Throwable?,
        kickInfo: KickInfo? = null,
        reconnectable: Boolean = true,
        fromReader: Boolean = false,
        emitEvent: Boolean = true,
    ) {
        val terminal = session.terminalDisconnectOrNull()
        val finalReason = terminal?.reason ?: reason
        val finalCause = terminal?.cause ?: cause
        val finalKickInfo = terminal?.kickInfo ?: kickInfo
        val finalReconnectable = terminal?.reconnectable ?: reconnectable

        val error = IOException(finalReason, finalCause)
        try {
            val firstDisconnect = session.abort(error)
            session.stopHeartbeat()
            if (!fromReader) {
                val reader = session.readerJob
                if (reader != null) {
                    if (reader === currentCoroutineContext()[Job]) {
                        reader.cancel()
                    } else {
                        reader.cancelAndJoin()
                    }
                }
            }
            session.pending.failAll(error)
            try {
                withTimeout(5_000L.milliseconds) {
                    session.socket.socketContext.join()
                }
            } catch (_: TimeoutCancellationException) {
                // Best-effort wait for socket teardown.
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Best-effort wait for socket teardown.
            } finally {
                session.selectorManager.close()
            }
            if (firstDisconnect && emitEvent) {
                onDisconnect(finalReason, finalCause, finalKickInfo, finalReconnectable)
            }
        } finally {
            session.tornDown.complete(Unit)
        }
    }

    private data class TerminalDisconnect(
        val reason: String,
        val cause: Throwable?,
        val kickInfo: KickInfo?,
        val reconnectable: Boolean,
    )

    private class ActiveSession(
        val socket: Socket,
        val selectorManager: SelectorManager,
    ) {
        private val input = socket.openReadChannel()
        private val output = socket.openWriteChannel(autoFlush = true)
        private val writeMutex = Mutex()
        private val heartbeatMutex = Mutex()
        private var heartbeatJob: Job? = null
        private val failure = atomic<Throwable?>(null)
        private val terminalDisconnect = atomic<TerminalDisconnect?>(null)

        var readerJob: Job? = null
        val tornDown = CompletableDeferred<Unit>()
        val pending = PendingRequests()
        val recentPushSequences = RecentPushSequenceCache(2048)

        val isDisconnected: Boolean
            get() = failure.value != null

        val isTerminating: Boolean
            get() = terminalDisconnect.value != null

        fun markTerminalDisconnect(info: TerminalDisconnect): Boolean =
            terminalDisconnect.compareAndSet(null, info)

        fun terminalDisconnectOrNull(): TerminalDisconnect? = terminalDisconnect.value

        suspend fun readFrame(): ByteArray {
            val packetLength = input.readByteArray(4).readUInt32BE(0)
            if (packetLength < 4L || packetLength > MAX_SSO_FRAME_SIZE.toLong()) {
                throw IOException("Invalid SSO frame length: $packetLength")
            }
            return input.readByteArray(packetLength.toInt() - 4)
        }

        suspend fun request(sequence: Int, packet: Buffer, onSent: () -> Unit): SsoResponse {
            val response = pending.register(sequence)
            try {
                writeMutex.withLock {
                    failure.value?.let { throw IOException("Connection closed", it) }
                    try {
                        output.writePacket(packet)
                    } catch (e: Throwable) {
                        abort(e)
                        throw e
                    }
                }
                onSent()
                return response.await()
            } finally {
                withContext(NonCancellable) {
                    pending.remove(sequence, response)
                }
            }
        }

        suspend fun startHeartbeat(scope: CoroutineScope, block: suspend CoroutineScope.() -> Unit) {
            heartbeatMutex.withLock {
                failure.value?.let { throw IOException("Connection closed", it) }
                if (heartbeatJob?.isActive == true) return
                heartbeatJob = scope.launch(block = block)
            }
        }

        suspend fun stopHeartbeat() {
            val currentJob = currentCoroutineContext()[Job]
            heartbeatMutex.withLock {
                val job = heartbeatJob
                heartbeatJob = null
                if (job != null) {
                    if (job === currentJob) {
                        job.cancel()
                    } else {
                        job.cancelAndJoin()
                    }
                }
            }
        }

        fun abort(cause: Throwable): Boolean {
            if (!failure.compareAndSet(null, cause)) return false
            try {
                input.cancel(cause)
            } finally {
                try {
                    output.cancel(cause)
                } finally {
                    socket.close()
                }
            }
            return true
        }
    }

    private class PendingRequests {
        private val mutex = Mutex()
        private val requests = mutableMapOf<Int, CompletableDeferred<SsoResponse>>()
        private var failure: Throwable? = null

        suspend fun register(sequence: Int): CompletableDeferred<SsoResponse> = mutex.withLock {
            failure?.let { throw it }
            check(sequence !in requests) { "Duplicate SSO request sequence: $sequence" }
            CompletableDeferred<SsoResponse>().also { requests[sequence] = it }
        }

        suspend fun remove(sequence: Int, response: CompletableDeferred<SsoResponse>) {
            mutex.withLock {
                if (requests[sequence] === response) requests.remove(sequence)
            }
            response.cancel()
        }

        suspend fun complete(response: SsoResponse): Boolean {
            val deferred = mutex.withLock { requests.remove(response.sequence) } ?: return false
            deferred.complete(response)
            return true
        }

        suspend fun failAll(cause: Throwable) {
            val abandoned = mutex.withLock {
                failure = cause
                requests.values.toList().also { requests.clear() }
            }
            abandoned.forEach { it.completeExceptionally(cause) }
        }
    }

    private class RecentPushSequenceCache(private val capacity: Int) {
        private val queue = ArrayDeque<Int>(capacity)
        private val seen = mutableSetOf<Int>()

        fun isDuplicate(sequence: Int): Boolean {
            if (!seen.add(sequence)) return true
            queue.addLast(sequence)
            if (queue.size > capacity) seen.remove(queue.removeFirst())
            return false
        }
    }
}
