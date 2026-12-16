package org.ntqqrev.acidify.deepsuki

import io.ktor.client.*
import io.ktor.client.engine.*
import io.ktor.client.plugins.HttpTimeout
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
import kotlin.time.TimeSource

private const val CMD_TRANS_EMP = "wtlogin.trans_emp"
private const val CMD_ESTABLISH_SHARE_KEY = "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
private const val CMD_SSO_REPORT = "trpc.o3.report.Report.SsoReport"
private const val CMD_SSO_HEARTBEAT = "trpc.qq_new_tech.status_svc.StatusService.SsoHeartBeat"
private const val CMD_SSO_SECURE_ACCESS = "trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess"

private const val SSO_RET_CMD_NOT_PERMITTED = -10122

private val securityKeyEstablishmentCommands = setOf(
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish",
    CMD_ESTABLISH_SHARE_KEY,
    CMD_SSO_SECURE_ACCESS,
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Access",
)

private val easyLoginCommands = setOf(
    "trpc.login.ecdh.EcdhService.SsoNTLoginEasyLogin",
    "trpc.login.ecdh.EcdhService.SsoNTLoginEasyLoginUnusualDevice",
    "trpc.login.ecdh.EcdhService.SsoNTLoginRefreshTicket",
    "trpc.login.ecdh.EcdhService.SsoNTLoginRefreshA2",
)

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
        install(HttpTimeout) {
            requestTimeoutMillis = 30_000
            connectTimeoutMillis = 15_000
            socketTimeoutMillis = 30_000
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
    private var closed = false

    private var generation: Long = 0L
    // 每次调用 /channel/session 重建 QSign worker 上下文时递增，阻止重建前的旧 req_id 回传导致 HTTP 500 unknown req_id
    private var sessionEpoch: Long = 0L
    private var channelSupported: Boolean = true
    private var pollJob: Job? = null
    private val activeRequestIds = mutableSetOf<Long>()
    private val dispatchJobs = mutableListOf<Job>()
    private var secureAccessEstablished = false
    private var lastSessionSyncMark: TimeSource.Monotonic.ValueTimeMark? = null
    private var lastSessionSyncUin: String? = null
    private val unsupportedCmds = mutableSetOf<String>()

    private data class DeferredRequest(val uin: Long, val epoch: Long, val request: QSignChannelRequest)
    private val deferredAuthenticatedRequests = mutableListOf<DeferredRequest>()

    public override fun attach(transport: SecurityChannelTransport, scope: CoroutineScope) {
        this.transport = transport
        this.scope = scope
        this.logger = transport.createLogger("DeepSukiQSign")
        this.closed = false
    }

    public override suspend fun sign(request: SignRequest): SignResult? {
        stateMutex.withLock {
            check(!closed) { "DeepSukiSignProvider already closed" }
        }
        if (request.cmd !in deepSukiCommandWhitelist) {
            return null
        }

        if (request.cmd in easyLoginCommands && inFlightCount.value > 0) {
            val _ = withTimeoutOrNull(5_000L) {
                inFlightCount.first { it == 0 }
            }
        }

        val effectiveUin = if (request.cmd == CMD_TRANS_EMP) {
            0L
        } else {
            request.uin.takeIf { it != 0L }
                ?: transport?.uin?.takeIf { it != 0L }
                ?: fallbackUin
        }

        val (gen, epoch) = stateMutex.withLock { generation to sessionEpoch }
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
        val value = requireNotNull(resp.value) { "Empty sign value" }
        if (resp.channelRequests.isNotEmpty()) {
            val currentScope = scope
            if (currentScope != null) {
                val _ = currentScope.launch {
                    relayRequests(gen, epoch, resp.channelRequests)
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
        logger?.i { "准备二维码登录：QSign=${url}，uin=0，machineId=${t.guid.toHexString()}" }
        syncSession(gen, uin = "0", machineId = t.guid.toHexString())
    }

    public override suspend fun beforeOnline() {
        val t = transport ?: return
        val machineId = t.guid.toHexString()
        val effectiveUin = t.uin.takeIf { it != 0L } ?: fallbackUin
        val uinStr = effectiveUin.toString()
        logger?.i { "准备上线：QSign=${url}，uin=$effectiveUin，machineId=$machineId" }

        val gen: Long
        val epoch: Long
        val deferred: List<QSignChannelRequest>
        val skipResync: Boolean

        stateMutex.withLock {
            channelSupported = true
            gen = generation
            val pending = deferredAuthenticatedRequests.toList()
            deferredAuthenticatedRequests.clear()
            val (fresh, stale) = pending.partition { it.uin == effectiveUin && it.epoch == sessionEpoch }
            deferred = fresh.map { it.request }
            if (stale.isNotEmpty()) {
                logger?.i { "丢弃过期登录上下文的安全通道请求 ${stale.size} 条" }
            }
            // 若存在新产生的密钥协商请求，说明 QSign 刚发起新一轮握手，必须等待新 SA 完成
            if (deferred.any { it.cmd in securityKeyEstablishmentCommands && it.cmd != CMD_SSO_SECURE_ACCESS }) {
                secureAccessEstablished = false
            }
            val mark = lastSessionSyncMark
            skipResync = lastSessionSyncUin == uinStr &&
                (secureAccessEstablished || (mark != null && mark.elapsedNow() < 30.seconds))
            epoch = sessionEpoch
        }

        if (!skipResync) {
            // 若需重建 worker 上下文，旧 epoch 的暂存请求在 worker INIT 后已失效，直接以新会话为准
            syncSession(gen, uin = uinStr, machineId = machineId)
        } else if (deferred.isNotEmpty()) {
            logger?.d { "补发暂存的认证后安全通道请求: ${deferred.size} 条" }
            relayRequests(gen, epoch, deferred)
        }

        val budget = beforeOnlineWaitMillis
        if (budget > 0L) {
            val started = TimeSource.Monotonic.markNow()
            while (true) {
                val remainingMs = (budget - started.elapsedNow().inWholeMilliseconds).coerceAtLeast(0L)
                if (remainingMs <= 0L) break
                try {
                    if (withTimeoutOrNull(remainingMs) { inFlightCount.first { it == 0 } } == null) break
                    val batch = api.poll(machineId = machineId, waitMs = 0)
                    if (!batch.supported) {
                        disableChannel("签名服务不支持 /channel/poll")
                        break
                    }
                    if (batch.requests.isEmpty()) {
                        val ready = stateMutex.withLock { secureAccessEstablished && generation == gen }
                        if (ready) break
                        delay(200L)
                        continue
                    }
                    // epoch 在 poll 返回后读取，避免 poll 期间发生 syncSession 时
                    // 把新 epoch 的请求打上旧 epoch 而被 relay 门丢弃
                    val currentEpoch = stateMutex.withLock { sessionEpoch }
                    relayRequests(gen, currentEpoch, batch.requests)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    logger?.w(e) { "等待安全通道就绪时轮询失败" }
                    break
                }
            }
            val ready = stateMutex.withLock { secureAccessEstablished || !channelSupported }
            if (!ready) {
                logger?.w { "等待安全通道 SA 建立超时 (${beforeOnlineWaitMillis}ms)，继续上线注册，后台轮询将继续完成握手" }
            }
        }
    }

    public override fun onOnline() {
        val currentScope = scope ?: return
        val t = transport ?: return
        if (channelPollIntervalSeconds <= 0L) return

        val _ = currentScope.launch {
            val gen = stateMutex.withLock {
                if (!channelSupported) return@launch
                pollJob?.cancel()
                generation
            }

            val _ = currentScope.launch {
                try {
                    if (t.isOnline && t.isAuthenticated) {
                        val _ = t.sendChannelPacket(
                            cmd = CMD_SSO_HEARTBEAT,
                            payload = byteArrayOf(0x08, 0x01),
                            authenticated = true,
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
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
                        if (pollFailed) {
                            // QSign 容器可能刚重启恢复，主动同步一次 session 确保 worker 上下文存活
                            val effectiveUin = (t.uin.takeIf { it != 0L } ?: fallbackUin).toString()
                            logger?.i { "安全通道轮询正在从故障恢复，重新同步签名会话 (uin=$effectiveUin)" }
                            syncSession(gen, uin = effectiveUin, machineId = machineId)
                            pollFailed = false
                            continue
                        }
                        val batch = api.poll(machineId = machineId, waitMs = 0)
                        if (!batch.supported) {
                            disableChannel("签名服务不支持 /channel/poll")
                            break
                        }
                        if (batch.requests.isNotEmpty()) {
                            // epoch 在 poll 返回后读取（理由同 beforeOnline）
                            val currentEpoch = stateMutex.withLock { sessionEpoch }
                            relayRequests(gen, currentEpoch, batch.requests)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        if (!pollFailed) {
                            logger?.w(e) { "安全通道轮询失败，已标记上下文待恢复并将继续重试" }
                            pollFailed = true
                            stateMutex.withLock {
                                secureAccessEstablished = false
                                lastSessionSyncMark = null
                            }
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
        val _ = currentScope?.launch {
            val staleJobs = stateMutex.withLock {
                generation++
                pollJob?.cancel()
                pollJob = null
                val jobs = dispatchJobs.toList()
                dispatchJobs.clear()
                activeRequestIds.clear()
                deferredAuthenticatedRequests.clear()
                unsupportedCmds.clear()
                inFlightCount.value = 0
                // 断线后重置 SA 就绪标记；若距上次 syncSession 不足 30s 仍受 lastSessionSyncMark 保护防风暴，
                // 超过 30s 后重连则会重新同步会话，避免 QSign 重启或长时间断线后通道失步
                secureAccessEstablished = false
                if (kicked) {
                    lastSessionSyncMark = null
                    lastSessionSyncUin = null
                }
                jobs
            }
            staleJobs.forEach { it.cancel() }
            if (kicked) {
                val t = transport
                if (t != null) {
                    try {
                        api.close(t.guid.toHexString())
                        logger?.i { "收到踢下线通知，已关闭安全通道，下次登录将重建上下文" }
                    } catch (e: Exception) {
                        logger?.w(e) { "关闭安全通道失败" }
                    }
                }
            }
        }
    }

    public override suspend fun close() {
        val (t, jobs) = stateMutex.withLock {
            if (closed) return
            closed = true
            generation++
            sessionEpoch++
            pollJob?.cancel()
            pollJob = null
            activeRequestIds.clear()
            deferredAuthenticatedRequests.clear()
            inFlightCount.value = 0
            transport to dispatchJobs.toList()
        }
        val _ = withTimeoutOrNull(5.seconds) { jobs.forEach { it.join() } }
        if (t != null) {
            try {
                api.close(t.guid.toHexString())
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
            }
        }
        if (ownsHttpClient) {
            client.close()
        }
    }

    private suspend fun syncSession(gen: Long, uin: String, machineId: String) {
        val (supported, newEpoch, oldJobs) = stateMutex.withLock {
            if (!channelSupported || generation != gen) return@withLock Triple(false, 0L, emptyList())
            sessionEpoch++
            lastSessionSyncMark = TimeSource.Monotonic.markNow()
            lastSessionSyncUin = uin
            secureAccessEstablished = false
            activeRequestIds.clear()
            inFlightCount.value = 0
            val jobs = dispatchJobs.toList()
            dispatchJobs.clear()
            Triple(true, sessionEpoch, jobs)
        }
        oldJobs.forEach { it.cancel() }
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
            logger?.i { "签名上下文已建立/重建 (uin=$uin, epoch=$newEpoch)，待处理请求 ${batch.requests.size} 条" }
            if (batch.requests.isNotEmpty()) {
                relayRequests(gen, newEpoch, batch.requests)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger?.w(e) { "安全通道初始化失败，继续登录流程" }
        }
    }

    private suspend fun relayRequests(gen: Long, epoch: Long, requests: List<QSignChannelRequest>) {
        val t = transport ?: return
        val currentScope = scope ?: return
        val authenticated = t.isAuthenticated
        val waitForTickets = !authenticated && requests.any {
            it.id > 0L && it.cmd in securityKeyEstablishmentCommands
        }

        val toDispatch = mutableListOf<QSignChannelRequest>()
        stateMutex.withLock {
            if (!channelSupported || generation != gen || sessionEpoch != epoch) return
            for (req in requests) {
                if (req.id <= 0L || req.cmd.isEmpty()) continue
                if (req.cmd == CMD_ESTABLISH_SHARE_KEY) {
                    secureAccessEstablished = false
                }
                if (waitForTickets) {
                    val currentUin = t.uin
                    if (deferredAuthenticatedRequests.none { it.request.id == req.id && it.epoch == epoch }) {
                        if (deferredAuthenticatedRequests.size < 32) {
                            deferredAuthenticatedRequests.add(DeferredRequest(currentUin, epoch, req))
                            logger?.d { "安全通道请求等待登录票据: ${req.cmd} (id=${req.id}, uin=$currentUin)" }
                        } else {
                            logger?.w { "待认证安全通道请求队列已满，忽略 ${req.cmd} (id=${req.id})" }
                        }
                    }
                    continue
                }
                if (activeRequestIds.size >= 256) {
                    activeRequestIds.firstOrNull()?.let { activeRequestIds.remove(it) }
                }
                if (activeRequestIds.add(req.id)) {
                    inFlightCount.value += 1
                    toDispatch.add(req)
                }
            }
        }

        val machineId = t.guid.toHexString()
        for (req in toDispatch) {
            val _ = currentScope.launch {
                val self = coroutineContext[Job]!!
                stateMutex.withLock { dispatchJobs.add(self) }
                try {
                    dispatchSingleRequest(gen, epoch, t, machineId, req, authenticated)
                } finally {
                    stateMutex.withLock {
                        dispatchJobs.remove(self)
                        if (generation == gen && sessionEpoch == epoch) {
                            // 无条件递减：id 可能已被 ≥256 淘汰策略移出集合，
                            // 条件递减会造成 inFlightCount 永久泄漏 +1。
                            // 跨 generation/epoch 的旧 job 不递减（计数已在重置点清零）。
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
        epoch: Long,
        t: SecurityChannelTransport,
        machineId: String,
        req: QSignChannelRequest,
        authenticated: Boolean,
    ) {
        var ok = false
        var label = req.cmd
        var responseHex = ""
        var ssoRetCode = 0

        val knownUnsupported = stateMutex.withLock {
            if (generation != gen || sessionEpoch != epoch) return
            req.cmd in unsupportedCmds
        }
        try {
            if (knownUnsupported) {
                ssoRetCode = SSO_RET_CMD_NOT_PERMITTED
                label = "sso_ret_$ssoRetCode"
            } else {
                val ssoResp = t.sendChannelPacket(
                    cmd = req.cmd,
                    payload = req.data.hexToByteArray(),
                    authenticated = authenticated,
                )
                ssoRetCode = ssoResp.retCode
                if (ssoRetCode == 0) {
                    ok = true
                    responseHex = ssoResp.response.toHexString()
                } else {
                    label = "sso_ret_$ssoRetCode"
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            label = e.message?.take(64)?.ifBlank { "error" } ?: "error"
        }

        if (ssoRetCode == SSO_RET_CMD_NOT_PERMITTED && !knownUnsupported) {
            stateMutex.withLock { unsupportedCmds.add(req.cmd) }
            logger?.w { "安全通道命令 ${req.cmd} 不被当前协议允许 (-10122)，后续不再重发" }
        }

        val stillValid = stateMutex.withLock {
            if (generation != gen || sessionEpoch != epoch) return@withLock false
            if (ok && req.cmd == CMD_SSO_SECURE_ACCESS) {
                secureAccessEstablished = true
            }
            channelSupported
        }
        if (!stillValid) return

        if (req.cmd in securityKeyEstablishmentCommands || req.cmd == CMD_SSO_REPORT) {
            val tag = if (req.cmd == CMD_SSO_REPORT) "安全通道上报" else "安全通道密钥建立"
            if (ok) logger?.i { "$tag 响应成功 (${req.cmd}, id=${req.id})" }
            else logger?.w { "$tag 失败 (${req.cmd}, id=${req.id}: $label)" }
        }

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
            if (next.staleRequestId) {
                logger?.d { "忽略已过期签名上下文的回传请求 (id=${req.id}, cmd=${req.cmd})" }
                return
            }
            logger?.d { "/channel/complete 回传完成 (id=${req.id}, cmd=${req.cmd}, ok=$ok, ssoRetCode=$ssoRetCode)" }
            if (!next.supported) {
                disableChannel("签名服务不支持 /channel/complete")
            } else if (next.requests.isNotEmpty()) {
                relayRequests(gen, epoch, next.requests)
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
