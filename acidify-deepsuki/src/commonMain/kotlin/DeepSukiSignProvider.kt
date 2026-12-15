package org.ntqqrev.acidify.deepsuki

import io.ktor.client.*
import io.ktor.client.engine.*
import io.ktor.client.plugins.*
import io.ktor.client.plugins.auth.*
import io.ktor.client.plugins.auth.providers.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.serialization.json.Json
import org.ntqqrev.acidify.logging.Logger
import org.ntqqrev.acidify.spi.*
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

private const val CMD_TRANS_EMP = "wtlogin.trans_emp"
private const val CMD_ESTABLISH_SHARE_KEY = "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
private const val CMD_SSO_REPORT = "trpc.o3.report.Report.SsoReport"
private const val CMD_SSO_HEARTBEAT = "trpc.qq_new_tech.status_svc.StatusService.SsoHeartBeat"

private const val MAX_DEFERRED_REQUESTS = 32
private const val MAX_ACTIVE_REQUESTS = 64
private const val RECENT_COMPLETED_CACHE_SIZE = 512
private const val MAX_CONCURRENT_CHANNEL_DISPATCH = 8

private val a2RequiredCommands = setOf(
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish",
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Access",
)

private val securityKeyLogCommands = a2RequiredCommands + setOf(
    CMD_ESTABLISH_SHARE_KEY,
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess",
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
    public val requestTimeoutMillis: Long = 15_000L,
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
            connectTimeoutMillis = 5_000L
            this.requestTimeoutMillis = this@DeepSukiSignProvider.requestTimeoutMillis
            socketTimeoutMillis = this@DeepSukiSignProvider.requestTimeoutMillis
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
    private val dispatchSemaphore = Semaphore(MAX_CONCURRENT_CHANNEL_DISPATCH)
    private val inFlightCount = MutableStateFlow(0)

    private var transport: SecurityChannelTransport? = null
    private var providerJob: CompletableJob? = null
    private var providerScope: CoroutineScope? = null
    private var logger: Logger? = null

    private var closed: Boolean = false
    private var qrLoginActive: Boolean = false
    private var lastSessionUin: Long? = null
    private var generation: Long = 0L
    private var channelSupported: Boolean = true
    private var pollJob: Job? = null
    private val activeRequestIds = mutableSetOf<Long>()
    private val completedRequestIds = mutableSetOf<Long>()
    private val completedRequestOrder = ArrayDeque<Long>()

    private data class DeferredRequest(val uin: Long, val request: QSignChannelRequest)
    private val deferredAuthenticatedRequests = mutableListOf<DeferredRequest>()

    public override fun attach(transport: SecurityChannelTransport, scope: CoroutineScope) {
        providerJob?.cancel()
        val job = SupervisorJob(scope.coroutineContext[Job])
        this.transport = transport
        this.providerJob = job
        this.providerScope = CoroutineScope(scope.coroutineContext + job)
        this.logger = transport.createLogger("DeepSukiQSign")
        this.closed = false
    }

    public override suspend fun sign(request: SignRequest): SignResult? {
        if (request.cmd !in deepSukiCommandWhitelist) {
            return null
        }

        val machineId = request.guid.toHexString()
        val effectiveUin: Long
        var needEasyLoginSessionSync = false
        val genSnapshot: Long

        stateMutex.withLock {
            val keepQrZeroContext = request.cmd == CMD_TRANS_EMP ||
                (qrLoginActive && request.cmd.startsWith("trpc.o3."))
            if (!keepQrZeroContext && qrLoginActive) {
                qrLoginActive = false
            }
            effectiveUin = if (keepQrZeroContext) {
                0L
            } else {
                request.uin.takeIf { it != 0L }
                    ?: transport?.uin?.takeIf { it != 0L }
                    ?: fallbackUin
            }
            if (request.cmd in easyLoginCommands && lastSessionUin != effectiveUin) {
                needEasyLoginSessionSync = true
            }
            genSnapshot = switchSessionUinLocked(effectiveUin)
        }

        // 若从扫码阶段（uin=0）直接切入 UnusualEasyLogin，或首次直接签 EasyLogin，先为目标 uin 建立安全通道会话
        if (needEasyLoginSessionSync) {
            syncSession(genSnapshot, requestUin = effectiveUin, uin = effectiveUin.toString(), machineId = machineId)
        }

        // 若前序 SsoKeyExchange / syncSession 触发了安全通道密钥建立，等待完成后再签 EasyLogin，避免 token=0 抢跑导致 140022015
        if (request.cmd in easyLoginCommands && inFlightCount.value > 0) {
            withTimeoutOrNull(5_000L) {
                inFlightCount.first { it == 0 }
            }
        }

        val resp = api.sign(
            QSignRequestBody(
                cmd = request.cmd,
                seq = request.seq,
                src = request.payload.toHexString(),
                uin = effectiveUin.toString(),
                machineId = machineId,
                qimei = qimei,
            ),
        )
        val value = resp.value!!
        if (resp.channelRequests.isNotEmpty()) {
            val gen = stateMutex.withLock {
                if (closed || lastSessionUin != effectiveUin) null else generation
            }
            if (gen != null) {
                relayRequests(gen, requestUin = effectiveUin, requests = resp.channelRequests)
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
        val machineId = t.guid.toHexString()
        val gen = stateMutex.withLock {
            if (closed) return
            channelSupported = true
            qrLoginActive = true
            switchSessionUinLocked(0L)
        }
        logger?.i { "准备二维码登录：QSign=${url}，uin=0，machineId=$machineId" }
        syncSession(gen, requestUin = 0L, uin = "0", machineId = machineId)
    }

    public override suspend fun beforeOnline() {
        val t = transport ?: return
        val machineId = t.guid.toHexString()
        val effectiveUin = t.uin.takeIf { it != 0L } ?: fallbackUin
        logger?.i { "准备上线：QSign=${url}，uin=$effectiveUin，machineId=$machineId" }

        val gen: Long
        val deferred: List<QSignChannelRequest>
        stateMutex.withLock {
            if (closed) return
            channelSupported = true
            qrLoginActive = false
            gen = switchSessionUinLocked(effectiveUin)
            val pending = deferredAuthenticatedRequests.toList()
            deferredAuthenticatedRequests.clear()
            val (fresh, stale) = pending.partition { it.uin == effectiveUin }
            deferred = fresh.map { it.request }
            if (stale.isNotEmpty()) {
                logger?.i { "丢弃旧登录上下文的安全通道请求 ${stale.size} 条（uin 不匹配）" }
            }
        }
        if (deferred.isNotEmpty()) {
            logger?.d { "补发暂存的认证后安全通道请求: ${deferred.size} 条" }
            relayRequests(gen, requestUin = effectiveUin, requests = deferred)
        }
        syncSession(gen, requestUin = effectiveUin, uin = effectiveUin.toString(), machineId = machineId)

        val budget = beforeOnlineWaitMillis
        if (budget > 0L) {
            val started = TimeSource.Monotonic.markNow()
            while (true) {
                val remainingMs = (budget - started.elapsedNow().inWholeMilliseconds).coerceAtLeast(0L)
                if (remainingMs <= 0L) break
                try {
                    if (withTimeoutOrNull(remainingMs) { inFlightCount.first { it == 0 } } == null) break
                    val pollBudget = (budget - started.elapsedNow().inWholeMilliseconds).coerceAtLeast(0L)
                    if (pollBudget <= 0L) break
                    val batch = withTimeoutOrNull(pollBudget) {
                        api.poll(machineId = machineId, waitMs = 0)
                    } ?: break
                    if (!batch.supported) {
                        disableChannel("签名服务不支持 /channel/poll")
                        break
                    }
                    if (batch.requests.isEmpty()) break
                    relayRequests(gen, requestUin = effectiveUin, requests = batch.requests)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    logger?.w(e) { "等待安全通道就绪时轮询失败" }
                    break
                }
            }
            if (inFlightCount.value != 0) {
                logger?.w { "等待安全通道建立超时 (${beforeOnlineWaitMillis}ms)，继续上线注册" }
            }
        }
    }

    public override fun onOnline() {
        val t = transport ?: return
        if (channelPollIntervalSeconds <= 0L) return
        val currentScope = providerScope ?: return

        currentScope.launch {
            val gen: Long
            val sessionUin: Long
            stateMutex.withLock {
                if (closed || !channelSupported) return@launch
                pollJob?.cancel()
                pollJob = null
                gen = generation
                sessionUin = lastSessionUin ?: (t.uin.takeIf { it != 0L } ?: fallbackUin)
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
                    val supported = stateMutex.withLock { !closed && channelSupported && generation == gen }
                    if (!supported) break
                    try {
                        val batch = api.poll(machineId = machineId, waitMs = 0)
                        if (pollFailed) {
                            logger?.i { "安全通道轮询已恢复" }
                            pollFailed = false
                        }
                        if (!batch.supported) {
                            disableChannel("签名服务不支持 /channel/poll")
                            break
                        }
                        if (batch.requests.isNotEmpty()) {
                            relayRequests(gen, requestUin = sessionUin, requests = batch.requests)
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
                if (!closed && generation == gen) {
                    pollJob = job
                } else {
                    job.cancel()
                }
            }
        }
    }

    public override suspend fun onOffline(kicked: Boolean) {
        val currentScope: CoroutineScope?
        val machineId: String?
        stateMutex.withLock {
            resetGenerationLocked(clearDeferred = true)
            qrLoginActive = false
            lastSessionUin = null
            currentScope = providerScope
            machineId = transport?.guid?.toHexString()
        }
        if (kicked && machineId != null && currentScope != null) {
            currentScope.launch {
                try {
                    api.close(machineId)
                    logger?.i { "收到踢下线通知，已关闭安全通道，下次登录将重建上下文" }
                } catch (e: Exception) {
                    logger?.w(e) { "关闭安全通道失败" }
                }
            }
        }
    }

    public override suspend fun close() {
        val jobToCancel: CompletableJob?
        val machineId: String?
        stateMutex.withLock {
            closed = true
            qrLoginActive = false
            lastSessionUin = null
            resetGenerationLocked(clearDeferred = true)
            machineId = transport?.guid?.toHexString()
            jobToCancel = providerJob
            providerJob = null
            providerScope = null
        }
        jobToCancel?.cancelAndJoin()
        if (machineId != null) {
            withContext(NonCancellable) {
                api.close(machineId)
            }
        }
        if (ownsHttpClient) {
            client.close()
        }
    }

    private fun switchSessionUinLocked(targetUin: Long): Long {
        val previous = lastSessionUin
        if (previous == null) {
            lastSessionUin = targetUin
            return generation
        }
        if (previous != targetUin) {
            resetGenerationLocked(clearDeferred = false)
            deferredAuthenticatedRequests.removeAll { it.uin != targetUin }
            lastSessionUin = targetUin
        }
        return generation
    }

    private fun resetGenerationLocked(clearDeferred: Boolean) {
        generation++
        pollJob?.cancel()
        pollJob = null
        activeRequestIds.clear()
        completedRequestIds.clear()
        completedRequestOrder.clear()
        if (clearDeferred) {
            deferredAuthenticatedRequests.clear()
        }
        inFlightCount.value = 0
    }

    private fun recordCompletedLocked(requestId: Long) {
        if (completedRequestIds.add(requestId)) {
            completedRequestOrder.addLast(requestId)
            while (completedRequestOrder.size > RECENT_COMPLETED_CACHE_SIZE) {
                val evicted = completedRequestOrder.removeFirst()
                completedRequestIds.remove(evicted)
            }
        }
    }

    private suspend fun syncSession(
        gen: Long,
        requestUin: Long,
        uin: String,
        machineId: String,
    ) {
        val supported = stateMutex.withLock { !closed && channelSupported && generation == gen }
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
            logger?.i { "签名上下文已建立/重建 (uin=$uin)，待处理请求 ${batch.requests.size} 条" }
            if (batch.requests.isNotEmpty()) {
                relayRequests(gen, requestUin = requestUin, requests = batch.requests)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger?.w(e) { "安全通道初始化失败，继续登录流程" }
        }
    }

    private suspend fun relayRequests(
        gen: Long,
        requestUin: Long,
        requests: List<QSignChannelRequest>,
    ) {
        val t = transport ?: return
        val authenticated = t.isAuthenticated
        val toDispatch = mutableListOf<QSignChannelRequest>()
        val currentScope: CoroutineScope

        stateMutex.withLock {
            if (closed || !channelSupported || generation != gen) return
            currentScope = providerScope ?: return
            var deferRemainingInBatch = false
            for (req in requests) {
                if (req.id <= 0L || req.cmd.isEmpty()) continue
                if (req.id in activeRequestIds || req.id in completedRequestIds) continue

                if (!authenticated && (deferRemainingInBatch || req.cmd in a2RequiredCommands)) {
                    deferRemainingInBatch = true
                    if (deferredAuthenticatedRequests.none { it.request.id == req.id }) {
                        if (deferredAuthenticatedRequests.size < MAX_DEFERRED_REQUESTS) {
                            deferredAuthenticatedRequests.add(DeferredRequest(requestUin, req))
                            logger?.d { "安全通道请求等待 A2/D2 票据: ${req.cmd} (id=${req.id}, uin=$requestUin)" }
                        } else {
                            logger?.w { "待认证安全通道请求队列已满，忽略 ${req.cmd} (id=${req.id})" }
                        }
                    }
                    continue
                }

                if (activeRequestIds.size >= MAX_ACTIVE_REQUESTS) {
                    logger?.w { "在途安全通道请求已达上限 ($MAX_ACTIVE_REQUESTS)，跳过本次投递: ${req.cmd} (id=${req.id})" }
                    continue
                }
                if (activeRequestIds.add(req.id)) {
                    inFlightCount.value += 1
                    toDispatch.add(req)
                }
            }
        }

        if (toDispatch.isEmpty()) return

        val machineId = t.guid.toHexString()
        for (req in toDispatch) {
            currentScope.launch(start = CoroutineStart.UNDISPATCHED) {
                var markCompleted = false
                try {
                    dispatchSemaphore.withPermit {
                        markCompleted = dispatchSingleRequest(
                            gen = gen,
                            requestUin = requestUin,
                            t = t,
                            machineId = machineId,
                            req = req,
                            authenticated = authenticated,
                        )
                    }
                } finally {
                    withContext(NonCancellable) {
                        stateMutex.withLock {
                            if (generation == gen) {
                                activeRequestIds.remove(req.id)
                                if (markCompleted) {
                                    recordCompletedLocked(req.id)
                                }
                                inFlightCount.value = (inFlightCount.value - 1).coerceAtLeast(0)
                            }
                        }
                    }
                }
            }
        }
    }

    private suspend fun dispatchSingleRequest(
        gen: Long,
        requestUin: Long,
        t: SecurityChannelTransport,
        machineId: String,
        req: QSignChannelRequest,
        authenticated: Boolean,
    ): Boolean {
        var ok = false
        var label = req.cmd
        var responseHex = ""
        var ssoRetCode = 0

        try {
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
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            label = e.message?.take(64)?.ifBlank { "error" } ?: "error"
        }

        if (req.cmd in securityKeyLogCommands || req.cmd == CMD_SSO_REPORT) {
            val tag = if (req.cmd == CMD_SSO_REPORT) "安全通道上报" else "安全通道密钥建立"
            if (ok) logger?.i { "$tag 响应成功 (${req.cmd}, id=${req.id})" }
            else logger?.w { "$tag 失败 (${req.cmd}, id=${req.id}: $label)" }
        }

        val stillValid = stateMutex.withLock { !closed && channelSupported && generation == gen }
        if (!stillValid) return false

        return try {
            val waitMs = if (ok && req.cmd == CMD_ESTABLISH_SHARE_KEY) 100 else 20
            val next = api.complete(
                machineId = machineId,
                requestId = req.id,
                ok = ok,
                cmdOrError = label,
                dataHex = responseHex,
                waitMs = waitMs,
            )
            if (next.unknownReqId) {
                logger?.d { "/channel/complete 请求已过期或已完成，忽略重复回传 (id=${req.id}, cmd=${req.cmd})" }
                return true
            }
            logger?.d { "/channel/complete 回传完成 (id=${req.id}, cmd=${req.cmd}, ok=$ok, ssoRetCode=$ssoRetCode)" }
            if (!next.supported) {
                disableChannel("签名服务不支持 /channel/complete")
            } else if (next.requests.isNotEmpty()) {
                relayRequests(gen, requestUin = requestUin, requests = next.requests)
            }
            true
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger?.w(e) { "回传安全通道响应失败 (id=${req.id}, cmd=${req.cmd})" }
            false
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
