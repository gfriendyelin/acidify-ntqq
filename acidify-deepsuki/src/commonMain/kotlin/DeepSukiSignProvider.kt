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

private const val CMD_ESTABLISH_SHARE_KEY = "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey"
private const val CMD_SSO_REPORT = "trpc.o3.report.Report.SsoReport"

// 只有这两个命令才需要携带 A2/D2 走 Protocol 12 (D2Auth + WithD2Key)
private val a2BoundChannelCommands = setOf(
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish",
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Access",
)

private val securityKeyEstablishmentCommands = setOf(
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Establish",
    CMD_ESTABLISH_SHARE_KEY,
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureAccess",
    "trpc.o3.ecdh_access.EcdhAccess.SsoSecureA2Access",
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

    // 自动从固定的 guid (machineId) 派生稳定的 36 位 hex QIMEI，无需改上游配置代码
    private fun resolveQimei(machineId: String): String =
        qimei.ifBlank {
            val clean = machineId.lowercase()
            if (clean.length >= 32) clean + clean.take(4) else clean
        }

    public override fun attach(transport: SecurityChannelTransport, scope: CoroutineScope) {
        this.transport = transport
        this.scope = scope
        this.logger = transport.createLogger("DeepSukiQSign")
    }

    public override suspend fun sign(request: SignRequest): SignResult? {
        val qua = request.qua
        if (qua.startsWith("V1_LNX_") && request.cmd !in linuxCommandWhitelist) {
            return null
        }
        if ((qua.startsWith("V1_MAC_") || qua.startsWith("V1_WIN_")) && request.cmd !in macAndWinCommandWhitelist) {
            return null
        }

        val effectiveUin = request.uin.takeIf { it != 0L }
            ?: transport?.uin?.takeIf { it != 0L }
            ?: fallbackUin
        val machineId = request.guid.toHexString()
        val resp = api.sign(
            QSignRequestBody(
                cmd = request.cmd,
                seq = request.seq,
                src = request.payload.toHexString(),
                uin = effectiveUin.toString(),
                machineId = machineId,
                qimei = resolveQimei(machineId),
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
            val job = currentScope.launch {
                val machineId = t.guid.toHexString()
                val effectiveQimei = resolveQimei(machineId)
                var pollFailed = false
                while (isActive) {
                    delay(channelPollIntervalSeconds.seconds)
                    if (!t.isOnline) continue
                    val supported = stateMutex.withLock { channelSupported && generation == gen }
                    if (!supported) break
                    try {
                        val effectiveUin = (t.uin.takeIf { it != 0L } ?: fallbackUin).toString()
                        // 调 /channel/session 替代 /channel/poll：既拉取队列，又能在 qsign_worker 空闲被回收或重启后自动重建会话
                        val batch = api.updateSession(
                            uin = effectiveUin,
                            machineId = machineId,
                            qimei = effectiveQimei,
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
        val machineId = transport?.guid?.toHexString()
        currentScope?.launch {
            stateMutex.withLock {
                generation++
                pollJob?.cancel()
                pollJob = null
                activeRequestIds.clear()
                deferredAuthenticatedRequests.clear()
                inFlightCount.value = 0
            }
            if (kicked && !machineId.isNullOrEmpty()) {
                logger?.i { "收到踢下线通知，关闭安全通道会话" }
                api.close(machineId)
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
                qimei = resolveQimei(machineId),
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
        val hasTickets = t.isAuthenticated

        val toDispatch = mutableListOf<QSignChannelRequest>()
        stateMutex.withLock {
            if (!channelSupported || generation != gen) return
            for (req in requests) {
                if (req.id <= 0L || req.cmd.isEmpty()) continue
                if (!hasTickets && req.cmd in a2BoundChannelCommands) {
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
                    dispatchSingleRequest(gen, t, machineId, req, hasTickets)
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
        hasTickets: Boolean,
    ) {
        var ok = false
        var label = req.cmd
        var responseHex = ""

        // 核心无侵入修复：直接在这里控制传给上游 sendChannelPacket 的 authenticated 布尔值！
        // SsoEstablishShareKey / SsoSecureAccess / SsoReport 传 false 强制走 Protocol 13 (Simple + WithEmptyKey)
        val useD2Auth = hasTickets && (req.cmd in a2BoundChannelCommands || !req.cmd.startsWith("trpc.o3."))

        try {
            val ssoResp = t.sendChannelPacket(
                cmd = req.cmd,
                payload = req.data.hexToByteArray(),
                authenticated = useD2Auth,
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
