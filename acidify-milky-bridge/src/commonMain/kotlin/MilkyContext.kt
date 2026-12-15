package org.ntqqrev.acidify.milky

import io.ktor.server.application.*
import io.ktor.server.plugins.di.*
import kotlinx.atomicfu.atomic
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.launch
import org.ntqqrev.acidify.ConnectionState
import org.ntqqrev.acidify.bot.Bot
import org.ntqqrev.acidify.milky.transform.transformBotEvent
import org.ntqqrev.acidify.spi.MediaSource
import org.ntqqrev.milky.Event

public open class MilkyContext(
    public val application: Application,
    public val implName: String,
    public val implVersion: String,
    public val protocolOs: String,
    public val httpAccessToken: String,
    public val webhookEndpoints: List<WebhookEndpoint>,
    public val reportSelfMessage: Boolean,
    public val uriResolver: suspend (uri: String) -> MediaSource,
    public val codec: Codec,
    public val httpHost: String = "127.0.0.1",
) : CoroutineScope by application {
    public val bot: Bot<*>
        get() = _bot

    public val isBotOnline: Boolean
        get() = ::_bot.isInitialized && _bot.client.connectionState.value is ConnectionState.Online

    private lateinit var _bot: Bot<*>

    public class WebhookEndpoint(
        public val url: String,
        public val accessToken: String,
    )

    // 有界缓冲 + DROP_OLDEST：emit 不挂起，慢订阅者只丢自己的最旧事件，
    // 不会拖垮中继或其他订阅者（SSE / Webhook 相互隔离）。
    public val eventFlow: MutableSharedFlow<Event> = MutableSharedFlow(
        extraBufferCapacity = 100,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )

    private val droppedEventCount = atomic(0L)

    // 有界缓冲 + DROP_OLDEST：慢订阅者（如 Webhook 端点）落后超过缓冲时丢弃最旧事件，
    // 通过 onUndeliveredElement 计数并告警，不再静默丢弃。
    private val eventChannel = Channel<Event>(
        capacity = 100,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
        onUndeliveredElement = { event ->
            val total = droppedEventCount.incrementAndGet()
            if (::_bot.isInitialized) {
                bot.client.createLogger("MilkyContext").w {
                    "事件缓冲已满，丢弃最旧事件 ${event::class.simpleName}（累计丢弃 $total）"
                }
            }
        },
    )

    init {
        val _ = application.monitor.subscribe(ApplicationStarted) {
            val _ = launch {
                for (event in eventChannel) {
                    eventFlow.emit(event)
                }
            }
            val _ = launch {
                _bot = application.dependencies.resolve<Bot<*>>()
                val logger = bot.client.createLogger("MilkyContext")
                bot.events.collect {
                    try {
                        val milkyEvent = transformBotEvent(it) ?: return@collect
                        val _ = eventChannel.trySend(milkyEvent)
                    } catch (e: Exception) {
                        if (e is CancellationException) {
                            currentCoroutineContext().ensureActive()
                        }
                        logger.w(e) { "处理事件 ${it::class.simpleName} 时发生错误" }
                    }
                }
            }
        }
    }

    context(scope: MediaSourceScope)
    public suspend fun resolveUri(uri: String): MediaSource =
        scope.track(uriResolver(uri))
}
