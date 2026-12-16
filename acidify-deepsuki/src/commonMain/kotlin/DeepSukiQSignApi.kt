package org.ntqqrev.acidify.deepsuki

import io.ktor.client.*
import io.ktor.client.call.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.ntqqrev.acidify.exception.UrlSignException

@Serializable
internal data class QSignRequestBody(
    val cmd: String,
    val seq: Int,
    val src: String,
    val uin: String,
    @SerialName("machine_id") val machineId: String,
    val qimei: String = "",
)

@Serializable
internal data class QSignValue(
    val sign: String = "",
    val token: String = "",
    val extra: String = "",
)

@Serializable
internal data class QSignChannelRequest(
    val id: Long = 0L,
    val cmd: String = "",
    val data: String = "",
)

@Serializable
internal data class QSignResponseBody(
    val value: QSignValue? = null,
    @SerialName("channel_requests") val channelRequests: List<QSignChannelRequest> = emptyList(),
    val error: String? = null,
)

@Serializable
internal data class QSignChannelSessionBody(
    val uin: String,
    @SerialName("machine_id") val machineId: String,
    val qimei: String = "",
    @SerialName("wait_ms") val waitMs: Int = 100,
)

@Serializable
internal data class QSignChannelCompleteBody(
    @SerialName("machine_id") val machineId: String,
    val id: Long,
    val ok: Boolean,
    val cmd: String,
    val data: String = "",
    @SerialName("wait_ms") val waitMs: Int = 20,
)

@Serializable
internal data class QSignChannelPollBody(
    @SerialName("machine_id") val machineId: String,
    @SerialName("wait_ms") val waitMs: Int = 0,
)

@Serializable
internal data class QSignChannelCloseBody(
    @SerialName("machine_id") val machineId: String,
)

@Serializable
internal data class QSignChannelResponse(
    val ok: Boolean = false,
    val requests: List<QSignChannelRequest> = emptyList(),
    val error: String? = null,
)

internal data class ChannelBatch(
    val supported: Boolean,
    val requests: List<QSignChannelRequest>,
    val staleRequestId: Boolean = false,
)

internal class DeepSukiQSignApi(
    rawUrl: String,
    private val client: HttpClient,
) {
    private val baseUrl: String = rawUrl.trim().trimEnd('/').let {
        if (it.endsWith("/sign")) it.removeSuffix("/sign") else it
    }

    suspend fun sign(body: QSignRequestBody): QSignResponseBody {
        val resp = client.post("$baseUrl/sign") {
            contentType(ContentType.Application.Json)
            setBody(body)
        }
        if (resp.status != HttpStatusCode.OK) {
            throw UrlSignException(resp.bodyAsText().ifBlank { "HTTP ${resp.status.value}" }, resp.status.value)
        }
        val parsed = resp.body<QSignResponseBody>()
        if (parsed.value == null) {
            throw UrlSignException(parsed.error ?: "Empty sign value", -1)
        }
        return parsed
    }

    suspend fun updateSession(
        uin: String,
        machineId: String,
        qimei: String,
        waitMs: Int = 100,
    ): ChannelBatch = postChannel(
        path = "/channel/session",
        body = QSignChannelSessionBody(
            uin = uin,
            machineId = machineId,
            qimei = qimei,
            waitMs = waitMs.coerceIn(0, 200),
        ),
    )

    suspend fun complete(
        machineId: String,
        requestId: Long,
        ok: Boolean,
        cmdOrError: String,
        dataHex: String,
        waitMs: Int,
    ): ChannelBatch = postChannel(
        path = "/channel/complete",
        body = QSignChannelCompleteBody(
            machineId = machineId,
            id = requestId,
            ok = ok,
            cmd = cmdOrError,
            data = dataHex,
            waitMs = waitMs.coerceIn(0, 200),
        ),
        ignoreUnknownReqId = true,
    )

    suspend fun poll(machineId: String, waitMs: Int = 0): ChannelBatch = postChannel(
        path = "/channel/poll",
        body = QSignChannelPollBody(
            machineId = machineId,
            waitMs = waitMs.coerceIn(0, 200),
        ),
    )

    suspend fun close(machineId: String) {
        try {
            val _ = client.post("$baseUrl/channel/close") {
                contentType(ContentType.Application.Json)
                setBody(QSignChannelCloseBody(machineId = machineId))
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
        }
    }

    private suspend inline fun <reified T> postChannel(
        path: String,
        body: T,
        ignoreUnknownReqId: Boolean = false,
    ): ChannelBatch {
        val resp = client.post("$baseUrl$path") {
            contentType(ContentType.Application.Json)
            setBody(body)
        }
        if (resp.status == HttpStatusCode.NotFound || resp.status == HttpStatusCode.MethodNotAllowed) {
            return ChannelBatch(supported = false, requests = emptyList())
        }
        if (resp.status != HttpStatusCode.OK) {
            val detail = resp.bodyAsText().take(200)
            if (ignoreUnknownReqId && "unknown req_id" in detail) {
                return ChannelBatch(supported = true, requests = emptyList(), staleRequestId = true)
            }
            throw UrlSignException("channel HTTP ${resp.status.value}: $detail", resp.status.value)
        }
        val parsed = resp.body<QSignChannelResponse>()
        if (!parsed.ok) {
            val err = parsed.error.orEmpty()
            if (ignoreUnknownReqId && "unknown req_id" in err) {
                return ChannelBatch(supported = true, requests = emptyList(), staleRequestId = true)
            }
            throw UrlSignException(err.ifEmpty { "channel $path returned ok=false" }, -1)
        }
        return ChannelBatch(supported = true, requests = parsed.requests)
    }
}

