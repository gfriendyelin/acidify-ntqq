package org.ntqqrev.yogurt.util

import io.ktor.client.*
import io.ktor.client.plugins.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.utils.io.*
import kotlinx.coroutines.cancel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.RawSource
import kotlinx.io.buffered
import kotlinx.io.files.Path
import org.ntqqrev.acidify.spi.MediaSource
import org.ntqqrev.acidify.spi.MediaSource.Companion.toMediaSource
import org.ntqqrev.ktfs.withFs
import org.ntqqrev.yogurt.Paths
import kotlin.io.encoding.Base64

private const val MAX_HTTP_DOWNLOAD_BYTES: Long = 100L * 1024 * 1024

private val httpClient = HttpClient {
    install(HttpTimeout) {
        connectTimeoutMillis = 15_000
        socketTimeoutMillis = 60_000
        requestTimeoutMillis = 300_000
    }
}

suspend fun resolveUri(uri: String): MediaSource = withContext(Dispatchers.IO) {
    when {
        uri.startsWith("file://") -> withFs {
            val filePath = Path(normalizeFileUriPath(uri.removePrefix("file://").decodeURLPart()))
            if (!isWithinMediaDirectory(filePath)) {
                throw IOException("file:// 仅允许访问 media 目录（${Paths.media}）内的文件: $filePath")
            }
            if (!filePath.exists) {
                throw IOException("File not found: $filePath")
            }
            LocalFileMediaSource(filePath)
        }

        uri.startsWith("http://") || uri.startsWith("https://") -> {
            val response = httpClient.get(uri)
            if (!response.status.isSuccess()) {
                response.cancel()
                throw IOException("Failed to download HTTP URL $uri: ${response.status}")
            }
            val contentLength = response.headers[HttpHeaders.ContentLength]?.toLongOrNull()
            if (contentLength != null && contentLength > MAX_HTTP_DOWNLOAD_BYTES) {
                response.cancel()
                throw IOException("HTTP URL $uri exceeds size limit ($contentLength > $MAX_HTTP_DOWNLOAD_BYTES bytes)")
            }
            try {
                TempFileMediaSource(
                    kind = "http-cache",
                    initialRawSource = response.bodyAsChannel().asSource(),
                    maxBytes = MAX_HTTP_DOWNLOAD_BYTES,
                )
            } catch (e: Throwable) {
                response.cancel()
                throw e
            }
        }

        uri.startsWith("base64://") -> {
            val base64Data = uri.removePrefix("base64://")
            Base64.decode(base64Data).toMediaSource()
        }

        else -> throw IllegalArgumentException("Unsupported URI scheme: $uri")
    }
}

/** file:// 白名单：只允许读取 media 目录内的文件，防止任意文件读取（如会话凭据）外带。 */
private fun isWithinMediaDirectory(filePath: Path): Boolean = withFs {
    val rootPath = Paths.media.absolute
    val fileAbs = filePath.absolute
    // 先解析符号链接再比较，防止 media 内的符号链接指向目录外绕过白名单；
    // 解析失败（如路径不存在）退回词法路径，后续 exists 检查会兜底拒绝。
    val rootRaw = (realPathOrNull(rootPath) ?: rootPath).toString()
    val fileRaw = (realPathOrNull(fileAbs) ?: fileAbs).toString()
    val rootSegments = canonicalPathSegments(rootRaw)
    val fileSegments = canonicalPathSegments(fileRaw)
    if (fileSegments.size <= rootSegments.size) return@withFs false
    // Windows 盘符路径大小写不敏感
    val ignoreCase = rootRaw.length >= 2 && rootRaw[0].isLetter() && rootRaw[1] == ':'
    for (i in rootSegments.indices) {
        if (!fileSegments[i].equals(rootSegments[i], ignoreCase = ignoreCase)) return@withFs false
    }
    true
}

private fun canonicalPathSegments(path: String): List<String> {
    val result = mutableListOf<String>()
    for (segment in path.split('/', '\\')) {
        when (segment) {
            "", "." -> {}
            ".." -> if (result.isNotEmpty()) result.removeAt(result.size - 1)
            else -> result.add(segment)
        }
    }
    return result
}

/** 平台原子创建临时文件（不存在才创建，避免 TOCTOU 抢占/符号链接劫持）。 */
expect fun createTempFile(kind: String, ext: String = "tmp"): Path

/** 平台真实路径解析（解析符号链接）；失败（如路径不存在）返回 null。 */
expect fun realPathOrNull(path: Path): Path?

abstract class LazyMediaSource : MediaSource() {
    private val lazyData: ByteArray by lazy {
        super.readByteArray()
    }

    override fun readByteArray(): ByteArray = lazyData
}

class LocalFileMediaSource(val path: Path) : LazyMediaSource() {
    override val size: Long = withFs {
        path.metadataOrNull?.size ?: throw IOException("File not found: $path")
    }

    override fun openRawSource(): RawSource = withFs {
        source(path)
    }

    override fun dispose() {
        // No-op
    }

    override fun toString(): String = "LocalFileMediaSource(path=$path)"
}

class TempFileMediaSource(
    kind: String,
    ext: String = "tmp",
    initialRawSource: RawSource? = null,
    private val maxBytes: Long? = null,
) : LazyMediaSource() {
    val path: Path = createTempFile(kind, ext)
    private var _size: Long = 0

    init {
        withFs {
            try {
                sink(path).buffered().use { sink ->
                    initialRawSource?.use { source ->
                        val buffer = Buffer()
                        var total = 0L
                        while (true) {
                            val read = source.readAtMostTo(buffer, 8192L)
                            if (read == -1L) break
                            total += read
                            if (maxBytes != null && total > maxBytes) {
                                throw IOException("Media stream exceeds size limit of $maxBytes bytes")
                            }
                            sink.transferFrom(buffer)
                        }
                        _size = total
                    }
                }
            } catch (e: Throwable) {
                runCatching { initialRawSource?.close() }
                delete(path, mustExist = false)
                throw e
            }
        }
    }

    override val size: Long
        get() = withFs { path.metadataOrNull?.size ?: _size }

    override fun openRawSource(): RawSource = withFs {
        source(path)
    }

    override fun dispose() = withFs {
        delete(path, mustExist = false)
    }

    override fun toString(): String = "TempFileMediaSource(path=$path)"
}