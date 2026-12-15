package org.ntqqrev.yogurt.util

import io.ktor.client.*
import io.ktor.client.plugins.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.utils.io.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlinx.io.RawSource
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemTemporaryDirectory
import org.ntqqrev.acidify.spi.MediaSource
import org.ntqqrev.acidify.spi.MediaSource.Companion.toMediaSource
import org.ntqqrev.ktfs.withFs
import org.ntqqrev.yogurt.Paths
import org.ntqqrev.yogurt.YogurtApp
import kotlin.io.encoding.Base64
import kotlin.random.Random

private val httpClient = HttpClient {
    install(HttpTimeout) {
        connectTimeoutMillis = 10_000L
        requestTimeoutMillis = 60_000L
        socketTimeoutMillis = 30_000L
    }
}

private fun normalizeLexicalPath(raw: String): String {
    val unified = raw.replace('\\', '/')
    val hasLeadingSlash = unified.startsWith("/")
    val stack = ArrayDeque<String>()
    for (part in unified.split('/')) {
        when (part) {
            "", "." -> {}
            ".." -> if (stack.isNotEmpty() && stack.last() != "..") stack.removeLast()
            else -> stack.addLast(part)
        }
    }
    return (if (hasLeadingSlash) "/" else "") + stack.joinToString("/")
}

suspend fun resolveUri(uri: String): MediaSource = withContext(Dispatchers.IO) {
    when {
        uri.startsWith("file://") -> withFs {
            val security = YogurtApp.config.security
            require(security.allowLocalFileUri) {
                "Local file:// URI access is disabled by security.allowLocalFileUri"
            }
            val filePath = Path(normalizeFileUriPath(uri.removePrefix("file://").decodeURLPart()))
            val normalizedTarget = normalizeLexicalPath(filePath.absolute.toString())
            val protectedFiles = setOf(
                normalizeLexicalPath(Paths.config.absolute.toString()),
                normalizeLexicalPath(Paths.pcSessionStore.absolute.toString()),
                normalizeLexicalPath(Paths.androidSessionStore.absolute.toString()),
            )
            require(normalizedTarget !in protectedFiles) {
                "Access to Yogurt configuration or session store files is forbidden"
            }
            if (security.allowedLocalFileDirs.isNotEmpty()) {
                val allowed = security.allowedLocalFileDirs.any { dir ->
                    val base = normalizeLexicalPath(Path(dir).absolute.toString()).trimEnd('/')
                    normalizedTarget == base || normalizedTarget.startsWith("$base/")
                }
                require(allowed) { "File path is outside security.allowedLocalFileDirs" }
            }
            if (!filePath.exists) {
                throw IOException("File not found: $filePath")
            }
            LocalFileMediaSource(filePath)
        }

        uri.startsWith("http://") || uri.startsWith("https://") -> {
            val response = httpClient.get(uri)
            if (!response.status.isSuccess()) {
                throw IOException("Failed to download HTTP URL $uri: ${response.status}")
            }
            TempFileMediaSource(
                kind = "http-cache",
                initialRawSource = response.bodyAsChannel().asSource(),
            )
        }

        uri.startsWith("base64://") -> {
            val base64Data = uri.removePrefix("base64://")
            Base64.decode(base64Data).toMediaSource()
        }

        else -> throw IllegalArgumentException("Unsupported URI scheme: $uri")
    }
}

fun createTempFile(kind: String, ext: String = "tmp"): Path = withFs {
    var candidate: Path
    do {
        candidate = Path(
            SystemTemporaryDirectory,
            "yogurt-$kind-${Random.nextLong().toULong().toString(16)}.$ext",
        )
    } while (candidate.exists)
    // Touch the file
    candidate.writeText("")
    candidate
}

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
) : LazyMediaSource() {
    val path: Path = createTempFile(kind, ext)
    private var _size: Long = 0

    init {
        withFs {
            try {
                sink(path).buffered().use { sink ->
                    initialRawSource?.use { source ->
                        _size = sink.transferFrom(source)
                    }
                }
            } catch (e: Exception) {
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
