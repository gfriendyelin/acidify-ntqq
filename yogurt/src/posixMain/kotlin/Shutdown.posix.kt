package org.ntqqrev.yogurt

import io.ktor.server.engine.*
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.staticCFunction
import platform.posix.SIGINT
import platform.posix._exit
import platform.posix.signal
import kotlin.concurrent.Volatile

// 信号处理器内只做置位（println/stop 均非 async-signal-safe）；
// 停机 hook 由 main 轮询 shutdownRequested() 后在主线程执行。
@Volatile
private var sigintReceived = false

@OptIn(ExperimentalForeignApi::class)
actual fun EmbeddedServer<*, *>.onSigint(hook: () -> Unit) {
    signal(
        SIGINT,
        staticCFunction { _ ->
            sigintReceived = true
        },
    )
}

actual fun shutdownRequested(): Boolean = sigintReceived

actual fun halt(status: Int) {
    _exit(status)
}
