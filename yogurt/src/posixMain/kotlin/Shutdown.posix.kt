package org.ntqqrev.yogurt

import io.ktor.server.engine.*
import kotlinx.atomicfu.atomic
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.staticCFunction
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.ntqqrev.yogurt.YogurtApp.t
import platform.posix.SIGINT
import platform.posix.SIGTERM
import platform.posix._exit
import platform.posix.signal
import kotlin.time.Duration.Companion.milliseconds

private val receivedPosixSignal = atomic(0)
private val shutdownWatcherStarted = atomic(false)
private val shutdownScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

@OptIn(ExperimentalForeignApi::class)
actual fun EmbeddedServer<*, *>.onSigint(hook: () -> Unit) {
    val handler = staticCFunction<Int, Unit> { sig ->
        receivedPosixSignal.compareAndSet(0, sig)
        Unit
    }
    signal(SIGINT, handler)
    signal(SIGTERM, handler)

    if (shutdownWatcherStarted.compareAndSet(expect = false, update = true)) {
        shutdownScope.launch {
            while (receivedPosixSignal.value == 0) {
                delay(100.milliseconds)
            }
            val sigName = if (receivedPosixSignal.value == SIGTERM) "SIGTERM" else "SIGINT"
            t.println("收到 $sigName 信号，正在关闭...")
            try {
                hook()
            } catch (_: Throwable) {
            } finally {
                _exit(0)
            }
        }
    }
}

actual fun halt(status: Int) {
    _exit(status)
}
