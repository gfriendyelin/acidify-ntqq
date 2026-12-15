package org.ntqqrev.yogurt

import io.ktor.server.engine.*
import kotlinx.atomicfu.atomic
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.staticCFunction
import org.ntqqrev.yogurt.YogurtApp.t
import platform.windows.*

private val mingwShutdownHook = atomic<(() -> Unit)?>(null)

@OptIn(ExperimentalForeignApi::class)
actual fun EmbeddedServer<*, *>.onSigint(hook: () -> Unit) {
    mingwShutdownHook.value = hook
    SetConsoleCtrlHandler(
        staticCFunction { fdwCtrlType ->
            when (fdwCtrlType.toInt()) {
                CTRL_C_EVENT, CTRL_CLOSE_EVENT -> {
                    t.println("收到关闭信号，正在关闭...")
                    try {
                        mingwShutdownHook.getAndSet(null)?.invoke()
                    } catch (_: Throwable) {
                    } finally {
                        ExitProcess(0u)
                    }
                    TRUE
                }

                else -> FALSE
            }
        },
        TRUE,
    )
}

actual fun halt(status: Int) {
    ExitProcess(status.toUInt())
}
