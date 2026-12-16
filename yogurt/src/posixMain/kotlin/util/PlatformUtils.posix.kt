@file:OptIn(ExperimentalForeignApi::class)

package org.ntqqrev.yogurt.util

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.convert
import kotlinx.cinterop.toKString
import kotlinx.io.files.Path
import org.ntqqrev.ktfs.withFs
import platform.posix.S_IRUSR
import platform.posix.S_IWUSR
import platform.posix.chmod
import platform.posix.errno
import platform.posix.getenv
import platform.posix.mode_t
import platform.posix.strerror
import platform.posix.system

internal actual fun normalizeFileUriPath(path: String): String = path

actual fun getEnvValue(name: String): String? = getenv(name)?.toKString()

actual fun restrictFilePermissions(path: Path) {
    val _ = chmod(path.toString(), (S_IRUSR or S_IWUSR).convert<mode_t>())
}

actual fun resolveHostAddresses(host: String): List<String> = emptyList()

actual fun executeCommand(vararg args: String): CommandResult = withFs {
    withCommandTempFile { stdout, stderr ->
        require(args.isNotEmpty()) { "Command arguments must not be empty." }

        val status = system(buildPosixRedirectedCommand(args, stdout.toString(), stderr.toString()))
        if (status < 0) {
            return CommandResult(-1, "", strerror(errno)?.toKString() ?: "Failed to execute command.")
        }

        CommandResult(
            errorCode = exitCodeFromStatus(status),
            stdout = stdout.readText(),
            stderr = stderr.readText(),
        )
    }
}

private fun exitCodeFromStatus(status: Int): Int = when {
    (status and 0x7f) == 0 -> (status ushr 8) and 0xff
    (status and 0x7f) != 0x7f -> 128 + (status and 0x7f)
    else -> -1
}

