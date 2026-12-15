@file:OptIn(ExperimentalForeignApi::class)

package org.ntqqrev.yogurt.util

import kotlinx.cinterop.*
import kotlinx.io.IOException
import kotlinx.io.files.Path
import kotlinx.io.files.SystemTemporaryDirectory
import platform.windows.*
import platform.windows.CloseHandle as closeHandle

actual fun createTempFile(kind: String, ext: String): Path {
    while (true) {
        val candidate = Path(SystemTemporaryDirectory, "yogurt-$kind-${secureRandomHex(8)}.$ext")
        val handle = CreateFileW(
            candidate.toString(),
            GENERIC_WRITE.toUInt(),
            0u,
            null,
            CREATE_NEW.toUInt(),
            FILE_ATTRIBUTE_NORMAL.toUInt(),
            null,
        )
        if (handle != INVALID_HANDLE_VALUE) {
            closeHandle(handle)
            return candidate
        }
        val error = GetLastError()
        if (error != ERROR_FILE_EXISTS.toUInt() && error != ERROR_ALREADY_EXISTS.toUInt()) {
            throw IOException("Failed to create temp file $candidate (error=$error)")
        }
    }
}

private fun secureRandomHex(byteCount: Int): String = memScoped {
    val buf = allocArray<UByteVar>(byteCount)
    val status = BCryptGenRandom(null, buf, byteCount.toUInt(), BCRYPT_USE_SYSTEM_PREFERRED_RNG.toUInt())
    if (status != 0) {
        throw IOException("BCryptGenRandom failed (status=$status)")
    }
    (0 until byteCount).joinToString("") { buf[it].toString(16).padStart(2, '0') }
}