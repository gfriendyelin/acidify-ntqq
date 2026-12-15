@file:OptIn(ExperimentalForeignApi::class)

package org.ntqqrev.acidify.internal.crypto

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.io.IOException
import platform.windows.BCryptGenRandom
import platform.windows.BCRYPT_USE_SYSTEM_PREFERRED_RNG

internal actual fun secureRandomBytes(size: Int): ByteArray {
    if (size == 0) return ByteArray(0)
    return memScoped {
        val buf = allocArray<UByteVar>(size)
        val status = BCryptGenRandom(null, buf, size.toUInt(), BCRYPT_USE_SYSTEM_PREFERRED_RNG.toUInt())
        if (status != 0) {
            throw IOException("BCryptGenRandom failed (status=$status)")
        }
        ByteArray(size) { buf[it].toByte() }
    }
}