@file:OptIn(ExperimentalForeignApi::class)

package org.ntqqrev.acidify.internal.crypto

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.plus
import kotlinx.cinterop.get
import kotlinx.io.IOException
import platform.posix.close
import platform.posix.open
import platform.posix.read
import platform.posix.O_RDONLY

internal actual fun secureRandomBytes(size: Int): ByteArray {
    if (size == 0) return ByteArray(0)
    val fd = open("/dev/urandom", O_RDONLY)
    if (fd < 0) throw IOException("Failed to open /dev/urandom")
    try {
        return memScoped {
            val buf = allocArray<ByteVar>(size)
            var offset = 0
            while (offset < size) {
                val n = read(fd, buf + offset, (size - offset).convert())
                if (n <= 0) throw IOException("Failed to read /dev/urandom")
                offset += n.toInt()
            }
            ByteArray(size) { buf[it] }
        }
    } finally {
        close(fd)
    }
}