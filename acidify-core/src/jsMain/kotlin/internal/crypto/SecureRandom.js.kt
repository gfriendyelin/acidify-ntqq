package org.ntqqrev.acidify.internal.crypto

import org.khronos.webgl.Int8Array

internal actual fun secureRandomBytes(size: Int): ByteArray {
    val buf = randomBytes(size)
    return Int8Array(buf.buffer, buf.byteOffset, buf.byteLength).unsafeCast<ByteArray>().copyOf()
}