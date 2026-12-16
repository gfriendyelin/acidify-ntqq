package org.ntqqrev.acidify.internal.crypto.aes

import kotlin.experimental.xor

internal object GcmHelper {
    const val GCM_BLOCK_SIZE: Int = 16

    enum class TagSize(val bytes: Int) {
        TAG_96(12),
        TAG_104(13),
        TAG_112(14),
        TAG_120(15),
        TAG_128(16),
    }

    class GHashMultiplier {
        private val H = ByteArray(16)

        fun setHashKey(hashKey: ByteArray) {
            hashKey.copyInto(H, 0, 0, 16)
        }

        fun multiply(block: ByteArray, offset: Int = 0) {
            val X = LongArray(2)
            val Y = LongArray(2)
            val Z = LongArray(2)

            X[0] = (block[offset + 0].toLong() and 0xFF shl 56) or
                (block[offset + 1].toLong() and 0xFF shl 48) or
                (block[offset + 2].toLong() and 0xFF shl 40) or
                (block[offset + 3].toLong() and 0xFF shl 32) or
                (block[offset + 4].toLong() and 0xFF shl 24) or
                (block[offset + 5].toLong() and 0xFF shl 16) or
                (block[offset + 6].toLong() and 0xFF shl 8) or
                (block[offset + 7].toLong() and 0xFF)

            X[1] = (block[offset + 8].toLong() and 0xFF shl 56) or
                (block[offset + 9].toLong() and 0xFF shl 48) or
                (block[offset + 10].toLong() and 0xFF shl 40) or
                (block[offset + 11].toLong() and 0xFF shl 32) or
                (block[offset + 12].toLong() and 0xFF shl 24) or
                (block[offset + 13].toLong() and 0xFF shl 16) or
                (block[offset + 14].toLong() and 0xFF shl 8) or
                (block[offset + 15].toLong() and 0xFF)

            Y[0] = (H[0].toLong() and 0xFF shl 56) or
                (H[1].toLong() and 0xFF shl 48) or
                (H[2].toLong() and 0xFF shl 40) or
                (H[3].toLong() and 0xFF shl 32) or
                (H[4].toLong() and 0xFF shl 24) or
                (H[5].toLong() and 0xFF shl 16) or
                (H[6].toLong() and 0xFF shl 8) or
                (H[7].toLong() and 0xFF)

            Y[1] = (H[8].toLong() and 0xFF shl 56) or
                (H[9].toLong() and 0xFF shl 48) or
                (H[10].toLong() and 0xFF shl 40) or
                (H[11].toLong() and 0xFF shl 32) or
                (H[12].toLong() and 0xFF shl 24) or
                (H[13].toLong() and 0xFF shl 16) or
                (H[14].toLong() and 0xFF shl 8) or
                (H[15].toLong() and 0xFF)

            for (i in 0 until 128) {
                val wordIdx = i / 64
                val bitIdx = 63 - (i % 64)

                if ((X[wordIdx] shr bitIdx and 1L) != 0L) {
                    Z[0] = Z[0] xor Y[0]
                    Z[1] = Z[1] xor Y[1]
                }

                val lsb = (Y[1] and 1L) != 0L
                Y[1] = (Y[1] ushr 1) or ((Y[0] and 1L) shl 63)
                Y[0] = Y[0] ushr 1

                if (lsb) {
                    Y[0] = Y[0] xor -0x1F00000000000000L
                }
            }

            block[offset + 0] = (Z[0] shr 56).toByte()
            block[offset + 1] = (Z[0] shr 48).toByte()
            block[offset + 2] = (Z[0] shr 40).toByte()
            block[offset + 3] = (Z[0] shr 32).toByte()
            block[offset + 4] = (Z[0] shr 24).toByte()
            block[offset + 5] = (Z[0] shr 16).toByte()
            block[offset + 6] = (Z[0] shr 8).toByte()
            block[offset + 7] = Z[0].toByte()
            block[offset + 8] = (Z[1] shr 56).toByte()
            block[offset + 9] = (Z[1] shr 48).toByte()
            block[offset + 10] = (Z[1] shr 40).toByte()
            block[offset + 11] = (Z[1] shr 32).toByte()
            block[offset + 12] = (Z[1] shr 24).toByte()
            block[offset + 13] = (Z[1] shr 16).toByte()
            block[offset + 14] = (Z[1] shr 8).toByte()
            block[offset + 15] = Z[1].toByte()
        }

        fun ghash(output: ByteArray, outputOffset: Int, input: ByteArray, inputOffset: Int, len: Int) {
            var remainingLen = len
            var currentInputOffset = inputOffset

            while (remainingLen >= 16) {
                for (i in 0 until 16) {
                    output[outputOffset + i] = output[outputOffset + i] xor input[currentInputOffset + i]
                }
                multiply(output, outputOffset)
                currentInputOffset += 16
                remainingLen -= 16
            }

            if (remainingLen > 0) {
                val partial = ByteArray(16)
                input.copyInto(partial, 0, currentInputOffset, currentInputOffset + remainingLen)
                for (i in 0 until 16) {
                    output[outputOffset + i] = output[outputOffset + i] xor partial[i]
                }
                multiply(output, outputOffset)
            }
        }
    }

    fun incrementCounter(counter: ByteArray, offset: Int = 0) {
        for (i in 15 downTo 12) {
            if (++counter[offset + i] != 0.toByte()) break
        }
    }

    fun gctr(
        input: ByteArray,
        inputOffset: Int,
        output: ByteArray,
        outputOffset: Int,
        len: Int,
        icb: ByteArray,
        keySchedule: AesCore.KeySchedule,
    ) {
        if (len == 0) return

        val counter = ByteArray(16)
        icb.copyInto(counter, 0, 0, 16)

        val keystream = ByteArray(16)
        var remainingLen = len
        var currentInputOffset = inputOffset
        var currentOutputOffset = outputOffset

        while (remainingLen >= 16) {
            AesCore.encryptBlock(counter, 0, keystream, 0, keySchedule)
            for (i in 0 until 16) {
                output[currentOutputOffset + i] = input[currentInputOffset + i] xor keystream[i]
            }
            incrementCounter(counter)
            currentInputOffset += 16
            currentOutputOffset += 16
            remainingLen -= 16
        }

        if (remainingLen > 0) {
            AesCore.encryptBlock(counter, 0, keystream, 0, keySchedule)
            for (i in 0 until remainingLen) {
                output[currentOutputOffset + i] = input[currentInputOffset + i] xor keystream[i]
            }
        }
    }

    class GCMContext {
        private val keySchedule = AesCore.KeySchedule()
        private val ghash = GHashMultiplier()
        private val H = ByteArray(16)
        private val J0 = ByteArray(16)
        private val counter = ByteArray(16)
        private val authTag = ByteArray(16)
        private val aadBuffer = ByteArray(16)
        private val ctGhashBuffer = ByteArray(16)
        private val keystream = ByteArray(16)
        private var aadBufPos = 0
        private var ctGhashBufPos = 0
        private var keystreamPos = 16
        private var aadFinalized = false
        private var aadLen: Long = 0
        private var ctLen: Long = 0
        private var initialized = false
        private var finalizedTag: ByteArray? = null

        fun init(key: ByteArray) {
            keySchedule.expandKey(key)
            H.fill(0)
            AesCore.encryptBlock(H, 0, H, 0, keySchedule)
            ghash.setHashKey(H)
            initialized = true
        }

        fun start(iv: ByteArray) {
            if (!initialized) return

            aadLen = 0
            ctLen = 0
            aadBufPos = 0
            ctGhashBufPos = 0
            keystreamPos = 16
            aadFinalized = false
            authTag.fill(0)
            aadBuffer.fill(0)
            ctGhashBuffer.fill(0)
            keystream.fill(0)
            finalizedTag = null

            if (iv.size == 12) {
                iv.copyInto(J0, 0, 0, 12)
                J0[12] = 0
                J0[13] = 0
                J0[14] = 0
                J0[15] = 1
            } else {
                J0.fill(0)
                ghash.ghash(J0, 0, iv, 0, iv.size)
                val lenBlock = ByteArray(16)
                val bitLen = iv.size.toLong() * 8
                for (i in 7 downTo 0) {
                    lenBlock[15 - i] = (bitLen shr (i * 8)).toByte()
                }
                ghash.ghash(J0, 0, lenBlock, 0, 16)
            }

            J0.copyInto(counter, 0, 0, 16)
            incrementCounter(counter)
        }

        private fun finalizeAadIfNeeded() {
            if (!aadFinalized) {
                if (aadBufPos > 0) {
                    ghash.ghash(authTag, 0, aadBuffer, 0, aadBufPos)
                    aadBufPos = 0
                }
                aadFinalized = true
            }
        }

        private fun absorbCiphertextByte(b: Byte) {
            ctGhashBuffer[ctGhashBufPos++] = b
            if (ctGhashBufPos == 16) {
                ghash.ghash(authTag, 0, ctGhashBuffer, 0, 16)
                ctGhashBufPos = 0
            }
        }

        private fun nextKeystreamByte(): Byte {
            if (keystreamPos >= 16) {
                AesCore.encryptBlock(counter, 0, keystream, 0, keySchedule)
                incrementCounter(counter)
                keystreamPos = 0
            }
            return keystream[keystreamPos++]
        }

        fun updateAad(aad: ByteArray) {
            if (!initialized || aad.isEmpty()) return
            check(!aadFinalized) { "Cannot update AAD after payload processing has started" }
            check(finalizedTag == null) { "GCM context already finalized" }

            var offset = 0
            var remaining = aad.size
            if (aadBufPos > 0) {
                val copyLen = minOf(remaining, 16 - aadBufPos)
                aad.copyInto(aadBuffer, aadBufPos, offset, offset + copyLen)
                aadBufPos += copyLen
                offset += copyLen
                remaining -= copyLen
                if (aadBufPos == 16) {
                    ghash.ghash(authTag, 0, aadBuffer, 0, 16)
                    aadBufPos = 0
                }
            }
            val fullBlocksLen = (remaining / 16) * 16
            if (fullBlocksLen > 0) {
                ghash.ghash(authTag, 0, aad, offset, fullBlocksLen)
                offset += fullBlocksLen
                remaining -= fullBlocksLen
            }
            if (remaining > 0) {
                aad.copyInto(aadBuffer, 0, offset, offset + remaining)
                aadBufPos = remaining
            }
            aadLen += aad.size
        }

        fun encryptUpdate(
            plaintext: ByteArray,
            plaintextOffset: Int,
            ciphertext: ByteArray,
            ciphertextOffset: Int,
            len: Int,
        ) {
            if (!initialized || len == 0) return
            check(finalizedTag == null) { "GCM context already finalized" }
            finalizeAadIfNeeded()

            for (i in 0 until len) {
                val ctByte = plaintext[plaintextOffset + i] xor nextKeystreamByte()
                ciphertext[ciphertextOffset + i] = ctByte
                absorbCiphertextByte(ctByte)
            }
            ctLen += len
        }

        fun decryptUpdate(
            ciphertext: ByteArray,
            ciphertextOffset: Int,
            plaintext: ByteArray,
            plaintextOffset: Int,
            len: Int,
        ) {
            if (!initialized || len == 0) return
            check(finalizedTag == null) { "GCM context already finalized" }
            finalizeAadIfNeeded()

            for (i in 0 until len) {
                val ctByte = ciphertext[ciphertextOffset + i]
                absorbCiphertextByte(ctByte)
                plaintext[plaintextOffset + i] = ctByte xor nextKeystreamByte()
            }
            ctLen += len
        }

        fun finish(tag: ByteArray, tagOffset: Int = 0) {
            if (!initialized) return
            require(tagOffset >= 0 && tagOffset <= tag.size) { "Invalid tag offset" }

            val finalTag = finalizedTag ?: run {
                finalizeAadIfNeeded()
                if (ctGhashBufPos > 0) {
                    ghash.ghash(authTag, 0, ctGhashBuffer, 0, ctGhashBufPos)
                    ctGhashBufPos = 0
                }

                val lenBlock = ByteArray(16)
                val aadBits = aadLen * 8
                val ctBits = ctLen * 8
                for (i in 7 downTo 0) {
                    lenBlock[7 - i] = (aadBits shr (i * 8)).toByte()
                    lenBlock[15 - i] = (ctBits shr (i * 8)).toByte()
                }
                ghash.ghash(authTag, 0, lenBlock, 0, 16)

                val computed = ByteArray(16)
                gctr(authTag, 0, computed, 0, 16, J0, keySchedule)
                finalizedTag = computed
                computed
            }

            val tagLen = minOf(tag.size - tagOffset, 16)
            finalTag.copyInto(tag, tagOffset, 0, tagLen)
        }

        fun verify(tag: ByteArray, tagOffset: Int = 0): Boolean {
            if (!initialized) return false
            val tagLen = tag.size - tagOffset
            if (tagOffset < 0 || tagLen < 12 || tagLen > 16) return false

            val computedTag = ByteArray(16)
            finish(computedTag)

            var diff = 0
            for (i in 0 until tagLen) {
                diff = diff or (tag[tagOffset + i].toInt() xor computedTag[i].toInt())
            }
            return diff == 0
        }
    }
}

