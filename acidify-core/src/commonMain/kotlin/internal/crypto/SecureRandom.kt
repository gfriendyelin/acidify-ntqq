package org.ntqqrev.acidify.internal.crypto

/**
 * Generates cryptographically secure random bytes using the platform CSPRNG.
 * Must be used for all security-sensitive randomness (keys, IVs, nonces, secrets).
 */
internal expect fun secureRandomBytes(size: Int): ByteArray