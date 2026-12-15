package org.ntqqrev.acidify.spi

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Pure in-memory [IdentityResolver] that never performs implicit network requests.
 */
public class InMemoryIdentityResolver : IdentityResolver {
    private val mutex = Mutex()

    // 插入序 LinkedHashMap + 读写时移到队尾 = LRU，限制内存占用，
    // 避免全量群成员/好友缓存只增不减。
    private val uinToUid = LinkedHashMap<Long, String>()
    private val uidToUin = LinkedHashMap<String, Long>()

    override suspend fun resolveUid(uin: Long, groupHint: Long?): String? =
        mutex.withLock {
            uinToUid.remove(uin)?.also { uid ->
                uinToUid[uin] = uid
                uidToUin.remove(uid)
                uidToUin[uid] = uin
            }
        }

    override suspend fun resolveUin(uid: String): Long? =
        mutex.withLock {
            uidToUin.remove(uid)?.also { uin ->
                uidToUin[uid] = uin
                uinToUid.remove(uin)
                uinToUid[uin] = uid
            }
        }

    override suspend fun record(uin: Long, uid: String) {
        if (uin <= 0L || uid.isEmpty()) return
        mutex.withLock {
            // 维护双向映射一一对应，清掉旧的反向/正向残留。
            uinToUid.remove(uin)?.let { uidToUin.remove(it) }
            uidToUin.remove(uid)?.let { uinToUid.remove(it) }
            uinToUid[uin] = uid
            uidToUin[uid] = uin
            while (uinToUid.size > MAX_ENTRIES) {
                val oldestUin = uinToUid.keys.first()
                val oldestUid = uinToUid.remove(oldestUin)
                if (oldestUid != null) {
                    val _ = uidToUin.remove(oldestUid)
                }
            }
        }
    }

    private companion object {
        const val MAX_ENTRIES: Int = 10_000
    }
}
