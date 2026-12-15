package org.ntqqrev.yogurt

import kotlinx.io.files.Path

object Paths {
    val config: Path = Path("config.json")
    val qrCode: Path = Path("qrcode.png")
    val pcSessionStore: Path = Path("session-store.json")
    val androidSessionStore: Path = Path("session-store-android.json")
    val customAppInfo: Path = Path("app-info.json")

    /** file:// 媒体白名单目录，只有该目录内的文件允许通过 file:// URI 读取。 */
    val media: Path = Path("media")
}
