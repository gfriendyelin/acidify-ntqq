package org.ntqqrev.acidify.milky.event

import io.ktor.server.routing.*
import org.ntqqrev.acidify.milky.MilkyContext
import org.ntqqrev.acidify.milky.configureHttpAuth

context(ctx: MilkyContext)
internal fun Route.eventAuth() {
    // 浏览器原生 EventSource/WebSocket 无法携带 Authorization 头，允许查询参数传 token。
    configureHttpAuth(allowQueryToken = true)
}