package org.ntqqrev.acidify.milky

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

/**
 * 统一的 HTTP 鉴权：
 * - 配置了 accessToken 时，校验 `Authorization: Bearer <token>`（常数时间比较）；
 * - 未配置 accessToken 时，仅放行同源请求（拒绝浏览器跨域调用），避免默认配置下
 *   任意网页跨域控制本机 Bot。
 */
context(ctx: MilkyContext)
public fun Route.configureHttpAuth() {
    val _ = install(createRouteScopedPlugin("MilkyHttpAuth") {
        onCall { call ->
            val logger = ctx.bot.client.createLogger("HttpAuthPlugin")
            if (ctx.httpAccessToken.isNotEmpty()) {
                val provided = call.request.headers[HttpHeaders.Authorization].orEmpty()
                if (!constantTimeEquals(provided, "Bearer ${ctx.httpAccessToken}")) {
                    logger.i { "${call.request.local.remoteAddress} 未携带正确的 access token，拒绝访问" }
                    call.respond(HttpStatusCode.Unauthorized)
                    finish()
                }
            } else if (!isSameOriginRequest(call)) {
                logger.i { "${call.request.local.remoteAddress} 跨域请求被拒绝（未配置 accessToken，仅允许同源访问）" }
                call.respond(HttpStatusCode.Forbidden)
                finish()
            }
        }
    })
}

internal fun constantTimeEquals(a: String, b: String): Boolean {
    val ab = a.encodeToByteArray()
    val bb = b.encodeToByteArray()
    var diff = ab.size xor bb.size
    for (i in 0 until maxOf(ab.size, bb.size)) {
        val x = if (i < ab.size) ab[i].toInt() else 0
        val y = if (i < bb.size) bb[i].toInt() else 0
        diff = diff or (x xor y)
    }
    return diff == 0
}

private fun isSameOriginRequest(call: ApplicationCall): Boolean {
    // 非浏览器客户端（curl 等）不带 Origin，视为本地可信调用
    val origin = call.request.headers[HttpHeaders.Origin] ?: return true
    if (origin == "null") return false
    val originUrl = try {
        Url(origin)
    } catch (_: Throwable) {
        return false
    }
    if (originUrl.protocol != URLProtocol.HTTP && originUrl.protocol != URLProtocol.HTTPS) return false
    val hostHeader = call.request.headers[HttpHeaders.Host] ?: return false
    val requestDefaultPort = if (call.request.local.scheme == "https") 443 else 80
    val requestAuthority = normalizeAuthority(hostHeader, requestDefaultPort) ?: return false
    val originAuthority = normalizeAuthority(
        if (originUrl.port == originUrl.protocol.defaultPort) originUrl.host
        else "${originUrl.host}:${originUrl.port}",
        originUrl.protocol.defaultPort,
    ) ?: return false
    return requestAuthority == originAuthority
}

private fun normalizeAuthority(authority: String, defaultPort: Int): String? {
    val host: String
    val port: Int
    if (authority.startsWith("[")) {
        val end = authority.indexOf(']')
        if (end < 0) return null
        host = authority.substring(0, end + 1)
        val rest = authority.substring(end + 1)
        port = when {
            rest.isEmpty() -> defaultPort
            rest.startsWith(":") -> rest.substring(1).toIntOrNull() ?: return null
            else -> return null
        }
    } else {
        val idx = authority.lastIndexOf(':')
        if (idx >= 0) {
            host = authority.substring(0, idx)
            port = authority.substring(idx + 1).toIntOrNull() ?: return null
        } else {
            host = authority
            port = defaultPort
        }
    }
    if (host.isEmpty()) return null
    return if (port == defaultPort) host.lowercase() else "${host.lowercase()}:$port"
}