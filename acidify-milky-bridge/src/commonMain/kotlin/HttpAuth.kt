package org.ntqqrev.acidify.milky

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

context(ctx: MilkyContext)
public fun Route.configureHttpAuth(allowQueryToken: Boolean = false) {
    val _ = install(createRouteScopedPlugin("MilkyHttpAuth") {
        onCall { call ->
            val bot = ctx.botOrNull
            if (bot == null) {
                call.respond(HttpStatusCode.ServiceUnavailable)
                return@onCall
            }
            val logger = bot.client.createLogger("HttpAuthPlugin")
            if (ctx.httpAccessToken.isNotEmpty()) {
                val provided = call.request.headers[HttpHeaders.Authorization].orEmpty()
                val headerOk = constantTimeEquals(provided, "Bearer ${ctx.httpAccessToken}")
                val queryOk = allowQueryToken && constantTimeEquals(
                    call.request.queryParameters["access_token"].orEmpty(),
                    ctx.httpAccessToken,
                )
                if (!headerOk && !queryOk) {
                    logger.i { "${call.request.local.remoteAddress} 未携带正确的 access token，拒绝访问" }
                    call.respond(HttpStatusCode.Unauthorized)
                }
            } else if (!isLocalHostRequest(call) || !isSameOriginRequest(call)) {
                logger.i {
                    "${call.request.local.remoteAddress} 非本机回环或跨域请求被拒绝（未配置 accessToken 时仅允许 127.0.0.1/::1 同源访问；跨机或 Docker 映射请配置 accessToken）"
                }
                call.respond(HttpStatusCode.Forbidden)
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

private fun isLocalHostRequest(call: ApplicationCall): Boolean {
    // 必须同时满足：1. 真实 TCP 对端 IP 属于本机回环；2. Host 头属于本机回环（防浏览器 DNS rebinding）
    if (!isLoopbackSocketAddress(call.request.local.remoteAddress)) return false
    val hostHeader = call.request.headers[HttpHeaders.Host] ?: return false
    val host = extractHostname(hostHeader)?.lowercase() ?: return false
    if (host == "localhost" || host.endsWith(".localhost")) return true
    return isLoopbackIpLiteral(host)
}

private fun isLoopbackSocketAddress(rawAddress: String): Boolean {
    val trimmed = rawAddress.trim().removePrefix("/")
    if (trimmed.isEmpty()) return false
    val ipPart = when {
        trimmed.startsWith("[") -> {
            val end = trimmed.indexOf(']')
            if (end < 0) return false
            trimmed.substring(1, end)
        }

        trimmed.count { it == ':' } == 1 -> trimmed.substringBefore(':')
        else -> trimmed
    }.substringBefore('%').lowercase()

    return isLoopbackIpLiteral(ipPart)
}

private fun isLoopbackIpLiteral(ip: String): Boolean {
    if (ip == "::1" || ip == "0:0:0:0:0:0:0:1" || ip == "0000:0000:0000:0000:0000:0000:0000:0001") {
        return true
    }
    if (ip.startsWith("::ffff:")) {
        val mapped = ip.removePrefix("::ffff:")
        if (mapped == "7f00:1" || mapped == "7f00:0001") return true
        return isIpv4Loopback(mapped)
    }
    return isIpv4Loopback(ip)
}

private fun isIpv4Loopback(ip: String): Boolean {
    val parts = ip.split(".")
    return parts.size == 4 && parts[0] == "127" &&
        parts.all { part -> part.toIntOrNull()?.let { it in 0..255 } == true }
}

private fun extractHostname(authority: String): String? {
    if (authority.startsWith("[")) {
        val end = authority.indexOf(']')
        if (end < 0) return null
        val rest = authority.substring(end + 1)
        if (rest.isNotEmpty() &&
            (!rest.startsWith(":") || rest.substring(1).toIntOrNull() == null)
        ) return null
        return authority.substring(1, end).takeIf { it.isNotEmpty() }
    }
    val idx = authority.lastIndexOf(':')
    if (idx >= 0) {
        if (authority.substring(idx + 1).toIntOrNull() == null) return null
        return authority.substring(0, idx).takeIf { it.isNotEmpty() }
    }
    return authority.takeIf { it.isNotEmpty() }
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

