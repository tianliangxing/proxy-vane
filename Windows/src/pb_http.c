#include "pb_internal.h"

// HTTP proxy: CONNECT tunnels (IPv4/IPv6).

#define HTTP_CONNECT_RESPONSE_MAX 4096

static int http_apply_remaining_timeout(SOCKET s, BOOL have_timeout, ULONGLONG start_tick,
                                        DWORD orig_timeout, DWORD *last_timeout, BOOL *timeout_modified)
{
    if (!have_timeout) return 0;
    ULONGLONG elapsed = GetTickCount64() - start_tick;
    if (elapsed >= (ULONGLONG)orig_timeout) return -1;
    DWORD rem = orig_timeout - (DWORD)elapsed;
    if (rem == 0) return -1;
    if (rem < *last_timeout)
    {
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rem, (int)sizeof(rem)) != 0)
            return -1;
        *last_timeout = rem;
        *timeout_modified = TRUE;
    }
    return 0;
}

static int http_recv_exact(SOCKET s, char *buf, size_t n, BOOL have_timeout, ULONGLONG start_tick,
                           DWORD orig_timeout, DWORD *last_timeout, BOOL *timeout_modified)
{
    size_t got = 0;
    while (got < n)
    {
        if (http_apply_remaining_timeout(s, have_timeout, start_tick, orig_timeout, last_timeout, timeout_modified) != 0)
            return -1;
        int r = recv(s, buf + got, (int)(n - got), 0);
        if (r <= 0 || (size_t)r > (n - got))
            return -1;
        got += (size_t)r;
    }
    return 0;
}

// Reads an HTTP CONNECT response header up to "\r\n\r\n" (max 4096 bytes) using bounded MSG_PEEK
// so tunnel payload bytes arriving in the same TCP segment remain untouched on `s`.
// Preserves Windows strict HTTP/1.x 200 acceptance and restores SO_RCVTIMEO if shortened.
static int http_read_connect_response(SOCKET s)
{
    char response[HTTP_CONNECT_RESPONSE_MAX];
    size_t total = 0;
    size_t header_end = 0;
    int rc = -1;

    DWORD orig_timeout = 0;
    int optlen = (int)sizeof(orig_timeout);
    BOOL have_timeout = (getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&orig_timeout, &optlen) == 0 &&
                         optlen == (int)sizeof(orig_timeout) &&
                         orig_timeout > 0);
    DWORD last_timeout = orig_timeout;
    BOOL timeout_modified = FALSE;
    ULONGLONG start_tick = have_timeout ? GetTickCount64() : 0;

    while (total < HTTP_CONNECT_RESPONSE_MAX)
    {
        if (http_apply_remaining_timeout(s, have_timeout, start_tick, orig_timeout, &last_timeout, &timeout_modified) != 0)
        {
            log_message("HTTP: Timed out waiting for CONNECT response");
            goto out;
        }

        size_t avail = HTTP_CONNECT_RESPONSE_MAX - total;
        int peeked = recv(s, response + total, (int)avail, MSG_PEEK);
        if (peeked <= 0 || (size_t)peeked > avail)
        {
            log_message("HTTP: Failed to receive response");
            goto out;
        }

        size_t new_total = total + (size_t)peeked;
        size_t search_from = (total >= 3) ? (total - 3) : 0;
        for (size_t i = search_from; i + 4 <= new_total; i++)
        {
            if (response[i] == '\r' && response[i + 1] == '\n' &&
                response[i + 2] == '\r' && response[i + 3] == '\n')
            {
                header_end = i + 4;
                break;
            }
        }

        if (header_end != 0)
        {
            size_t need = header_end - total;
            if (need == 0 ||
                http_recv_exact(s, response + total, need, have_timeout, start_tick,
                                orig_timeout, &last_timeout, &timeout_modified) != 0)
            {
                log_message("HTTP: Failed to consume CONNECT response header");
                goto out;
            }
            total += need;
            break;
        }

        if (new_total >= HTTP_CONNECT_RESPONSE_MAX)
        {
            log_message("HTTP: CONNECT response headers exceed %u bytes", (unsigned)HTTP_CONNECT_RESPONSE_MAX);
            goto out;
        }

        if (http_recv_exact(s, response + total, (size_t)peeked, have_timeout, start_tick,
                            orig_timeout, &last_timeout, &timeout_modified) != 0)
        {
            log_message("HTTP: Failed to receive response");
            goto out;
        }
        total += (size_t)peeked;
    }

    if (header_end < 4)
    {
        log_message("HTTP: Incomplete CONNECT response");
        goto out;
    }

    // Parse ONLY the first line (status line up to "\r\n"); never scan into subsequent headers.
    size_t first_line_end = 0;
    while (first_line_end + 1 < header_end &&
           !(response[first_line_end] == '\r' && response[first_line_end + 1] == '\n'))
    {
        first_line_end++;
    }

    if (first_line_end < 12 ||
        (memcmp(response, "HTTP/1.1 ", 9) != 0 && memcmp(response, "HTTP/1.0 ", 9) != 0))
    {
        log_message("HTTP: Invalid response format");
        goto out;
    }

    if (response[9] < '0' || response[9] > '9' ||
        response[10] < '0' || response[10] > '9' ||
        response[11] < '0' || response[11] > '9' ||
        (first_line_end > 12 && response[12] != ' '))
    {
        log_message("HTTP: Invalid response status code");
        goto out;
    }

    int status_code = (response[9] - '0') * 100 + (response[10] - '0') * 10 + (response[11] - '0');
    if (status_code != 200)
    {
        log_message("HTTP: CONNECT failed with status %d", status_code);
        goto out;
    }

    rc = 0;

out:
    if (timeout_modified)
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&orig_timeout, (int)sizeof(orig_timeout));
    return rc;
}

int http_connect_v6(SOCKET s, const UINT8 dest_ip6[16], UINT16 dest_port, const PROXY_CONFIG *cfg)
{
    char request[HTTP_BUFFER_SIZE];
    int len;
    BOOL use_auth = (cfg != NULL && cfg->username[0] != '\0');

    // Format IPv6 address as [addr]:port per RFC 2732
    char addr_str[64];
    inet_ntop(AF_INET6, dest_ip6, addr_str, sizeof(addr_str));

    // Use the cached hostname only if this config opts to let the proxy resolve DNS.
    char cached_domain[256];
    const char *host_part;
    char host_buf[270];  // big enough for [ipv6]:port or domain
    if (cfg->send_domain_to_proxy && dns_cache_lookup_v6(dest_ip6, cached_domain, sizeof(cached_domain)))
    {
        host_part = cached_domain;
        strncpy_s(host_buf, sizeof(host_buf), cached_domain, _TRUNCATE);
    }
    else
    {
        snprintf(host_buf, sizeof(host_buf), "[%s]", addr_str);
        host_part = host_buf;
    }

    if (use_auth)
    {
        char credentials[SOCKS5_BUFFER_SIZE], encoded[HTTP_BUFFER_SIZE];
        snprintf(credentials, sizeof(credentials), "%s:%s", cfg->username, cfg->password);
        base64_encode(credentials, encoded, sizeof(encoded));
        len = snprintf(request, sizeof(request),
            "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: Basic %s\r\nProxy-Connection: keep-alive\r\n\r\n",
            host_part, dest_port, host_part, dest_port, encoded);
    }
    else
    {
        len = snprintf(request, sizeof(request),
            "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n",
            host_part, dest_port, host_part, dest_port);
    }

    // snprintf returns the length it WOULD have written: a request that did not fit (very long credentials or
    // host name) must be refused, never sent with that length, or send() would read past the buffer.
    if (len < 0 || len >= (int)sizeof(request)) return -1;
    if (send(s, request, len, 0) != len) return -1;

    return http_read_connect_response(s);
}

int http_connect(SOCKET s, UINT32 dest_ip, UINT16 dest_port, const PROXY_CONFIG *cfg)
{
    char request[HTTP_BUFFER_SIZE];
    int len;
    BOOL use_auth = (cfg != NULL && cfg->username[0] != '\0');

    // Use the cached hostname only if this config opts to let the proxy resolve DNS.
    char cached_domain[256];
    char ip_str[32];
    const char *host_part;
    if (cfg->send_domain_to_proxy && dns_cache_lookup(dest_ip, cached_domain, sizeof(cached_domain)))
    {
        host_part = cached_domain;
    }
    else
    {
        format_ip_address(dest_ip, ip_str, sizeof(ip_str));
        host_part = ip_str;
    }

    if (use_auth)
    {
        // Create "username:password" string and encode as Base64
        char credentials[SOCKS5_BUFFER_SIZE];
        char encoded[HTTP_BUFFER_SIZE];
        snprintf(credentials, sizeof(credentials), "%s:%s", cfg->username, cfg->password);
        base64_encode(credentials, encoded, sizeof(encoded));

        len = snprintf(request, sizeof(request),
            "CONNECT %s:%d HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Proxy-Authorization: Basic %s\r\n"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n",
            host_part, dest_port, host_part, dest_port, encoded);
    }
    else
    {
        len = snprintf(request, sizeof(request),
            "CONNECT %s:%d HTTP/1.1\r\n"
            "Host: %s:%d\r\n"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n",
            host_part, dest_port, host_part, dest_port);
    }

    // snprintf returns the length it WOULD have written: refuse a request that did not fit instead of letting
    // send() read past the buffer (very long credentials + a long cached host name).
    if (len < 0 || len >= (int)sizeof(request))
    {
        log_message("HTTP: CONNECT request too long for the buffer (credentials or host name too long)");
        return -1;
    }
    if (send(s, request, len, 0) != len)
    {
        log_message("HTTP: Failed to send CONNECT request");
        return -1;
    }

    return http_read_connect_response(s);
}

