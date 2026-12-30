#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/pb_internal.h"

/*
 * macOS-host deterministic test harness for the REAL Windows/src/pb_http.c.
 *
 * Exercises http_connect() and http_connect_v6() over:
 *   1) A deterministic mock socket stream (controlled chunking, short recv reads,
 *      exact MSG_PEEK vs consume syscall accounting, synthetic GetTickCount64 clock
 *      for slowloris/total-deadline timeout & SO_RCVTIMEO restoration checks);
 *   2) Real POSIX AF_UNIX/SOCK_STREAM socketpair() kernels (verifying real OS MSG_PEEK
 *      leaving binary tunnel payload / next chain-hop SOCKS5 greeting untouched).
 *
 * NOTE: This validates Windows/src/pb_http.c C logic on macOS host only.
 * Real Windows MSVC/GCC build, Winsock2 kernel semantics, WinDivert, and service runtime remain NOT RUN.
 */

static int checks = 0;
#define CHECK(cond) do { checks++; if (!(cond)) { \
    fprintf(stderr, "HTTP HOST CHECK FAILED at line %d: %s\n", __LINE__, #cond); exit(1); \
} } while (0)

/* ---- Stubs for pb_util.c / pb_dns.c symbols called by pb_http.c ---- */
static const char *g_dns_v4_name = NULL;
static const char *g_dns_v6_name = NULL;

void log_message(const char *msg, ...) { (void)msg; }

void format_ip_address(UINT32 ip, char *buffer, size_t size) {
    snprintf(buffer, size, "%u.%u.%u.%u",
             (ip >> 0) & 0xFFu, (ip >> 8) & 0xFFu, (ip >> 16) & 0xFFu, (ip >> 24) & 0xFFu);
}

BOOL dns_cache_lookup(UINT32 ip, char *out_domain, size_t out_size) {
    (void)ip;
    if (!g_dns_v4_name || out_size == 0) return FALSE;
    strncpy_s(out_domain, out_size, g_dns_v4_name, _TRUNCATE);
    return TRUE;
}

BOOL dns_cache_lookup_v6(const UINT8 ip6[16], char *out_domain, size_t out_size) {
    (void)ip6;
    if (!g_dns_v6_name || out_size == 0) return FALSE;
    strncpy_s(out_domain, out_size, g_dns_v6_name, _TRUNCATE);
    return TRUE;
}

/* Exact base64_encode from Windows/src/pb_util.c */
void base64_encode(const char *input, char *output, size_t output_size) {
    static const char base64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t input_len = strnlen_s(input, output_size * 2);
    size_t output_len = 0;
    for (size_t i = 0; i < input_len && output_len < output_size - 4; i += 3) {
        unsigned char b1 = (unsigned char)input[i];
        unsigned char b2 = (i + 1 < input_len) ? (unsigned char)input[i + 1] : 0;
        unsigned char b3 = (i + 2 < input_len) ? (unsigned char)input[i + 2] : 0;
        output[output_len++] = base64_chars[b1 >> 2];
        output[output_len++] = base64_chars[((b1 & 0x03) << 4) | (b2 >> 4)];
        output[output_len++] = (i + 1 < input_len) ? base64_chars[((b2 & 0x0F) << 2) | (b3 >> 6)] : '=';
        output[output_len++] = (i + 2 < input_len) ? base64_chars[b3 & 0x3F] : '=';
    }
    output[output_len] = '\0';
}

/* ---- Deterministic mock socket + virtual clock (SOCKET >= 10000 = mock, else real fd) ---- */
#define MOCK_SOCKET_FD 10001
#define MAX_CHUNKS 5000

typedef struct {
    uint8_t sent[4096];
    size_t sent_len;

    uint8_t rx[8192];
    size_t rx_len;
    size_t rx_pos;              /* bytes already consumed */

    /* Chunk schedule: each peek sees at most chunk_sizes[chunk_idx] bytes (until that chunk is fully consumed). */
    size_t chunk_sizes[MAX_CHUNKS];
    size_t chunk_count;
    size_t chunk_idx;
    size_t chunk_used;
    size_t max_consume_per_call; /* if >0, cap non-peek recv() to test short recv loop */

    DWORD rcv_timeout_ms;
    DWORD orig_rcv_timeout_ms;
    int setsockopt_calls;
    ULONGLONG tick_ms;
    ULONGLONG tick_step_per_peek;
    int peek_calls;
    int consume_calls;
    int fail_recv_after_peeks;  /* if >0, return -1 on that peek */
} MockSock;

static MockSock g_mock;

static void mock_reset(DWORD rcv_timeout_ms) {
    memset(&g_mock, 0, sizeof(g_mock));
    g_mock.rcv_timeout_ms = rcv_timeout_ms;
    g_mock.orig_rcv_timeout_ms = rcv_timeout_ms;
    g_mock.tick_ms = 1000;
}

static void mock_add_chunk(const void *data, size_t len) {
    CHECK(g_mock.rx_len + len <= sizeof(g_mock.rx));
    CHECK(g_mock.chunk_count < MAX_CHUNKS);
    memcpy(g_mock.rx + g_mock.rx_len, data, len);
    g_mock.rx_len += len;
    g_mock.chunk_sizes[g_mock.chunk_count++] = len;
}

static size_t mock_remaining_bytes(void) {
    return g_mock.rx_len - g_mock.rx_pos;
}

ULONGLONG pb_test_get_tick_count64(void) {
    return g_mock.tick_ms;
}

int pb_test_getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen) {
    if (s == MOCK_SOCKET_FD) {
        if (level == SOL_SOCKET && optname == SO_RCVTIMEO && optval && optlen && *optlen >= (int)sizeof(DWORD)) {
            DWORD v = g_mock.rcv_timeout_ms;
            memcpy(optval, &v, sizeof(v));
            *optlen = (int)sizeof(v);
            return 0;
        }
        return -1;
    }
    if (level == SOL_SOCKET && optname == SO_RCVTIMEO && optval && optlen && *optlen >= (int)sizeof(DWORD)) {
        struct timeval tv;
        socklen_t sl = sizeof(tv);
        if (getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, &sl) != 0) return -1;
        DWORD ms = (DWORD)(tv.tv_sec * 1000 + tv.tv_usec / 1000);
        memcpy(optval, &ms, sizeof(ms));
        *optlen = (int)sizeof(ms);
        return 0;
    }
    return -1;
}

int pb_test_setsockopt(SOCKET s, int level, int optname, const char *optval, int optlen) {
    if (s == MOCK_SOCKET_FD) {
        if (level == SOL_SOCKET && optname == SO_RCVTIMEO && optval && optlen == (int)sizeof(DWORD)) {
            DWORD v = 0;
            memcpy(&v, optval, sizeof(v));
            g_mock.rcv_timeout_ms = v;
            g_mock.setsockopt_calls++;
            return 0;
        }
        return -1;
    }
    if (level == SOL_SOCKET && optname == SO_RCVTIMEO && optval && optlen == (int)sizeof(DWORD)) {
        DWORD ms = 0;
        memcpy(&ms, optval, sizeof(ms));
        struct timeval tv;
        tv.tv_sec = ms / 1000;
        tv.tv_usec = (ms % 1000) * 1000;
        return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    return -1;
}

int pb_test_send(SOCKET s, const char *buf, int len, int flags) {
    if (s == MOCK_SOCKET_FD) {
        CHECK(len >= 0 && g_mock.sent_len + (size_t)len <= sizeof(g_mock.sent));
        memcpy(g_mock.sent + g_mock.sent_len, buf, (size_t)len);
        g_mock.sent_len += (size_t)len;
        return len;
    }
    return (int)send(s, buf, (size_t)len, flags);
}

int pb_test_recv(SOCKET s, char *buf, int len, int flags) {
    if (s != MOCK_SOCKET_FD) {
        return (int)recv(s, buf, (size_t)len, flags);
    }
    if (flags & MSG_PEEK) {
        g_mock.peek_calls++;
        if (g_mock.fail_recv_after_peeks > 0 && g_mock.peek_calls >= g_mock.fail_recv_after_peeks) {
            return -1;
        }
        g_mock.tick_ms += g_mock.tick_step_per_peek;
        if (g_mock.chunk_idx >= g_mock.chunk_count) return 0; /* EOF */
        size_t chunk_rem = g_mock.chunk_sizes[g_mock.chunk_idx] - g_mock.chunk_used;
        size_t n = chunk_rem < (size_t)len ? chunk_rem : (size_t)len;
        memcpy(buf, g_mock.rx + g_mock.rx_pos, n);
        return (int)n;
    }
    g_mock.consume_calls++;
    if (g_mock.chunk_idx >= g_mock.chunk_count) return 0;
    size_t chunk_rem = g_mock.chunk_sizes[g_mock.chunk_idx] - g_mock.chunk_used;
    size_t n = chunk_rem < (size_t)len ? chunk_rem : (size_t)len;
    if (g_mock.max_consume_per_call > 0 && n > g_mock.max_consume_per_call) {
        n = g_mock.max_consume_per_call;
    }
    memcpy(buf, g_mock.rx + g_mock.rx_pos, n);
    g_mock.rx_pos += n;
    g_mock.chunk_used += n;
    if (g_mock.chunk_used == g_mock.chunk_sizes[g_mock.chunk_idx]) {
        g_mock.chunk_idx++;
        g_mock.chunk_used = 0;
    }
    return (int)n;
}

static UINT32 make_ipv4(const char *s) {
    UINT32 ip = 0;
    CHECK(inet_pton(AF_INET, s, &ip) == 1);
    return ip;
}

static void make_ipv6(const char *s, UINT8 out[16]) {
    CHECK(inet_pton(AF_INET6, s, out) == 1);
}

static void test_cross_chunk_splits_and_binary_tail(void) {
    PROXY_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    const char *hdr = "HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n";
    size_t hlen = strlen(hdr);
    /* Binary TLS ServerHello-like packet with NUL, 0xFF, and embedded \r\n\r\n */
    const uint8_t bin_tail[] = { 0x16, 0x03, 0x03, 0x00, 0x0a, 0x02, 0x00, 0xff, '\r', '\n', '\r', '\n', 0xab };

    /* Single coalesced read: header + binary tail arrive together -> 1 peek + 1 consume, tail untouched */
    mock_reset(30000);
    uint8_t combined[256];
    memcpy(combined, hdr, hlen);
    memcpy(combined + hlen, bin_tail, sizeof(bin_tail));
    mock_add_chunk(combined, hlen + sizeof(bin_tail));
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == 0);
    CHECK(g_mock.peek_calls == 1 && g_mock.consume_calls == 1);
    CHECK(g_mock.setsockopt_calls == 0); /* fast 0ms handshake touches no setsockopt */
    CHECK(mock_remaining_bytes() == sizeof(bin_tail));
    CHECK(memcmp(g_mock.rx + g_mock.rx_pos, bin_tail, sizeof(bin_tail)) == 0);

    /* All 3 splits across "\r\n\r\n" + short recv loop (max_consume_per_call=2) for both IPv4 and IPv6 */
    UINT8 ip6[16];
    make_ipv6("2001:db8::7", ip6);
    for (size_t split_off = 1; split_off <= 3; split_off++) {
        size_t first_len = hlen - split_off;

        /* IPv4 */
        mock_reset(30000);
        g_mock.max_consume_per_call = 2;
        mock_add_chunk(combined, first_len);
        mock_add_chunk(combined + first_len, (hlen - first_len) + sizeof(bin_tail));
        CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == 0);
        CHECK(mock_remaining_bytes() == sizeof(bin_tail));
        CHECK(memcmp(g_mock.rx + g_mock.rx_pos, bin_tail, sizeof(bin_tail)) == 0);

        /* IPv6 */
        mock_reset(30000);
        g_mock.max_consume_per_call = 2;
        mock_add_chunk(combined, first_len);
        mock_add_chunk(combined + first_len, (hlen - first_len) + sizeof(bin_tail));
        CHECK(http_connect_v6(MOCK_SOCKET_FD, ip6, 443, &cfg) == 0);
        CHECK(strncmp((const char *)g_mock.sent, "CONNECT [2001:db8::7]:443 HTTP/1.1\r\n", 36) == 0);
        CHECK(mock_remaining_bytes() == sizeof(bin_tail));
        CHECK(memcmp(g_mock.rx + g_mock.rx_pos, bin_tail, sizeof(bin_tail)) == 0);
    }
}

static void test_auth_domain_and_chain_next_hop_greeting(void) {
    PROXY_CONFIG auth;
    memset(&auth, 0, sizeof(auth));
    strcpy_s(auth.username, sizeof(auth.username), "alice");
    strcpy_s(auth.password, sizeof(auth.password), "s3cret");
    auth.send_domain_to_proxy = TRUE;
    g_dns_v4_name = "example.com";
    g_dns_v6_name = "v6.example.com";

    /* Chain scenario: HTTP hop 1 responds 200 immediately followed by hop 2's SOCKS5 server reply [5, 0] */
    const char *hdr = "HTTP/1.0 200 OK\r\n\r\n";
    const uint8_t next_hop_greeting[] = { 0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38 };
    uint8_t combined[128];
    memcpy(combined, hdr, strlen(hdr));
    memcpy(combined + strlen(hdr), next_hop_greeting, sizeof(next_hop_greeting));

    mock_reset(10000);
    mock_add_chunk(combined, strlen(hdr) + sizeof(next_hop_greeting));
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("93.184.216.34"), 443, &auth) == 0);
    CHECK(strstr((const char *)g_mock.sent, "CONNECT example.com:443 HTTP/1.1\r\n") != NULL);
    CHECK(strstr((const char *)g_mock.sent, "Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n") != NULL);
    CHECK(mock_remaining_bytes() == sizeof(next_hop_greeting));
    CHECK(memcmp(g_mock.rx + g_mock.rx_pos, next_hop_greeting, sizeof(next_hop_greeting)) == 0);

    UINT8 ip6[16];
    make_ipv6("2001:db8::9", ip6);
    mock_reset(10000);
    mock_add_chunk(combined, strlen(hdr) + sizeof(next_hop_greeting));
    CHECK(http_connect_v6(MOCK_SOCKET_FD, ip6, 8443, &auth) == 0);
    CHECK(strstr((const char *)g_mock.sent, "CONNECT v6.example.com:8443 HTTP/1.1\r\n") != NULL);
    CHECK(strstr((const char *)g_mock.sent, "Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n") != NULL);
    CHECK(mock_remaining_bytes() == sizeof(next_hop_greeting));

    g_dns_v4_name = NULL;
    g_dns_v6_name = NULL;
}

static void test_byte_by_byte_and_4096_limit(void) {
    PROXY_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    const uint8_t tail[] = { 0xde, 0xad, 0xbe, 0xef };

    /* 1. Legitimate byte-by-byte trickle > 16 chunks (e.g., 64-byte header, 1 byte per chunk) MUST succeed. */
    const char *hdr = "HTTP/1.1 200 Connection established\r\nX-Test: byte-by-byte-ok\r\n\r\n";
    size_t hlen = strlen(hdr);
    CHECK(hlen > 16);
    mock_reset(30000);
    for (size_t i = 0; i < hlen; i++) mock_add_chunk(hdr + i, 1);
    mock_add_chunk(tail, sizeof(tail));
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == 0);
    CHECK(mock_remaining_bytes() == sizeof(tail));
    CHECK(memcmp(g_mock.rx + g_mock.rx_pos, tail, sizeof(tail)) == 0);

    /* 2. Exact 4096-byte header + binary tail succeeds, preserving tail untouched. */
    const char *pfx = "HTTP/1.1 200 OK\r\nX-Pad: ";
    size_t plen = strlen(pfx);
    uint8_t exact[4096 + sizeof(tail)];
    memcpy(exact, pfx, plen);
    memset(exact + plen, 'a', 4096 - plen - 4);
    memcpy(exact + 4092, "\r\n\r\n", 4);
    memcpy(exact + 4096, tail, sizeof(tail));

    mock_reset(30000);
    mock_add_chunk(exact, 2000);
    mock_add_chunk(exact + 2000, 2094); /* ends mid-terminator at 4094 ("\r\n") */
    mock_add_chunk(exact + 4094, 2 + sizeof(tail));
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == 0);
    CHECK(mock_remaining_bytes() == sizeof(tail));
    CHECK(memcmp(g_mock.rx + g_mock.rx_pos, tail, sizeof(tail)) == 0);

    /* 3. Over-limit 4097-byte header (terminator ends at 4097) MUST be rejected. */
    uint8_t over[4100];
    memcpy(over, pfx, plen);
    memset(over + plen, 'a', 4093 - plen);
    memcpy(over + 4093, "\r\n\r\n", 4);
    mock_reset(30000);
    mock_add_chunk(over, 2048);
    mock_add_chunk(over + 2048, 2049);
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == -1);
}

static void test_rejections_truncation_and_timeout_restoration(void) {
    PROXY_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    UINT8 ip6[16];
    make_ipv6("2001:db8::1", ip6);

    const char *bad[] = {
        "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 200\r\n\r\n",
        "HTTP/1.1 502 Bad Gateway\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\n\r\n",
        "HTTP/1.1 201 Created\r\n\r\n",     /* Windows strict 200 policy */
        "HTTP/1.1 204 No Content\r\n\r\n",  /* Windows strict 200 policy */
        "HTTP/1.1 2000 OK\r\n\r\n",
        "HTTP/1.1\r\nX-Fake: 200\r\n\r\n",
        "SSH-2.0 200\r\n\r\n",
        "HTTP/1.1 200 OK\r\n",              /* truncated before \r\n\r\n */
        ""                                  /* immediate EOF */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        mock_reset(30000);
        if (bad[i][0] != '\0') mock_add_chunk(bad[i], strlen(bad[i]));
        CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == -1);
        mock_reset(30000);
        if (bad[i][0] != '\0') mock_add_chunk(bad[i], strlen(bad[i]));
        CHECK(http_connect_v6(MOCK_SOCKET_FD, ip6, 443, &cfg) == -1);
    }

    /* Total deadline enforcement + SO_RCVTIMEO restoration:
     * 1) Slow chunks that finish BEFORE orig_timeout (1000ms): shortens SO_RCVTIMEO, then restores to 1000ms! */
    const char *hdr = "HTTP/1.1 200 OK\r\nX-Slow: yes\r\n\r\n";
    mock_reset(1000);
    g_mock.tick_step_per_peek = 200; /* 3 chunks -> 600ms total < 1000ms */
    mock_add_chunk(hdr, 10);
    mock_add_chunk(hdr + 10, 10);
    mock_add_chunk(hdr + 20, strlen(hdr) - 20);
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == 0);
    CHECK(g_mock.setsockopt_calls >= 2);           /* shortened during handshake AND restored */
    CHECK(g_mock.rcv_timeout_ms == 1000);          /* exact original timeout restored */

    /* 2) Slowloris exceeding total 1000ms budget (even though each single chunk arrives in 400ms < 1000ms):
     * MUST fail when total elapsed >= 1000ms AND restore SO_RCVTIMEO back to 1000ms! */
    mock_reset(1000);
    g_mock.tick_step_per_peek = 400;
    for (int i = 0; i < 10; i++) mock_add_chunk("X", 1);
    mock_add_chunk("\r\n\r\n", 4);
    CHECK(http_connect(MOCK_SOCKET_FD, make_ipv4("1.2.3.4"), 443, &cfg) == -1);
    CHECK(g_mock.peek_calls <= 3);                 /* stopped at deadline, did not stall */
    CHECK(g_mock.rcv_timeout_ms == 1000);          /* exact original timeout restored on failure */
}

static void test_real_posix_socketpair_peek(void) {
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    DWORD orig_to = 3000;
    CHECK(pb_test_setsockopt(fds[0], SOL_SOCKET, SO_RCVTIMEO, (const char *)&orig_to, (int)sizeof(orig_to)) == 0);

    const char *hdr = "HTTP/1.1 200 Connection established\r\nX-Kernel: ok\r\n\r\n";
    const uint8_t bin_tail[] = { 0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0xff, 0x00 };
    uint8_t wire[128];
    memcpy(wire, hdr, strlen(hdr));
    memcpy(wire + strlen(hdr), bin_tail, sizeof(bin_tail));
    CHECK(send(fds[1], wire, strlen(hdr) + sizeof(bin_tail), 0) == (ssize_t)(strlen(hdr) + sizeof(bin_tail)));

    PROXY_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    CHECK(http_connect(fds[0], make_ipv4("1.2.3.4"), 443, &cfg) == 0);

    /* Verify exact binary tail remains unread in the real kernel socket buffer */
    uint8_t got[sizeof(bin_tail)];
    ssize_t r = recv(fds[0], got, sizeof(got), 0);
    CHECK(r == (ssize_t)sizeof(bin_tail));
    CHECK(memcmp(got, bin_tail, sizeof(bin_tail)) == 0);

    /* Verify SO_RCVTIMEO remained intact */
    DWORD after_to = 0;
    int optlen = (int)sizeof(after_to);
    CHECK(pb_test_getsockopt(fds[0], SOL_SOCKET, SO_RCVTIMEO, (char *)&after_to, &optlen) == 0);
    CHECK(after_to == orig_to);

    close(fds[0]);
    close(fds[1]);
}

int main(void) {
    test_cross_chunk_splits_and_binary_tail();
    test_auth_domain_and_chain_next_hop_greeting();
    test_byte_by_byte_and_4096_limit();
    test_rejections_truncation_and_timeout_restoration();
    test_real_posix_socketpair_peek();
    printf("Windows pb_http.c host regression (macOS POSIX shim + mock/socketpair): ALL PASS (%d checks)\n", checks);
    return 0;
}
