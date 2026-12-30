#!/usr/bin/env bash
# Minimal macOS-host C11 regression for the REAL Windows/src/pb_http.c.
# Uses an ephemeral POSIX Win32 shim (not a Windows MSVC/Winsock2/WinDivert runtime test).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/pb-windows-http-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

SHIM="$TMP/win32_shim"
mkdir -p "$SHIM"
cat > "$SHIM/windows.h" <<'EOF'
#ifndef PB_HTTP_WIN32_SHIM_H
#define PB_HTTP_WIN32_SHIM_H
#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

typedef int BOOL;
#define TRUE 1
#define FALSE 0
typedef uint8_t BYTE;
typedef uint8_t UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef unsigned int UINT;
typedef uint32_t DWORD;
typedef int32_t LONG;
typedef int64_t LONG64;
typedef uint64_t ULONGLONG;
typedef int SOCKET;
typedef void *HANDLE;
typedef void *LPVOID;
typedef void *HINSTANCE;
typedef struct { int unused; } SRWLOCK;

#define WINAPI
#define __forceinline inline
#define __declspec(x) _PB_DECLSPEC_##x
#define _PB_DECLSPEC_thread _Thread_local
#define _PB_DECLSPEC_dllexport
#define _PB_DECLSPEC_dllimport
#define _TRUNCATE ((size_t)-1)

static inline LONG InterlockedOr(volatile LONG *p, LONG v) { return __atomic_fetch_or(p, v, __ATOMIC_SEQ_CST); }
static inline LONG InterlockedAnd(volatile LONG *p, LONG v) { return __atomic_fetch_and(p, v, __ATOMIC_SEQ_CST); }
static inline size_t strnlen_s(const char *s, size_t maxn) {
    size_t n = 0;
    if (!s) return 0;
    while (n < maxn && s[n] != '\0') n++;
    return n;
}
static inline int strcpy_s(char *dst, size_t dstsz, const char *src) {
    if (!dst || !src || dstsz == 0) return 1;
    snprintf(dst, dstsz, "%s", src);
    return 0;
}
static inline int strncpy_s(char *dst, size_t dstsz, const char *src, size_t count) {
    size_t n;
    if (!dst || !src || dstsz == 0) return 1;
    n = (count == _TRUNCATE) ? strnlen_s(src, dstsz - 1) : strnlen_s(src, count);
    if (n >= dstsz) n = dstsz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return 0;
}

ULONGLONG pb_test_get_tick_count64(void);
int pb_test_getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen);
int pb_test_setsockopt(SOCKET s, int level, int optname, const char *optval, int optlen);
int pb_test_send(SOCKET s, const char *buf, int len, int flags);
int pb_test_recv(SOCKET s, char *buf, int len, int flags);

#define GetTickCount64 pb_test_get_tick_count64
#ifdef PB_HTTP_UNDER_TEST
#define getsockopt pb_test_getsockopt
#define setsockopt pb_test_setsockopt
#define send pb_test_send
#define recv pb_test_recv
#endif
#endif
EOF
: > "$SHIM/winsock2.h"
: > "$SHIM/ws2tcpip.h"
: > "$SHIM/mstcpip.h"
: > "$SHIM/iphlpapi.h"
: > "$SHIM/psapi.h"
: > "$SHIM/winsvc.h"
cat > "$SHIM/windivert.h" <<'EOF'
typedef void *PWINDIVERT_IPHDR;
typedef void *PWINDIVERT_IPV6HDR;
typedef void *PWINDIVERT_UDPHDR;
EOF

cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Wno-unknown-pragmas -DPB_HTTP_UNDER_TEST -I"$SHIM" \
  -c "$ROOT/Windows/src/pb_http.c" -o "$TMP/pb_http.o"
cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Wno-unknown-pragmas -I"$SHIM" \
  -c "$ROOT/Windows/tests/test_http_connect_host.c" -o "$TMP/test_http_connect_host.o"
cc "$TMP/pb_http.o" "$TMP/test_http_connect_host.o" -o "$TMP/test_http_connect_host"
"$TMP/test_http_connect_host"
