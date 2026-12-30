// test_udp.c - the UDP relay (src\pb_udp.c, issue #182), no driver needed:
//   - the SOCKS5 UDP header that WinDivert puts into / takes out of a redirected datagram (IPv4, IPv4 with options, IPv6)
//   - the relay against a fake full-cone SOCKS5 proxy on loopback: every app socket gets its own association, replies
//     from any peer reach it with the peer's address, two sockets to one server get their own replies, a socket that
//     arrives with no spare ready rides the shared association, only the proxy may speak for a peer, editing the proxy
//     ends its associations
#include "pb_internal.h"
#include "pbtest.h"

/* ---- header helpers ---- */

static UINT8 pkt[MAXBUF];

static void test_headers(void)
{
    /* IPv4 with a 4-byte option, so the UDP header is not at offset 20 */
    memset(pkt, 0, sizeof pkt);
    PWINDIVERT_IPHDR ip = (PWINDIVERT_IPHDR)pkt;
    ip->HdrLength = 6; ip->Version = 4;
    ip->SrcAddr = inet_addr("192.168.1.10"); ip->DstAddr = inet_addr("1.2.3.4");
    PWINDIVERT_UDPHDR u = (PWINDIVERT_UDPHDR)(pkt + 24);
    u->SrcPort = htons(50000); u->DstPort = htons(3478); u->Length = htons(8 + 3);
    memcpy(pkt + 32, "abc", 3);
    UINT len = 35; ip->Length = htons((UINT16)len);

    CHECK(udp_hdr_insert(pkt, &len, ip, NULL, u) && len == 45 && ntohs(ip->Length) == 45 && ntohs(u->Length) == 21);
    UINT8 want4[10] = { 0, 0, 0, 1, 1, 2, 3, 4, 0x0D, 0x96 };   /* 1.2.3.4:3478 */
    CHECK(memcmp(pkt + 32, want4, 10) == 0 && memcmp(pkt + 42, "abc", 3) == 0);

    /* the reply from another peer: its address becomes the source, the header goes */
    UINT8 peer[10] = { 0, 0, 0, 1, 5, 6, 7, 8, 0x27, 0x0F };      /* 5.6.7.8:9999 */
    memcpy(pkt + 32, peer, 10);
    CHECK(udp_hdr_strip(pkt, &len, ip, NULL, u) && len == 35 && ntohs(ip->Length) == 35 && ntohs(u->Length) == 11);
    CHECK(ip->SrcAddr == inet_addr("5.6.7.8") && ntohs(u->SrcPort) == 9999 && memcmp(pkt + 32, "abc", 3) == 0);

    pkt[35] = SOCKS5_ATYP_IPV6;                                    /* an IPv6 header in an IPv4 packet: dropped */
    UINT l2 = len + 10; ip->Length = htons((UINT16)l2);
    CHECK(!udp_hdr_strip(pkt, &l2, ip, NULL, u));
    UINT big = MAXBUF - 5;                                         /* no room for the header: dropped */
    CHECK(!udp_hdr_insert(pkt, &big, ip, NULL, u) && big == MAXBUF - 5);
    UINT tiny = 30;                                                /* shorter than its own header: dropped */
    CHECK(!udp_hdr_strip(pkt, &tiny, ip, NULL, u));

    /* IPv6 */
    memset(pkt, 0, sizeof pkt);
    PWINDIVERT_IPV6HDR ip6 = (PWINDIVERT_IPV6HDR)pkt;
    UINT8 d6[16] = { 0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11 };
    memcpy(ip6->DstAddr, d6, 16);
    u = (PWINDIVERT_UDPHDR)(pkt + 40);
    u->DstPort = htons(443); u->Length = htons(8 + 2);
    memcpy(pkt + 48, "hi", 2);
    len = 50; ip6->Length = htons(10);
    CHECK(udp_hdr_insert(pkt, &len, NULL, ip6, u) && len == 72 && ntohs(ip6->Length) == 32 && ntohs(u->Length) == 32);
    CHECK(pkt[51] == SOCKS5_ATYP_IPV6 && memcmp(pkt + 52, d6, 16) == 0 && pkt[68] == 0x01 && pkt[69] == 0xBB && memcmp(pkt + 70, "hi", 2) == 0);
    CHECK(udp_hdr_strip(pkt, &len, NULL, ip6, u) && len == 50 && memcmp(ip6->SrcAddr, d6, 16) == 0 && ntohs(u->SrcPort) == 443 && memcmp(pkt + 48, "hi", 2) == 0);
}

/* ---- a fake SOCKS5 proxy: answers UDP ASSOCIATE with a fresh loopback UDP socket per association ---- */

#define MAX_ASSOC 8
static SOCKET g_listener;
static SOCKET g_tcp[MAX_ASSOC], g_udp[MAX_ASSOC];
static volatile LONG g_assoc_n;
static int g_max_accept;

static BOOL rx(SOCKET s, char* b, int n) { int got = 0; while (got < n) { int r = recv(s, b + got, n - got, 0); if (r <= 0) return FALSE; got += r; } return TRUE; }

static DWORD WINAPI fake_proxy(LPVOID arg)
{
    (void)arg;
    while (g_assoc_n < g_max_accept)
    {
        SOCKET c = accept(g_listener, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char b[16];
        if (!rx(c, b, 3)) { closesocket(c); continue; }              /* 05 01 00 */
        send(c, "\x05\x00", 2, 0);
        if (!rx(c, b, 10) || b[1] != SOCKS5_CMD_UDP_ASSOCIATE) { closesocket(c); continue; }
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = {0}; int al = sizeof a;
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(u, (struct sockaddr*)&a, sizeof a); getsockname(u, (struct sockaddr*)&a, &al);
        DWORD to = 2000; setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, (char*)&to, sizeof to);
        char rep[10] = { 5, 0, 0, 1, 127, 0, 0, 1 }; memcpy(rep + 8, &a.sin_port, 2);
        send(c, rep, 10, 0);
        g_tcp[g_assoc_n] = c; g_udp[g_assoc_n] = u;
        InterlockedIncrement(&g_assoc_n);
    }
    closesocket(g_listener);   /* later associations are refused */
    return 0;
}

static BOOL wait_assoc(int n) { for (int i = 0; i < 100 && g_assoc_n < n; i++) Sleep(50); return g_assoc_n >= n; }

/* One datagram on any association: which one, from where. */
static int fake_recv(char* buf, int* len, struct sockaddr_in* from)
{
    fd_set r; FD_ZERO(&r);
    for (int i = 0; i < g_assoc_n; i++) FD_SET(g_udp[i], &r);
    struct timeval tv = { 2, 0 };
    if (select(0, &r, NULL, NULL, &tv) <= 0) return -1;
    for (int i = 0; i < g_assoc_n; i++)
        if (FD_ISSET(g_udp[i], &r)) { int fl = sizeof *from; *len = recvfrom(g_udp[i], buf, 2048, 0, (struct sockaddr*)from, &fl); return i; }
    return -1;
}

static int hdr4(char* b, const char* ip, UINT16 port, const char* data)
{
    UINT32 a = inet_addr(ip); UINT16 p = htons(port);
    b[0] = b[1] = b[2] = 0; b[3] = SOCKS5_ATYP_IPV4; memcpy(b + 4, &a, 4); memcpy(b + 8, &p, 2);
    size_t n = strlen(data); memcpy(b + 10, data, n); return 10 + (int)n;
}

static SOCKET app_socket(UINT16* port, UINT32 peer, UINT16 peer_port, UINT32 cfg)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = {0}; int al = sizeof a;
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(s, (struct sockaddr*)&a, sizeof a); getsockname(s, (struct sockaddr*)&a, &al);
    *port = ntohs(a.sin_port);
    add_connection(*port, TRUE, htonl(INADDR_LOOPBACK), peer, peer_port, cfg, GetCurrentProcessId(), 0);   /* what the WinDivert thread records */
    return s;
}

/* What the WinDivert thread delivers to the relay: the datagram with the header of its real destination. */
static void app_send(SOCKET s, const char* ip, UINT16 port, const char* data)
{
    char b[256]; int n = hdr4(b, ip, port, data);
    struct sockaddr_in r = {0}; r.sin_family = AF_INET; r.sin_addr.s_addr = htonl(INADDR_LOOPBACK); r.sin_port = htons(LOCAL_UDP_RELAY_PORT);
    sendto(s, b, n, 0, (struct sockaddr*)&r, sizeof r);
}

/* What the app socket gets from the relay (the WinDivert thread would turn the header into the source address). */
static BOOL app_got(SOCKET s, const char* ip, UINT16 port, const char* data, DWORD wait_ms)
{
    DWORD to = wait_ms; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&to, sizeof to);
    char b[256], w[256]; struct sockaddr_in f; int fl = sizeof f;
    int n = recvfrom(s, b, sizeof b, 0, (struct sockaddr*)&f, &fl);
    int wn = hdr4(w, ip, port, data);
    return n == wn && memcmp(b, w, wn) == 0 && ntohs(f.sin_port) == LOCAL_UDP_RELAY_PORT;
}
static BOOL app_silent(SOCKET s) { DWORD to = 400; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&to, sizeof to); char b[256]; return recv(s, b, sizeof b, 0) == SOCKET_ERROR; }

static void proxy_reply(int assoc, const struct sockaddr_in* to, const char* ip, UINT16 port, const char* data)
{
    char b[256]; int n = hdr4(b, ip, port, data);
    sendto(g_udp[assoc], b, n, 0, (const struct sockaddr*)to, sizeof *to);
}

static DWORD WINAPI double_start_fn(LPVOID arg)
{
    volatile LONG *ok_count = (volatile LONG*)arg;
    if (ensure_udp_relay_started())
        InterlockedIncrement(ok_count);
    return 0;
}

static void test_relay(void)
{
    g_assoc_n = 0;
    g_listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la = {0}; int ll = sizeof la;
    la.sin_family = AF_INET; la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(g_listener, (struct sockaddr*)&la, sizeof la); getsockname(g_listener, (struct sockaddr*)&la, &ll); listen(g_listener, 8);
    g_max_accept = 3;   /* shared, the spare A takes, the spare B takes; then the proxy refuses, so D must share */
    HANDLE fp = CreateThread(NULL, 0, fake_proxy, NULL, 0, NULL);

    UINT32 cfg = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", ntohs(la.sin_port), "", "", FALSE);
    UINT32 rule_id = ProxyVane_AddRule("*", "*", "*", "*", RULE_PROTOCOL_UDP, RULE_ACTION_PROXY, cfg, FALSE);
    CHECK(cfg != 0 && rule_id != 0);
    running = TRUE;
    CHECK(ensure_udp_relay_started());
    CHECK(udp_relay_get_state() == UDP_RELAY_READY);
    CHECK(wait_assoc(2));                                          /* the shared association and one spare, made ahead */

    UINT32 peer1 = inet_addr("10.0.0.1");
    UINT16 pa, pb, pd;
    SOCKET A = app_socket(&pa, peer1, 5000, cfg);
    app_send(A, "10.0.0.1", 5000, "a1");
    char b[2048]; int n = 0; struct sockaddr_in sessA;
    int which = fake_recv(b, &n, &sessA);
    char w[256]; int wn = hdr4(w, "10.0.0.1", 5000, "a1");
    CHECK(which == 1 && n == wn && memcmp(b, w, wn) == 0);         /* A's own association (the spare), header intact */
    CHECK(udp_own_port(ntohs(sessA.sin_port)));                    /* WinDivert leaves the relay's own datagrams alone */

    proxy_reply(1, &sessA, "10.0.0.1", 5000, "r1");
    CHECK(app_got(A, "10.0.0.1", 5000, "r1", 2000));               /* the reply, with its sender */
    proxy_reply(1, &sessA, "10.0.0.2", 6000, "b1");
    CHECK(app_got(A, "10.0.0.2", 6000, "b1", 2000));               /* a peer A never sent to (#182) */

    /* Full-size loopback echo: 1472-byte client payload plus the 10-byte SOCKS5 UDP header. */
    char big[10 + 1472];
    memset(big, 0x5A, sizeof big);
    big[0] = big[1] = big[2] = 0; big[3] = SOCKS5_ATYP_IPV4;
    UINT32 bigIp = inet_addr("10.0.0.1"); UINT16 bigPort = htons(5000);
    memcpy(big + 4, &bigIp, 4); memcpy(big + 8, &bigPort, 2);
    struct sockaddr_in bigRelay = {0};
    bigRelay.sin_family = AF_INET; bigRelay.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bigRelay.sin_port = htons(LOCAL_UDP_RELAY_PORT);
    sendto(A, big, (int)sizeof big, 0, (struct sockaddr*)&bigRelay, sizeof bigRelay);
    which = fake_recv(b, &n, &sessA);
    CHECK(which == 1 && n == (int)sizeof big && memcmp(b, big, sizeof big) == 0);  /* request reached the proxy intact */
    sendto(g_udp[1], big, (int)sizeof big, 0, (struct sockaddr*)&sessA, sizeof sessA);
    DWORD bigTo = 2000; setsockopt(A, SOL_SOCKET, SO_RCVTIMEO, (char*)&bigTo, sizeof bigTo);
    struct sockaddr_in bigFrom; int bigFromLen = sizeof bigFrom;
    n = recvfrom(A, b, sizeof b, 0, (struct sockaddr*)&bigFrom, &bigFromLen);
    CHECK(n == (int)sizeof big && memcmp(b, big, sizeof big) == 0 && ntohs(bigFrom.sin_port) == LOCAL_UDP_RELAY_PORT); /* answer returned intact */

    SOCKET spoof = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);       /* only the proxy may speak for a peer */
    struct sockaddr_in sa = {0}; sa.sin_family = AF_INET; sa.sin_addr.s_addr = inet_addr("127.0.0.2");
    if (bind(spoof, (struct sockaddr*)&sa, sizeof sa) == 0)
    {
        n = hdr4(b, "10.0.0.3", 7000, "x");
        sendto(spoof, b, n, 0, (struct sockaddr*)&sessA, sizeof sessA);
        CHECK(app_silent(A));
    }
    closesocket(spoof);

    CHECK(wait_assoc(3));                                          /* the spare was refilled */
    SOCKET B = app_socket(&pb, peer1, 5000, cfg);                  /* a second socket to the same server */
    app_send(B, "10.0.0.1", 5000, "b");
    struct sockaddr_in sessB;
    which = fake_recv(b, &n, &sessB);
    CHECK(which == 2 && sessB.sin_port != sessA.sin_port);
    proxy_reply(2, &sessB, "10.0.0.1", 5000, "rB");
    CHECK(app_got(B, "10.0.0.1", 5000, "rB", 2000) && app_silent(A));   /* the reply goes to B only */

    Sleep(300);                                                    /* the refill was refused: no spare now */
    SOCKET D = app_socket(&pd, peer1, 5000, cfg);
    app_send(D, "10.0.0.1", 5000, "d1");
    struct sockaddr_in sessD;
    which = fake_recv(b, &n, &sessD);
    CHECK(which == 0);                                             /* sent at once, on the shared association */
    proxy_reply(0, &sessD, "10.0.0.1", 5000, "rD");
    CHECK(app_got(D, "10.0.0.1", 5000, "rD", 2000) && app_silent(A) && app_silent(B));
    proxy_reply(0, &sessD, "10.0.0.9", 5000, "?");
    CHECK(app_silent(D));                                          /* the shared one only matches the address D sent to */

    ProxyVane_EditProxyConfig(cfg, PROXY_TYPE_SOCKS5, "127.0.0.1", ntohs(la.sin_port), "", "", FALSE);
    DWORD to = 3000; setsockopt(g_tcp[1], SOL_SOCKET, SO_RCVTIMEO, (char*)&to, sizeof to);
    CHECK(recv(g_tcp[1], b, 1, 0) == 0);                           /* an edit ends the associations made with the old settings */

    CHECK(stop_udp_relay_thread(15000));
    running = FALSE;
    CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_STOPPED);
    CHECK(!udp_own_port(ntohs(sessA.sin_port)));
    closesocket(A); closesocket(B); closesocket(D);
    WaitForSingleObject(fp, 2000);
    CloseHandle(fp);
    for (int i = 0; i < g_assoc_n; i++) { closesocket(g_tcp[i]); closesocket(g_udp[i]); }
    g_assoc_n = 0;
    CHECK(ProxyVane_DeleteRule(rule_id));
    CHECK(ProxyVane_DeleteProxyConfig(cfg));
    CHECK(!any_socks5_config());
}

static void test_lifecycle(void)
{
    /* B2 + P0-3: clean initial state, ready event semantics, bind/worker failure,
     * concurrent double-start, repeated start/stop, hot-add/edit/delete, stop timeout */
    CHECK(!any_socks5_config());
    CHECK(udp_relay_thread == NULL);
    CHECK(udp_relay_get_state() == UDP_RELAY_STOPPED);
    udp_relay_set_test_hooks(FALSE, FALSE, 0);

    running = TRUE;
    CHECK(!ensure_udp_relay_started());                                   /* empty config: relay not started */
    CHECK(udp_relay_thread == NULL);

    UINT32 http_id = ProxyVane_AddProxyConfig(PROXY_TYPE_HTTP, "127.0.0.1", 18080, "", "", FALSE);
    CHECK(http_id != 0 && !ensure_udp_relay_started() && udp_relay_thread == NULL);

    /* Editing HTTP -> SOCKS5 while running starts the relay and waits for READY */
    CHECK(ProxyVane_EditProxyConfig(http_id, PROXY_TYPE_SOCKS5, "127.0.0.1", 18081, "", "", FALSE));
    CHECK(udp_relay_thread != NULL && udp_relay_get_state() == UDP_RELAY_READY);
    CHECK(stop_udp_relay_thread(8000));
    CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_STOPPED);

    /* Hooked bind failure: must report FALSE and not leave a live/dangling handle */
    udp_relay_set_test_hooks(TRUE, FALSE, 0);
    CHECK(!ensure_udp_relay_started());
    CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_FAILED);
    UINT32 start_stage = 0, start_code = 1;
    ProxyVane_GetLastStartError(&start_stage, &start_code);
    CHECK(start_stage == PB_START_STAGE_UDP_RELAY && start_code == 0); /* worker WSA error is not fabricable on this thread */

    /* Hooked worker-creation failure: must report FALSE and clean up sockets */
    udp_relay_set_test_hooks(FALSE, TRUE, 0);
    CHECK(!ensure_udp_relay_started());
    CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_FAILED);
    ProxyVane_GetLastStartError(&start_stage, &start_code);
    CHECK(start_stage == PB_START_STAGE_UDP_RELAY && start_code == 0);
    udp_relay_set_test_hooks(FALSE, FALSE, 0);

    /* Real port conflict: occupy LOCAL_UDP_RELAY_PORT and verify ensure_udp_relay_started returns FALSE */
    SOCKET blocker = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in ba = {0};
    ba.sin_family = AF_INET; ba.sin_addr.s_addr = htonl(INADDR_ANY); ba.sin_port = htons(LOCAL_UDP_RELAY_PORT);
    BOOL blocked = (bind(blocker, (struct sockaddr*)&ba, sizeof ba) == 0);
    if (blocked)
    {
        CHECK(!ensure_udp_relay_started());
        CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_FAILED);
        closesocket(blocker);
        /* Once port is freed, restart must reach READY cleanly */
        CHECK(ensure_udp_relay_started());
        CHECK(udp_relay_thread != NULL && udp_relay_get_state() == UDP_RELAY_READY);
        CHECK(stop_udp_relay_thread(8000));
        CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_STOPPED);
    }
    else closesocket(blocker);

    /* Repeated start/stop cycles */
    for (int i = 0; i < 3; i++)
    {
        CHECK(ensure_udp_relay_started());
        CHECK(udp_relay_thread != NULL && udp_relay_get_state() == UDP_RELAY_READY);
        CHECK(stop_udp_relay_thread(8000));
        CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_STOPPED);
    }

    /* Concurrent double-start: both callers succeed and only one thread handle is kept */
    {
        volatile LONG ok_count = 0;
        HANDLE t1 = CreateThread(NULL, 0, double_start_fn, (LPVOID)&ok_count, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, double_start_fn, (LPVOID)&ok_count, 0, NULL);
        WaitForSingleObject(t1, 8000);
        WaitForSingleObject(t2, 8000);
        CloseHandle(t1); CloseHandle(t2);
        CHECK(ok_count == 2 && udp_relay_thread != NULL && udp_relay_get_state() == UDP_RELAY_READY);
        CHECK(stop_udp_relay_thread(8000));
        CHECK(udp_relay_thread == NULL);
    }

    /* Stop timeout: retain handle, refuse new start while still exiting, then finish cleanly */
    udp_relay_set_test_hooks(FALSE, FALSE, 600);
    CHECK(ensure_udp_relay_started());
    HANDLE retained = udp_relay_thread;
    CHECK(retained != NULL && !stop_udp_relay_thread(100));
    CHECK(udp_relay_thread == retained && udp_relay_get_state() == UDP_RELAY_FAILED);
    CHECK(!ensure_udp_relay_started());
    CHECK(stop_udp_relay_thread(5000));
    CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_STOPPED);
    udp_relay_set_test_hooks(FALSE, FALSE, 0);

    /* Delete all SOCKS5 then hot-add a new SOCKS5 while running */
    CHECK(ProxyVane_DeleteProxyConfig(http_id));
    CHECK(!any_socks5_config());
    UINT32 s_id = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 18082, "", "", FALSE);
    CHECK(s_id != 0 && udp_relay_thread != NULL && udp_relay_get_state() == UDP_RELAY_READY);
    CHECK(stop_udp_relay_thread(8000));
    running = FALSE;
    CHECK(udp_relay_thread == NULL && udp_relay_get_state() == UDP_RELAY_STOPPED);
    CHECK(ProxyVane_DeleteProxyConfig(s_id));
    CHECK(!any_socks5_config());
}

int main(void)
{
    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
    InitializeSRWLock(&lock);
    test_headers();
    test_relay();
    test_lifecycle();
    return pbtest_done("test_udp");
}
