// test_engine.c - the rule engine, linked from the real core sources (no driver is opened, no packet is captured):
//   - a rule's host part: IP entries OR domain entries (names come from the DNS snoop cache), IPv4 and IPv6
//   - ports still AND with hosts, wildcard-process rules, EditRule
//   - the per-rule "also proxy localhost" flag
//   - the main switch: paused = nothing is proxied or blocked for new connections
#include "pb_internal.h"
#include "pbtest.h"

static UINT32 ip4(const char* s) { struct in_addr a; inet_pton(AF_INET, s, &a); return a.S_un.S_addr; }
static RuleAction m4(const char* proc, const char* ip, int port) { UINT32 id = 0; return match_rule(proc, ip4(ip), (UINT16)port, FALSE, &id); }
static RuleAction m6(const char* proc, const char* ip, int port) { UINT8 a[16]; inet_pton(AF_INET6, ip, a); UINT32 id = 0; return match_rule_v6(proc, a, (UINT16)port, FALSE, &id); }

struct SnapRaceCtx { volatile LONG stop; UINT32 base_id; volatile LONG bad; volatile LONG reads; };
struct MatchRelayRaceCtx { volatile LONG stop; volatile LONG bad; volatile LONG ok_v4t; volatile LONG ok_v4u; volatile LONG ok_v6t; volatile LONG ok_v6u; };

static DWORD WINAPI match_relay_reader_fn(LPVOID arg)
{
    struct MatchRelayRaceCtx *c = (struct MatchRelayRaceCtx*)arg;
    UINT8 dst6[16];
    inet_pton(AF_INET6, "2001:db8::1", dst6);
    UINT32 dst4 = ip4("8.8.8.8");
    PROXY_CONFIG hs[MAX_CHAIN_HOPS];
    int nh = 0;
    while (!c->stop)
    {
        UINT32 id = 0;
        if (match_rule_resolved("race.exe", dst4, 443, FALSE, &id) == RULE_ACTION_PROXY)
        {
            if (id == 0 || !proxy_route_snapshot_for_relay(id, hs, &nh) || nh < 1) InterlockedIncrement(&c->bad);
            else InterlockedIncrement(&c->ok_v4t);
        }
        id = 0;
        if (match_rule_resolved("race.exe", dst4, 443, TRUE, &id) == RULE_ACTION_PROXY)
        {
            if (id == 0 || !proxy_route_snapshot_for_relay(id, hs, &nh) || nh < 1) InterlockedIncrement(&c->bad);
            else InterlockedIncrement(&c->ok_v4u);
        }
        id = 0;
        if (match_rule_v6_resolved("race.exe", dst6, 443, FALSE, &id) == RULE_ACTION_PROXY)
        {
            if (id == 0 || !proxy_route_snapshot_for_relay(id, hs, &nh) || nh < 1) InterlockedIncrement(&c->bad);
            else InterlockedIncrement(&c->ok_v6t);
        }
        id = 0;
        if (match_rule_v6_resolved("race.exe", dst6, 443, TRUE, &id) == RULE_ACTION_PROXY)
        {
            if (id == 0 || !proxy_route_snapshot_for_relay(id, hs, &nh) || nh < 1) InterlockedIncrement(&c->bad);
            else InterlockedIncrement(&c->ok_v6u);
        }
    }
    return 0;
}
static DWORD WINAPI snap_reader_fn(LPVOID arg)
{
    struct SnapRaceCtx *c = (struct SnapRaceCtx*)arg;
    PROXY_CONFIG snap, hs[MAX_CHAIN_HOPS], all[MAX_PROXY_CONFIGS];
    int nh = 0;
    while (!c->stop)
    {
        if (proxy_get_snapshot(c->base_id, &snap))
        {
            if (snap.config_id != c->base_id || (snap.port != 5101 && snap.port != 5111) ||
                (snap.type != PROXY_TYPE_SOCKS5 && snap.type != PROXY_TYPE_HTTP))
                InterlockedIncrement(&c->bad);
        }
        if (proxy_route_snapshot(c->base_id, hs, &nh))
        {
            if (nh < 1 || nh > MAX_CHAIN_HOPS || hs[0].port == 0)
                InterlockedIncrement(&c->bad);
        }
        int n = proxy_snapshot_all(all);
        if (n < 0 || n > MAX_PROXY_CONFIGS) InterlockedIncrement(&c->bad);
        (void)is_proxy_server_endpoint(ip4("127.0.0.1"), 5101);
        (void)any_socks5_config();
        InterlockedIncrement(&c->reads);
    }
    return 0;
}

int main(void)
{
    /* A no-driver failure still exposes the exact Start stage/code through the optional export. */
    running = TRUE;
    CHECK(!ProxyVane_Start());
    UINT32 start_stage = 0, start_code = 0;
    ProxyVane_GetLastStartError(&start_stage, &start_code);
    CHECK(start_stage == PB_START_STAGE_ALREADY_RUNNING && start_code == 0);
    running = FALSE;

    dns_cache_init();
    /* names the DNS tap "learned" */
    dns_cache_store(ip4("140.82.112.3"), "github.com");
    dns_cache_store(ip4("142.250.1.1"), "www.google.com");
    dns_cache_store(ip4("10.9.9.9"), "intranet.corp");
    { UINT8 a6[16]; inet_pton(AF_INET6, "2606:4700::1111", a6); dns_cache_store_v6(a6, "github.com"); }

    /* 1. IP list AND domain list set on one rule: either is enough (it used to need both) */
    UINT32 a = ProxyVane_AddRule("chrome.exe", "10.*.*.*", "*", "github.com;*.google.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(a != 0);
    CHECK(m4("chrome.exe", "10.1.2.3", 443)      == RULE_ACTION_PROXY);    /* IP entry only (name unknown)             */
    CHECK(m4("chrome.exe", "10.9.9.9", 443)      == RULE_ACTION_PROXY);    /* IP entry; name intranet.corp not listed  */
    CHECK(m4("chrome.exe", "140.82.112.3", 443)  == RULE_ACTION_PROXY);    /* domain entry only (public IP)            */
    CHECK(m4("chrome.exe", "142.250.1.1", 80)    == RULE_ACTION_PROXY);    /* wildcard domain entry                    */
    CHECK(m4("chrome.exe", "8.8.8.8", 443)       == RULE_ACTION_DIRECT);   /* neither                                  */
    CHECK(m4("chrome.exe", "93.184.216.34", 443) == RULE_ACTION_DIRECT);   /* unknown name, not in the IP list         */
    CHECK(m4("firefox.exe", "10.1.2.3", 443)     == RULE_ACTION_DIRECT);   /* another process is unaffected            */
    ProxyVane_DeleteRule(a);

    /* 2. domains only (IP side "*"): an IP-only match must not leak in */
    UINT32 b = ProxyVane_AddRule("chrome.exe", "*", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "140.82.112.3", 443) == RULE_ACTION_PROXY);
    CHECK(m4("chrome.exe", "142.250.1.1", 443)  == RULE_ACTION_DIRECT);
    CHECK(m4("chrome.exe", "10.1.2.3", 443)     == RULE_ACTION_DIRECT);
    ProxyVane_DeleteRule(b);

    /* 3. IPs only (domain side "*") */
    UINT32 c = ProxyVane_AddRule("chrome.exe", "192.168.*.*;10.0.0.1", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "192.168.4.4", 1)  == RULE_ACTION_PROXY);
    CHECK(m4("chrome.exe", "10.0.0.1", 1)     == RULE_ACTION_PROXY);
    CHECK(m4("chrome.exe", "140.82.112.3", 1) == RULE_ACTION_DIRECT);
    ProxyVane_DeleteRule(c);

    /* 4. everything wildcard matches every host; ports still AND with hosts */
    UINT32 d = ProxyVane_AddRule("chrome.exe", "*", "443", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_BLOCK);
    CHECK(m4("chrome.exe", "8.8.8.8", 80)  == RULE_ACTION_DIRECT);
    ProxyVane_DeleteRule(d);
    UINT32 e = ProxyVane_AddRule("chrome.exe", "10.*.*.*", "443", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "140.82.112.3", 443) == RULE_ACTION_PROXY && m4("chrome.exe", "140.82.112.3", 80) == RULE_ACTION_DIRECT);
    CHECK(m4("chrome.exe", "10.5.5.5", 443)     == RULE_ACTION_PROXY && m4("chrome.exe", "10.5.5.5", 80)      == RULE_ACTION_DIRECT);
    ProxyVane_DeleteRule(e);

    /* 5. a wildcard-process rule with filters uses the same either-or logic */
    UINT32 f = ProxyVane_AddRule("*", "10.*.*.*", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(m4("anything.exe", "140.82.112.3", 443) == RULE_ACTION_BLOCK);
    CHECK(m4("anything.exe", "10.2.3.4", 443)     == RULE_ACTION_BLOCK);
    CHECK(m4("anything.exe", "8.8.8.8", 443)      == RULE_ACTION_DIRECT);
    ProxyVane_DeleteRule(f);

    /* 6. IPv6: address entry OR domain entry */
    UINT32 g6 = ProxyVane_AddRule("chrome.exe", "2001:db8::/32", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m6("chrome.exe", "2001:db8::1", 443)     == RULE_ACTION_PROXY);    /* address entry */
    CHECK(m6("chrome.exe", "2606:4700::1111", 443) == RULE_ACTION_PROXY);    /* domain entry (learned AAAA) */
    CHECK(m6("chrome.exe", "2a00:1450::1", 443)    == RULE_ACTION_DIRECT);
    ProxyVane_DeleteRule(g6);

    /* 7. EditRule works with the new matching */
    UINT32 h = ProxyVane_AddRule("chrome.exe", "10.*.*.*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("chrome.exe", "140.82.112.3", 1) == RULE_ACTION_DIRECT);
    CHECK(ProxyVane_EditRule(h, "chrome.exe", "10.*.*.*", "*", "github.com", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE));
    CHECK(m4("chrome.exe", "140.82.112.3", 1) == RULE_ACTION_PROXY && m4("chrome.exe", "10.1.1.1", 1) == RULE_ACTION_PROXY);
    ProxyVane_DeleteRule(h);

    /* 8. per-rule "also proxy localhost": match_rule reports the matched rule's flag */
    UINT32 l1 = ProxyVane_AddRule("browser.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, TRUE);
    UINT32 l2 = ProxyVane_AddRule("curl.exe",    "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    CHECK(m4("browser.exe", "127.0.0.1", 8080) == RULE_ACTION_PROXY && g_tl_rule_localhost == TRUE);
    CHECK(m4("curl.exe",    "127.0.0.1", 8080) == RULE_ACTION_PROXY && g_tl_rule_localhost == FALSE);
    CHECK(ProxyVane_EditRule(l2, "curl.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, TRUE));
    CHECK(m4("curl.exe", "127.0.0.1", 8080) == RULE_ACTION_PROXY && g_tl_rule_localhost == TRUE);
    CHECK(m4("other.exe", "127.0.0.1", 8080) == RULE_ACTION_DIRECT && g_tl_rule_localhost == FALSE);   /* no rule: no flag */
    ProxyVane_DeleteRule(l1); ProxyVane_DeleteRule(l2);

    /* 9. main switch: paused = no rule applies to new connections; enabling restores them */
    UINT32 p1 = ProxyVane_AddRule("chrome.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, 0, FALSE);
    UINT32 p2 = ProxyVane_AddRule("curl.exe",   "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(g_proxy_enabled == TRUE);                                            /* on by default */
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_PROXY && m4("curl.exe", "8.8.8.8", 443) == RULE_ACTION_BLOCK);
    ProxyVane_SetEnabled(FALSE);
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_DIRECT);             /* proxy rule paused */
    CHECK(m4("curl.exe",   "8.8.8.8", 443) == RULE_ACTION_DIRECT);             /* block rule paused too */
    { UINT8 a6[16] = {0x20, 0x01, 0x0d, 0xb8}; UINT32 idv = 77; CHECK(match_rule_v6("chrome.exe", a6, 443, FALSE, &idv) == RULE_ACTION_DIRECT && idv == 0); }
    ProxyVane_SetEnabled(FALSE);                                              /* idempotent */
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_DIRECT);
    ProxyVane_SetEnabled(TRUE);
    CHECK(m4("chrome.exe", "8.8.8.8", 443) == RULE_ACTION_PROXY && m4("curl.exe", "8.8.8.8", 443) == RULE_ACTION_BLOCK);
    ProxyVane_DeleteRule(p1); ProxyVane_DeleteRule(p2);

    /* 10. rule list housekeeping: disabled rules are skipped; deleted rules are gone */
    UINT32 x = ProxyVane_AddRule("zzz.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_BLOCK, 0, FALSE);
    CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_BLOCK);
    ProxyVane_DisableRule(x); CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_DIRECT);
    ProxyVane_EnableRule(x);  CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_BLOCK);
    ProxyVane_DeleteRule(x);  CHECK(m4("zzz.exe", "8.8.8.8", 1) == RULE_ACTION_DIRECT);

    /* the GUI offers 32 proxy servers, so the engine must accept 32 (and refuse a 33rd, not overflow) */
    { UINT32 ids[40]; int got = 0;
      for (int i = 0; i < 40; i++) { ids[i] = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", (UINT16)(2000 + i), NULL, NULL, TRUE); if (ids[i]) got++; }
      CHECK(MAX_PROXY_CONFIGS == 32 && got == 32 && ids[31] != 0 && ids[32] == 0);
      for (int i = 0; i < 40; i++) if (ids[i]) ProxyVane_DeleteProxyConfig(ids[i]);
      CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_HTTP, "127.0.0.1", 3000, NULL, NULL, FALSE) != 0);   /* room again after deleting */
    }

    /* a proxy or chain that is gone: its rules go direct, never through another proxy. id 0 still means "the first proxy" */
    { UINT32 only = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 4100, NULL, NULL, TRUE);
      UINT32 gone = ProxyVane_AddRule("gone.exe",  "*", "*", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 987654, FALSE);
      UINT32 first = ProxyVane_AddRule("first.exe", "*", "*", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 0, FALSE);
      CHECK(only && gone && first);
      CHECK(find_proxy_config(987654) == NULL && find_proxy_config(0) != NULL);                       /* no silent switch to another proxy */
      CHECK(usable_action(RULE_ACTION_PROXY, 987654, FALSE) == RULE_ACTION_DIRECT);
      CHECK(usable_action(RULE_ACTION_PROXY, 0, FALSE) == RULE_ACTION_PROXY && usable_action(RULE_ACTION_PROXY, only, FALSE) == RULE_ACTION_PROXY);
      CHECK(usable_action(RULE_ACTION_BLOCK, 987654, FALSE) == RULE_ACTION_BLOCK);                   /* only PROXY verdicts are touched */
      ProxyVane_DeleteRule(gone); ProxyVane_DeleteRule(first); ProxyVane_DeleteProxyConfig(only);
    }

    /* proxy chains (issue #202): 2 to 6 existing plain proxies, listed by id, in order */
    { UINT32 h1 = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 4001, NULL, NULL, TRUE);
      UINT32 h2 = ProxyVane_AddProxyConfig(PROXY_TYPE_HTTP,   "127.0.0.1", 4002, NULL, NULL, FALSE);
      char list[64], more[160];
      snprintf(list, sizeof list, "%u,%u", h2, h1);
      UINT32 ch = ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, list, 0, NULL, NULL, FALSE);   /* the port is ignored */
      CHECK(h1 && h2 && ch);
      PROXY_CONFIG* hops[MAX_CHAIN_HOPS];
      CHECK(proxy_route(find_proxy_config(ch), hops) == 2 && hops[0]->config_id == h2 && hops[1]->config_id == h1);   /* the order is kept */
      char d[300]; proxy_describe(find_proxy_config(ch), d, sizeof d);
      CHECK(strncmp(d, "CHAIN 127.0.0.1:4002 > 127.0.0.1:4001", 38) == 0);
      /* what a chain cannot be */
      snprintf(more, sizeof more, "%u", h1);                       CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* one proxy      */
      snprintf(more, sizeof more, "%u,99999", h1);                 CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* unknown proxy  */
      snprintf(more, sizeof more, "%u,%u", h1, ch);                CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* a chain inside */
      snprintf(more, sizeof more, "%u,,%u", h1, h2);               CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* empty entry    */
      snprintf(more, sizeof more, "%u,%u,", h1, h2);               CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);   /* trailing comma */
      snprintf(more, sizeof more, "%u,%u,%u,%u,%u,%u,%u", h1, h2, h1, h2, h1, h2, h1);
      CHECK(ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) == 0);                                                                  /* seven proxies  */
      snprintf(more, sizeof more, "%u,%u,%u,%u,%u,%u", h1, h2, h1, h2, h1, h2);
      UINT32 six = ProxyVane_AddProxyConfig(PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE);
      CHECK(six != 0 && proxy_route(find_proxy_config(six), hops) == 6);                                                                                     /* six is the most */
      /* a chain is edited like a proxy, but never into itself */
      snprintf(more, sizeof more, "%u,%u", h1, ch);                CHECK(!ProxyVane_EditProxyConfig(ch, PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE));
      snprintf(more, sizeof more, "%u,%u", h1, h2);                CHECK(ProxyVane_EditProxyConfig(ch, PROXY_TYPE_CHAIN, more, 0, NULL, NULL, FALSE) && find_proxy_config(ch)->chain[0] == h1);
      /* TCP rules may use a chain, UDP rules that use one go direct (a chain carries no UDP) */
      UINT32 r = ProxyVane_AddRule("chain.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, ch, FALSE);
      { UINT32 id = 0;
        CHECK(match_rule("chain.exe", ip4("8.8.8.8"), 443, FALSE, &id) == RULE_ACTION_PROXY && id == ch);
        CHECK(usable_action(RULE_ACTION_PROXY, ch, FALSE) == RULE_ACTION_PROXY);
        CHECK(usable_action(RULE_ACTION_PROXY, ch, TRUE)  == RULE_ACTION_DIRECT);                    /* a chain carries no UDP */
        CHECK(usable_action(RULE_ACTION_PROXY, h1, TRUE)  == RULE_ACTION_PROXY); }                   /* a SOCKS5 proxy does */
      ProxyVane_DeleteRule(r);
      /* a deleted hop makes the chain unusable: no route, the connection is dropped instead of skipping it */
      ProxyVane_DeleteProxyConfig(h2);
      CHECK(proxy_route(find_proxy_config(ch), hops) == 0);
      ProxyVane_DeleteProxyConfig(six); ProxyVane_DeleteProxyConfig(ch); ProxyVane_DeleteProxyConfig(h1);
    }

    /* C2: concurrent proxy snapshot access while mutating Add/Edit/Delete must never tear or crash */
    {
        struct SnapRaceCtx ctx = { 0, 0, 0, 0 };
        UINT32 h1 = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 5101, NULL, NULL, TRUE);
        UINT32 h2 = ProxyVane_AddProxyConfig(PROXY_TYPE_HTTP,   "127.0.0.1", 5102, NULL, NULL, FALSE);
        ctx.base_id = h1;
        /* Single-threaded sanity checks for snapshot helpers */
        {
            PROXY_CONFIG snap;
            PROXY_CONFIG hs[MAX_CHAIN_HOPS];
            int nh = 0;
            CHECK(proxy_get_snapshot(h1, &snap) && snap.config_id == h1 && snap.port == 5101 && snap.type == PROXY_TYPE_SOCKS5);
            CHECK(proxy_route_snapshot(h1, hs, &nh) && nh == 1 && hs[0].port == 5101);
            CHECK(is_proxy_server_endpoint(ip4("127.0.0.1"), 5101));
            CHECK(!is_proxy_server_endpoint(ip4("127.0.0.1"), 5999));
            CHECK(any_socks5_config());
        }
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, snap_reader_fn, &ctx, 0, NULL);
        for (int iter = 0; iter < 500; iter++)
        {
            ProxyVane_EditProxyConfig(h1, (iter & 1) ? PROXY_TYPE_HTTP : PROXY_TYPE_SOCKS5, "127.0.0.1", (iter & 1) ? 5111 : 5101, NULL, NULL, TRUE);
            UINT32 tmp = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", (UINT16)(5200 + (iter % 10)), NULL, NULL, FALSE);
            if (tmp) ProxyVane_DeleteProxyConfig(tmp);
        }
        ctx.stop = 1;
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(ctx.bad == 0 && ctx.reads > 0);
        ProxyVane_DeleteProxyConfig(h2);
        ProxyVane_DeleteProxyConfig(h1);
    }

    /* P0-2: concurrent match_rule*_resolved -> proxy_route_snapshot_for_relay (IPv4/IPv6 TCP+UDP)
     * across rapid add -> rule swap -> delete must never hand out id=0 or lose the matched route */
    {
        struct MatchRelayRaceCtx mctx = { 0 };
        UINT32 keep = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 5300, NULL, NULL, TRUE);
        UINT32 rid = ProxyVane_AddRule("race.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, keep, FALSE);
        CHECK(keep != 0 && rid != 0);
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, match_relay_reader_fn, &mctx, 0, NULL);
        for (int iter = 0; iter < 300; iter++)
        {
            UINT32 next_id = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", (UINT16)(5301 + (iter % 16)), NULL, NULL, FALSE);
            if (next_id)
            {
                ProxyVane_EditRule(rid, "race.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, next_id, FALSE);
                ProxyVane_DeleteProxyConfig(next_id);
            }
            ProxyVane_EditRule(rid, "race.exe", "*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, keep, FALSE);
        }
        mctx.stop = 1;
        WaitForMultipleObjects(4, th, TRUE, 5000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CHECK(mctx.bad == 0 && (mctx.ok_v4t + mctx.ok_v4u + mctx.ok_v6t + mctx.ok_v6u) > 0);
        /* Explicit fallback semantics: when proxy is deleted, new match sees DIRECT,
         * while relay snapshot for the just-retired ID still succeeds inside grace period. */
        UINT32 retire_id = ProxyVane_AddProxyConfig(PROXY_TYPE_SOCKS5, "127.0.0.1", 5399, NULL, NULL, FALSE);
        CHECK(retire_id != 0 && ProxyVane_DeleteProxyConfig(retire_id));
        PROXY_CONFIG r_hops[MAX_CHAIN_HOPS]; int r_nh = 0;
        CHECK(!proxy_route_snapshot(retire_id, r_hops, &r_nh));
        CHECK(proxy_route_snapshot_for_relay(retire_id, r_hops, &r_nh) && r_nh == 1 && r_hops[0].port == 5399);
        ProxyVane_DeleteRule(rid);
        ProxyVane_DeleteProxyConfig(keep);
    }

    /* WinDivert SCM path normalization & foreign/stale detection */
    CHECK(pb_windivert_paths_match(
        L"C:\\Program Files\\ProxyVane\\WinDivert64.sys",
        L"c:/program files/proxyvane/windivert64.sys"));
    CHECK(pb_windivert_paths_match(
        L"\\??\\C:\\Program Files\\ProxyVane\\WinDivert64.sys",
        L"C:\\Program Files\\ProxyVane\\WinDivert64.sys"));
    CHECK(pb_windivert_paths_match(
        L"\"\\\\?\\C:\\Program Files\\ProxyVane\\WinDivert64.sys\"",
        L"C:\\Program Files\\ProxyVane\\WinDivert64.sys"));
    CHECK(!pb_windivert_paths_match(
        L"\\??\\C:\\miHoYo\\GIML\\Core\\windivert\\WinDivert64.sys",
        L"C:\\Program Files\\ProxyVane\\WinDivert64.sys"));
    CHECK(!pb_windivert_paths_match(NULL, L"C:\\Program Files\\ProxyVane\\WinDivert64.sys"));
    CHECK(!pb_windivert_paths_match(L"", L"C:\\Program Files\\ProxyVane\\WinDivert64.sys"));

    return pbtest_done("test_engine");
}
