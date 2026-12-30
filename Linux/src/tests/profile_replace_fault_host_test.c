// Host-portable fault-injection test verifying the exact ProxyVane_ReplaceProfileEx /
// incremental sync_locked / pb_bpf_sync failure & uncertain state machine contracts without libbpf.
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ProxyVane.h"
#include "../pb_internal.h"
#include "../pb_bpf.h"
#include "../pb_dns.h"
#include "../../profile/pb_profile.h"

/* Stubs for Linux-only relay/proc/bpf symbols so ProxyVane.c compiles and links on macOS/Linux hosts
 * without a kernel BTF/libbpf toolchain; tests execute real ProxyVane.c logic directly. */
static int g_sync_call = 0, g_fail_from = 0, g_fail_until = 0;
int pb_bpf_start(const struct pb_bpf_cfg *cfg, pb_event_cb cb) { (void)cfg; (void)cb; return -1; }
void pb_bpf_detach(void) {}
void pb_bpf_stop(void) {}
void pb_bpf_set_flags(bool log, bool dns_via_proxy) { (void)log; (void)dns_via_proxy; }
void pb_bpf_set_paused(bool paused) { (void)paused; }
int pb_bpf_sync(const struct pb_rule_view *v, size_t n) {
    (void)v; (void)n;
    int c = ++g_sync_call;
    if (g_fail_from > 0 && c >= g_fail_from && c <= g_fail_until) return -1;
    return 0;
}
void pb_bpf_learn(const struct pb_orig *o, const char *exe_path, const struct pb_rule_view *v, size_t n) { (void)o; (void)exe_path; (void)v; (void)n; }
void pb_bpf_set_exempt(const uint32_t *tgids, size_t n) { (void)tgids; (void)n; }
bool pb_bpf_exe_path(uint32_t dev, uint64_t ino, char *out, size_t n) { (void)dev; (void)ino; (void)out; (void)n; return false; }
/* Simulated in-memory dom_hit map to verify stale-only pruning with zero transient BLOCK drops. */
#define SIM_DOM_CAP 128
static struct { uint32_t rule; uint32_t ip; bool used; } g_dom[SIM_DOM_CAP];
static int g_dom_clear_calls = 0;
static bool g_watch_active = false;
static uint32_t g_watch_rule = 0, g_watch_ip = 0;
static int g_watch_deleted_count = 0;

static bool sim_dom_has(uint32_t rule_idx, uint32_t ip_host) {
    for (int i = 0; i < SIM_DOM_CAP; i++)
        if (g_dom[i].used && g_dom[i].rule == rule_idx && g_dom[i].ip == ip_host) return true;
    return false;
}
static void sim_dom_reset(void) {
    memset(g_dom, 0, sizeof g_dom);
    g_dom_clear_calls = 0;
    g_watch_active = false;
    g_watch_deleted_count = 0;
}
void pb_bpf_dom_set(uint32_t rule_idx, uint32_t ip_host) {
    if (sim_dom_has(rule_idx, ip_host)) return;
    for (int i = 0; i < SIM_DOM_CAP; i++) {
        if (!g_dom[i].used) { g_dom[i].rule = rule_idx; g_dom[i].ip = ip_host; g_dom[i].used = true; return; }
    }
    assert(!"sim dom_hit map overflow");
}
void pb_bpf_dom_clear(void) {
    g_dom_clear_calls++;
    if (g_watch_active && sim_dom_has(g_watch_rule, g_watch_ip)) g_watch_deleted_count++;
    memset(g_dom, 0, sizeof g_dom);
}
void pb_bpf_dom_prune(bool (*should_keep)(uint32_t rule_idx, uint32_t ip_host, void *ctx), void *ctx) {
    if (!should_keep) return;
    for (int i = 0; i < SIM_DOM_CAP; i++) {
        if (!g_dom[i].used) continue;
        if (!should_keep(g_dom[i].rule, g_dom[i].ip, ctx)) {
            if (g_watch_active && g_dom[i].rule == g_watch_rule && g_dom[i].ip == g_watch_ip)
                g_watch_deleted_count++;
            g_dom[i].used = false;
        }
    }
}
int pb_bpf_take_tcp_orig(uint32_t client_ip_be, uint16_t client_port, struct pb_orig *out) { (void)client_ip_be; (void)client_port; (void)out; return -1; }
int pb_bpf_get_udp_flow(uint32_t flow_ip_be, struct pb_orig *out) { (void)flow_ip_be; (void)out; return -1; }
int pb_relay_start(const struct pb_relay_cfg *cfg) { (void)cfg; return -1; }
void pb_relay_stop(void) {}
uint16_t pb_relay_tcp_port(void) { return 0; }
uint16_t pb_relay_udp_port(void) { return 0; }
int pb_relay_test_proxy(const struct pb_proxy *p, const char *h, uint16_t pt, char *b, size_t bl) { (void)p; (void)h; (void)pt; (void)b; (void)bl; return -1; }
int pb_relay_check_proxy(const struct pb_proxy *proxy, const char *target_host, uint16_t target_port, pb_check_cb cb, void *user) { (void)proxy; (void)target_host; (void)target_port; (void)cb; (void)user; return -1; }
int pb_relay_flows(struct pb_flow_info *out, int max) { (void)out; (void)max; return 0; }

static uint64_t g_sim_clock_ms = 100000;
static uint64_t sim_clock_fn(void) { return g_sim_clock_ms; }

static uint32_t host_ip4(const char *s) {
    struct in_addr a;
    assert(inet_pton(AF_INET, s, &a) == 1);
    return ntohl(a.s_addr);
}

static size_t build_dns_a_pkt(uint8_t *out, const char *dom, uint32_t ttl, const char *ipstr) {
    size_t n = 0;
    #define P16(v) do { out[n++] = (uint8_t)((v) >> 8); out[n++] = (uint8_t)(v); } while (0)
    #define P32(v) do { P16((v) >> 16); P16((v) & 0xffffu); } while (0)
    P16(0x1234); P16(0x8180); P16(1); P16(1); P16(0); P16(0);
    size_t qoff = n;
    const char *s = dom;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        out[n++] = (uint8_t)l;
        memcpy(out + n, s, l);
        n += l;
        s += l + (dot ? 1 : 0);
    }
    out[n++] = 0;
    P16(1); P16(1);
    P16(0xC000u | (unsigned)qoff); P16(1); P16(1); P32(ttl); P16(4);
    struct in_addr ia;
    assert(inet_pton(AF_INET, ipstr, &ia) == 1);
    memcpy(out + n, &ia, 4);
    n += 4;
    #undef P16
    #undef P32
    return n;
}

int main(void)
{
    char err[256] = "";
    const char *json = "{\"DefaultProxyId\":1,\"ProxyConfigs\":[{\"Id\":1,\"Type\":\"SOCKS5\",\"Host\":\"127.0.0.1\",\"Port\":1080}],\"ProxyRules\":[{\"Action\":\"PROXY\",\"ProxyId\":1,\"TargetHosts\":\"*\",\"TargetPorts\":\"443\"}]}";
    struct pbp_profile p, empty = {0};
    assert(pbp_parse(json, strlen(json), &p, err, sizeof err) == 0);
    assert(ProxyVane_ReplaceProfileEx(&p, err, sizeof err) == 0);

    // Enable simulated running mode via internal test seam (exercises real ProxyVane.c paths).
    pb_core_set_bpf_sync_hook(pb_bpf_sync, true);

    // 1. First write fails, rollback succeeds -> -1, NOT uncertain, old proxy still intact
    g_sync_call = 0; g_fail_from = 1; g_fail_until = 1;
    assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == -1);
    assert(!ProxyVane_IsUncertain());
    struct pb_proxy got;
    assert(pb_core_get_proxy(0, &got) == 0 && got.port == 1080);

    // 2. Incremental AddProxy fails sync -> rolls back cleanly, NOT uncertain
    g_sync_call = 0; g_fail_from = 1; g_fail_until = 1;
    assert(ProxyVane_AddProxy("p2", PROXY_TYPE_HTTP, "127.0.0.1", 8080, "", "", err, sizeof err) == 0);
    assert(!ProxyVane_IsUncertain());

    // 3. Apply AND rollback both fail -> -2 UNCERTAIN, ordinary writes blocked
    g_sync_call = 0; g_fail_from = 1; g_fail_until = 2;
    assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == -2);
    assert(ProxyVane_IsUncertain());
    g_sync_call = 0; g_fail_from = 0; g_fail_until = 0;
    assert(ProxyVane_AddProxy("blocked", PROXY_TYPE_HTTP, "127.0.0.1", 9090, "", "", err, sizeof err) == 0);
    assert(strstr(err, "uncertain") != NULL);

    // 4. Explicit ReplaceProfileEx succeeding clears uncertain state
    assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == 0);
    assert(!ProxyVane_IsUncertain());
    assert(pb_core_get_proxy(0, &got) != 0);

    pb_core_set_bpf_sync_hook(NULL, false);
    pbp_free(&p);

    // 5. P1-1 regression: stale-only dom_hit pruning never drops still-valid BLOCK keys
    //    when another domain expires (different IP, same IP multi-rule, same IP multi-domain, lazy lookup).
    {
        sim_dom_reset();
        pb_dns_clear();
        g_sim_clock_ms = 100000;
        pb_dns_set_clock_for_test(sim_clock_fn);

        const char *dom_json =
            "{\"DefaultProxyId\":1,"
            "\"ProxyConfigs\":[{\"Id\":1,\"Type\":\"SOCKS5\",\"Host\":\"127.0.0.1\",\"Port\":1080}],"
            "\"ProxyRules\":["
            "{\"Action\":\"BLOCK\",\"TargetHosts\":\"a.test\",\"TargetPorts\":\"*\"},"
            "{\"Action\":\"BLOCK\",\"TargetHosts\":\"b.test\",\"TargetPorts\":\"*\"},"
            "{\"Action\":\"BLOCK\",\"TargetHosts\":\"keep.shared\",\"TargetPorts\":\"*\"},"
            "{\"Action\":\"PROXY\",\"ProxyId\":1,\"TargetHosts\":\"drop.shared\",\"TargetPorts\":\"*\"},"
            "{\"Action\":\"BLOCK\",\"TargetHosts\":\"*.same.test\",\"TargetPorts\":\"*\"}"
            "]}";
        struct pbp_profile dp;
        assert(pbp_parse(dom_json, strlen(dom_json), &dp, err, sizeof err) == 0);
        g_fail_from = 0; g_fail_until = 0;
        pb_core_set_bpf_sync_hook(pb_bpf_sync, true);
        assert(ProxyVane_ReplaceProfileEx(&dp, err, sizeof err) == 0);
        sim_dom_reset(); // start clean after initial profile install

        uint64_t last_gen = pb_dns_prune_and_gen();
        uint8_t pkt[256];
        size_t plen;

        // Arm Rule 0 (a.test -> 198.51.100.1, TTL=60s) & Rule 1 (b.test -> 198.51.100.2, TTL=2s)
        plen = build_dns_a_pkt(pkt, "a.test", 60, "198.51.100.1");
        pb_core_dns_observe(pkt, plen);
        plen = build_dns_a_pkt(pkt, "b.test", 2, "198.51.100.2");
        pb_core_dns_observe(pkt, plen);
        // Same IP 198.51.100.3: keep.shared (Rule 2 BLOCK, TTL=60s) + drop.shared (Rule 3 PROXY, TTL=2s)
        plen = build_dns_a_pkt(pkt, "keep.shared", 60, "198.51.100.3");
        pb_core_dns_observe(pkt, plen);
        plen = build_dns_a_pkt(pkt, "drop.shared", 2, "198.51.100.3");
        pb_core_dns_observe(pkt, plen);
        // Same IP 198.51.100.4 + same Rule 4: x1.same.test (TTL=60s) + x2.same.test (TTL=2s)
        plen = build_dns_a_pkt(pkt, "x1.same.test", 60, "198.51.100.4");
        pb_core_dns_observe(pkt, plen);
        plen = build_dns_a_pkt(pkt, "x2.same.test", 2, "198.51.100.4");
        pb_core_dns_observe(pkt, plen);

        uint32_t ip_a = host_ip4("198.51.100.1");
        uint32_t ip_b = host_ip4("198.51.100.2");
        uint32_t ip_sh = host_ip4("198.51.100.3");
        uint32_t ip_sm = host_ip4("198.51.100.4");
        assert(sim_dom_has(0, ip_a) && sim_dom_has(1, ip_b));
        assert(sim_dom_has(2, ip_sh) && sim_dom_has(3, ip_sh));
        assert(sim_dom_has(4, ip_sm));

        // Watch Rule 0 BLOCK (a.test): must NEVER be deleted at any point during B's expiry!
        g_watch_active = true; g_watch_rule = 0; g_watch_ip = ip_a; g_watch_deleted_count = 0;

        // Advance clock by 2s: b.test, drop.shared, x2.same.test expire; lazy lookup removes b.test first.
        g_sim_clock_ms = 102000;
        char tmp_names[PB_DNS_MAX_NAMES][256];
        assert(pb_dns_lookup(ip_b, tmp_names, PB_DNS_MAX_NAMES) == 0); // lazy prune before maint!

        pb_core_maint_dns_sync_for_test(&last_gen);

        // Assert zero dom_clear, zero transient drop of Rule 0 BLOCK, stale keys deleted, valid keys kept!
        assert(g_dom_clear_calls == 0);
        assert(g_watch_deleted_count == 0);
        assert(sim_dom_has(0, ip_a));   // valid BLOCK A continuously present
        assert(!sim_dom_has(1, ip_b));  // expired BLOCK B removed (even after lazy lookup!)
        assert(sim_dom_has(2, ip_sh));  // same IP: valid Rule 2 BLOCK kept
        assert(!sim_dom_has(3, ip_sh)); // same IP: expired Rule 3 PROXY removed
        assert(sim_dom_has(4, ip_sm));  // same IP + same Rule 4: x1.same.test still matches -> kept!

        // Also watch Rule 4 when rearm_all_locked runs (e.g. reload_hosts / rule sync: zero transient drop)
        g_watch_rule = 4; g_watch_ip = ip_sm; g_watch_deleted_count = 0;
        pb_core_rearm_dom_for_test();
        assert(g_dom_clear_calls == 0);
        assert(g_watch_deleted_count == 0);
        assert(sim_dom_has(0, ip_a) && sim_dom_has(2, ip_sh) && sim_dom_has(4, ip_sm));

        // Clearing all domain rules triggers pb_bpf_dom_clear cleanly on rearm
        assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == 0);
        pb_core_rearm_dom_for_test();
        assert(g_dom_clear_calls >= 1);
        assert(!sim_dom_has(0, ip_a) && !sim_dom_has(2, ip_sh) && !sim_dom_has(4, ip_sm));

        pb_dns_set_clock_for_test(NULL);
        pb_core_set_bpf_sync_hook(NULL, false);
        pbp_free(&dp);
    }

    // The mobile fallback policy does not apply on Linux. A dangling reference
    // is invalid on profile import, but deleting a live proxy selects the default.
    struct pb_orig orig = { .family = AF_INET, .proto = IPPROTO_TCP, .port = 443 };
    orig.addr[10] = orig.addr[11] = 0xff;
    assert(inet_pton(AF_INET, "192.0.2.42", orig.addr + 12) == 1);
    struct pb_decision dec = {0};
    struct pbp_rule bad = { .process = "*", .hosts = "*", .ports = "*", .enabled = true,
        .protocol = RULE_PROTOCOL_TCP, .action = RULE_ACTION_PROXY, .proxy_id = 99999 };
    struct pbp_profile invalid = { .rules = &bad, .nrules = 1 };
    assert(!ProxyVane_ReplaceProfile(&invalid, err, sizeof err));
    assert(ProxyVane_ReplaceProfile(&empty, err, sizeof err));
    uint32_t first = ProxyVane_AddProxy("first", PROXY_TYPE_SOCKS5, "127.0.0.1", 1080, "", "", err, sizeof err);
    uint32_t other = ProxyVane_AddProxy("other", PROXY_TYPE_HTTP, "127.0.0.1", 8080, "", "", err, sizeof err);
    assert(first && other);
    assert(ProxyVane_AddRule("*", "*", "*", RULE_PROTOCOL_BOTH, RULE_ACTION_PROXY, other, err, sizeof err));
    orig.proto = IPPROTO_UDP;
    pb_core_decide(&orig, &dec);
    assert(!dec.norule && dec.action == PB_ACT_DIRECT);
    orig.proto = IPPROTO_TCP;
    assert(ProxyVane_DeleteProxy(other));
    pb_core_decide(&orig, &dec);
    assert(!dec.norule && dec.action == PB_ACT_PROXY && dec.proxy_id == first);
    assert(ProxyVane_DeleteProxy(first));
    pb_core_decide(&orig, &dec);
    assert(!dec.norule && dec.action == PB_ACT_BLOCK);

    // Both add and atomic replacement reject nested chains without losing the current route.
    assert(ProxyVane_ReplaceProfile(&empty, err, sizeof err));
    struct pbp_proxy px[] = {
        { .id = 1, .name = "p1", .type = PROXY_TYPE_SOCKS5, .host = "127.0.0.1", .port = 1080 },
        { .id = 2, .name = "p2", .type = PROXY_TYPE_HTTP, .host = "127.0.0.1", .port = 8080 },
        { .id = 3, .name = "pair", .type = PROXY_TYPE_CHAIN, .nhops = 2, .hops = {1, 2} },
        { .id = 4, .name = "nested", .type = PROXY_TYPE_CHAIN, .nhops = 2, .hops = {3, 2} },
    };
    struct pbp_profile chains = { .proxies = px, .nproxies = 3 };
    assert(ProxyVane_ReplaceProfile(&chains, err, sizeof err));
    chains.nproxies++;
    assert(!ProxyVane_ReplaceProfile(&chains, err, sizeof err));
    assert(pb_core_get_proxy(0, &got) == 0 && got.port == 1080);
    char hops[64];
    uint32_t second = ProxyVane_AddProxy("second", PROXY_TYPE_HTTP, "127.0.0.1", 8081, "", "", err, sizeof err);
    assert(second);
    snprintf(hops, sizeof hops, "%u,%u", got.id, second);
    uint32_t pair = ProxyVane_AddProxy("another", PROXY_TYPE_CHAIN, hops, 0, "", "", err, sizeof err);
    assert(pair);
    snprintf(hops, sizeof hops, "%u,%u", pair, second);
    assert(!ProxyVane_AddProxy("invalid", PROXY_TYPE_CHAIN, hops, 0, "", "", err, sizeof err));
    assert(ProxyVane_ReplaceProfile(&empty, err, sizeof err));

    printf("profile_replace_fault_host_test: ALL PASS\n");
    return 0;
}
