// Isolated process. Never starts capture, contacts a daemon, or reads user profiles.
#include <assert.h>
#include <string.h>
#include "../ProxyVane.h"
#include "../pb_internal.h"
#include "../../profile/pb_profile.h"

static void verify_chain(void)
{
    struct pb_proxy hops[PB_MAX_HOPS];
    assert(pb_core_get_route(0, hops) == 2);
    assert(!strcmp(hops[0].host, "127.0.0.2"));
    assert(!strcmp(hops[1].host, "127.0.0.1"));
}

static int g_sync_calls, g_fail_from, g_fail_until;
static int fault_sync_hook(const struct pb_rule_view *v, size_t n)
{
    (void)v; (void)n;
    int call = ++g_sync_calls;
    if (g_fail_from > 0 && call >= g_fail_from && call <= g_fail_until) return -1;
    return 0;
}

int main(void)
{
    const char *json = "{\"DefaultProxyId\":3,\"ProxyConfigs\":["
        "{\"Id\":1,\"Type\":\"HTTP\",\"Host\":\"127.0.0.1\",\"Port\":8080},"
        "{\"Id\":2,\"Type\":\"SOCKS5\",\"Host\":\"127.0.0.2\",\"Port\":1080},"
        "{\"Id\":3,\"Type\":\"CHAIN\",\"Chain\":[2,1]}],"
        "\"ProxyRules\":[{\"Action\":\"BLOCK\",\"TargetHosts\":\"10.0.0.0/8\",\"TargetPorts\":\"443\"}]}";
    struct pbp_profile p;
    char err[256];
    assert(pbp_parse(json, strlen(json), &p, err, sizeof err) == 0);
    assert(ProxyVane_ReplaceProfile(&p, err, sizeof err));
    verify_chain();
    char *old = p.rules[0].ports;
    p.rules[0].ports = "9000-8000";
    assert(!ProxyVane_ReplaceProfile(&p, err, sizeof err));
    verify_chain();
    p.rules[0].ports = old;
    // Invalid chain hop, invalid default proxy, and dangling rule proxy_id must all fail without mutating active state.
    p.proxies[2].hops[1] = 99;
    assert(!ProxyVane_ReplaceProfile(&p, err, sizeof err));
    verify_chain();
    p.proxies[2].hops[1] = 1;
    p.default_proxy_id = 77;
    assert(!ProxyVane_ReplaceProfile(&p, err, sizeof err));
    verify_chain();
    p.default_proxy_id = 3;
    p.rules[0].action = RULE_ACTION_PROXY;
    p.rules[0].proxy_id = 88;
    assert(!ProxyVane_ReplaceProfile(&p, err, sizeof err));
    verify_chain();
    p.rules[0].action = RULE_ACTION_BLOCK;
    p.rules[0].proxy_id = 0;
    ProxyVane_BeginBatch();
    assert(!ProxyVane_ReplaceProfile(&p, err, sizeof err));
    ProxyVane_EndBatch();
    verify_chain();

    // P0-4: Fault injection on first write (rollback succeeds -> -1, state unchanged)
    pb_core_set_bpf_sync_hook(fault_sync_hook, true);
    g_sync_calls = 0; g_fail_from = 1; g_fail_until = 1;
    struct pbp_profile empty = {0};
    assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == -1);
    assert(!ProxyVane_IsUncertain());
    verify_chain();

    // P0-4: Incremental AddProxy fails sync -> rolls back cleanly (not uncertain)
    g_sync_calls = 0; g_fail_from = 1; g_fail_until = 1;
    assert(ProxyVane_AddProxy("fail", PROXY_TYPE_HTTP, "127.0.0.1", 9090, "", "", err, sizeof err) == 0);
    assert(!ProxyVane_IsUncertain());
    verify_chain();

    // P0-4: Apply AND rollback both fail -> -2 UNCERTAIN, subsequent ordinary writes blocked until recovery
    g_sync_calls = 0; g_fail_from = 1; g_fail_until = 2;
    assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == -2);
    assert(strstr(err, "uncertain") != NULL);
    assert(ProxyVane_IsUncertain());
    g_sync_calls = 0; g_fail_from = 0; g_fail_until = 0;
    assert(ProxyVane_AddProxy("blocked", PROXY_TYPE_HTTP, "127.0.0.1", 9091, "", "", err, sizeof err) == 0);
    assert(strstr(err, "uncertain") != NULL);

    // Explicit profile replacement succeeding clears uncertain state
    assert(ProxyVane_ReplaceProfileEx(&empty, err, sizeof err) == 0);
    assert(!ProxyVane_IsUncertain());
    pb_core_set_bpf_sync_hook(NULL, false);

    pbp_free(&p);
    struct pb_proxy hops[PB_MAX_HOPS];
    assert(pb_core_get_route(0, hops) < 0);
    // Rejecting an invalid profile via ReplaceProfileEx returns -1 (not -2 uncertain) and keeps previous state.
    struct pbp_profile bad = {0};
    bad.nproxies = 10000;
    assert(ProxyVane_ReplaceProfileEx(&bad, err, sizeof err) == -1);
    assert(strstr(err, "uncertain") == NULL);
    return 0;
}
