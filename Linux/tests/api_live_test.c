// Library API test against the live eBPF datapath: every rule/proxy mutation must take effect immediately on new connections.
// Needs root and the fake proxies running (tests/api_live.sh starts them).
#define _GNU_SOURCE
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../src/ProxyVane.h"

static int pass, fail;
static int events;
static char ex_seen[4096];
static void on_conn_ex(const char *p, uint32_t pid, const char *ip, uint16_t port, const char *proto, const char *info)
{
    (void)p; (void)pid;
    size_t n = strlen(ex_seen);
    if (n < sizeof ex_seen - 160) snprintf(ex_seen + n, sizeof ex_seen - n, "%s %s:%u via %s\n", proto, ip, port, info);
}
static void on_conn(const char *p, uint32_t pid, const char *ip, uint16_t port, const char *info) { (void)p; (void)pid; (void)ip; (void)port; (void)info; events++; }
static void on_log(const char *m) { if (getenv("PB_VERBOSE")) fprintf(stderr, "[log] %s\n", m); }

static void fetch(const char *ip, char *out, size_t n)
{
    char cmd[256]; snprintf(cmd, sizeof cmd, "curl -s -m 2 http://%s/ 2>&1; echo \"rc=$?\"", ip);
    FILE *f = popen(cmd, "r"); size_t l = 0;
    while (f && l + 1 < n && fgets(out + l, (int)(n - l), f)) l = strlen(out);
    if (f) pclose(f);
}
static void expect(const char *what, const char *ip, const char *want)
{
    char out[512] = ""; fetch(ip, out, sizeof out);
    int ok = want ? strstr(out, want) != NULL : (strstr(out, "hello-from") == NULL && strstr(out, "rc=0") == NULL);
    if (want && !strcmp(want, "BLOCKED")) ok = strstr(out, "rc=7") != NULL;
    printf("  %s  %s\n", ok ? "PASS" : "FAIL", what); if (!ok) printf("        got: %.120s\n", out);
    ok ? pass++ : fail++;
}
static void check(const char *what, int cond) { printf("  %s  %s\n", cond ? "PASS" : "FAIL", what); cond ? pass++ : fail++; }

int main(void)
{
    char err[256] = "";
    ProxyVane_SetLogCallback(on_log); ProxyVane_SetConnectionCallback(on_conn); ProxyVane_SetConnectionCallbackEx(on_conn_ex); ProxyVane_SetTrafficLoggingEnabled(true);

    printf("== validation\n");
    check("invalid host rejected with a reason", !ProxyVane_ValidateRule("curl", "999.1.1.1", "80", err, sizeof err) && err[0]);
    check("invalid port rejected", !ProxyVane_ValidateRule("curl", "*", "99999", err, sizeof err));
    check("domain accepted", ProxyVane_ValidateRule("curl", "*.example.org", "443", err, sizeof err));
    check("AddRule with bad pattern returns 0 + message", ProxyVane_AddRule("curl", "1.2.3", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 0, err, sizeof err) == 0 && err[0]);
    check("SetProxySendDomain/SetRuleLocalhost refuse unknown ids", !ProxyVane_SetProxySendDomain(9999, false) && !ProxyVane_SetRuleLocalhost(9999, true));
    check("AddProxy with empty host rejected", ProxyVane_AddProxy("x", PROXY_TYPE_SOCKS5, "", 1080, "", "", err, sizeof err) == 0);
    check("AddProxy with port 0 rejected", ProxyVane_AddProxy("x", PROXY_TYPE_SOCKS5, "h", 0, "", "", err, sizeof err) == 0);

    uint32_t pa = ProxyVane_AddProxy("a", PROXY_TYPE_SOCKS5, "127.0.0.1", 19080, "", "", err, sizeof err);
    uint32_t pb = ProxyVane_AddProxy("b", PROXY_TYPE_SOCKS5, "127.0.0.1", 19081, "bob", "pw", err, sizeof err);
    uint32_t pc = ProxyVane_AddProxy("c", PROXY_TYPE_HTTP, "127.0.0.1", 19082, "", "", err, sizeof err);
    check("three proxies added with distinct ids", pa && pb && pc && pa != pb && pb != pc);
    uint32_t r1 = ProxyVane_AddRule("curl", "192.0.2.0/24", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, pa, err, sizeof err);
    check("rule added", r1 != 0);
    check("Start", ProxyVane_Start());
    sleep(1);

    printf("== live edits take effect on the next connection\n");
    expect("initial: rule -> proxy a", "192.0.2.5", "hello-from-A dst=192.0.2.5:80");
    check("EditRule -> proxy b", ProxyVane_EditRule(r1, "curl", "192.0.2.0/24", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, pb, err, sizeof err));
    expect("after edit: proxy b", "192.0.2.5", "hello-from-B dst=192.0.2.5:80");
    check("EditRule with a bad pattern fails and keeps the old rule", !ProxyVane_EditRule(r1, "curl", "bad host", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, pb, err, sizeof err));
    expect("old rule still active", "192.0.2.5", "hello-from-B");
    check("DisableRule", ProxyVane_DisableRule(r1));
    expect("disabled: traffic is direct", "192.0.2.5", NULL);
    check("EnableRule", ProxyVane_EnableRule(r1));
    expect("enabled again", "192.0.2.5", "hello-from-B");

    printf("== ordering\n");
    uint32_t r2 = ProxyVane_AddRule("curl", "192.0.2.5", "*", RULE_PROTOCOL_TCP, RULE_ACTION_BLOCK, 0, err, sizeof err);
    expect("BLOCK rule added after the PROXY rule loses (first match wins)", "192.0.2.5", "hello-from-B");
    check("MoveRule to the top", ProxyVane_MoveRule(r2, 0));
    expect("after move: BLOCK wins", "192.0.2.5", "BLOCKED");
    expect("other addresses still proxied", "192.0.2.6", "hello-from-B dst=192.0.2.6:80");
    check("MoveRule back to the end", ProxyVane_MoveRule(r2, 99));
    expect("PROXY wins again", "192.0.2.5", "hello-from-B");
    check("DeleteRule (the BLOCK rule)", ProxyVane_DeleteRule(r2));
    check("DeleteRule on an unknown id fails", !ProxyVane_DeleteRule(424242));

    printf("== proxy lifecycle\n");
    check("DeleteProxy(b)", ProxyVane_DeleteProxy(pb));
    expect("rule that used a deleted proxy falls back to the default proxy (a)", "192.0.2.5", "hello-from-A dst=192.0.2.5:80");
    ProxyVane_ClearProxies();
    expect("no proxies at all: PROXY rule fails CLOSED (blocked, never direct)", "192.0.2.5", "BLOCKED");
    uint32_t pb2 = ProxyVane_AddProxy("b2", PROXY_TYPE_SOCKS5, "127.0.0.1", 19081, "bob", "pw", err, sizeof err);
    uint32_t pa2 = ProxyVane_AddProxy("a2", PROXY_TYPE_SOCKS5, "127.0.0.1", 19080, "", "", err, sizeof err);
    check("proxies re-added", pa2 && pb2);
    check("EditRule to proxy_id 0 (= default)", ProxyVane_EditRule(r1, "curl", "192.0.2.0/24", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 0, err, sizeof err));
    expect("default = first proxy added (b2)", "192.0.2.5", "hello-from-B");
    ProxyVane_SetDefaultProxy(pa2);
    expect("SetDefaultProxy(a2) retargets proxy_id 0 rules", "192.0.2.5", "hello-from-A");
    check("EditProxy changes the endpoint live (a2 -> HTTP proxy c's port)", ProxyVane_EditProxy(pa2, "a2", PROXY_TYPE_HTTP, "127.0.0.1", 19082, "", "", err, sizeof err));
    expect("now served through the HTTP proxy", "192.0.2.5", "hello-from-C dst=192.0.2.5:80");

    printf("== stop/start keeps configuration\n");
    check("Stop", ProxyVane_Stop());
    expect("while stopped: nothing redirected", "192.0.2.5", NULL);
    check("Start again", ProxyVane_Start());
    sleep(1);
    expect("rules and proxies survived Stop/Start", "192.0.2.5", "hello-from-C");

    printf("== main switch and per-object options\n");
    ProxyVane_SetEnabled(false);
    expect("paused: new connections are not redirected", "192.0.2.5", NULL);
    ProxyVane_SetEnabled(true);
    expect("enabled again", "192.0.2.5", "hello-from-C");
    check("SetProxySendDomain on a known proxy", ProxyVane_SetProxySendDomain(pa2, false) && ProxyVane_SetProxySendDomain(pa2, true));
    check("SetRuleLocalhost on a known rule", ProxyVane_SetRuleLocalhost(r1, true) && ProxyVane_SetRuleLocalhost(r1, false));
    expect("traffic still flows after changing the options", "192.0.2.5", "hello-from-C");
    ProxyVane_ClearConnectionLogs();
    ProxyVane_SetLogEveryConnection(true);
    ProxyVane_SetLogEveryConnection(false);

    printf("== proxy chains (#202)\n");
    {
        ex_seen[0] = 0;
        uint32_t pf = ProxyVane_AddProxy("fwd", PROXY_TYPE_SOCKS5, "127.0.0.1", 19084, "", "", err, sizeof err);   // a forwarding SOCKS5 (fwd_socks5.py)
        uint32_t pc3 = ProxyVane_AddProxy("c3", PROXY_TYPE_HTTP, "127.0.0.1", 19082, "", "", err, sizeof err);
        char ids[64];
        snprintf(ids, sizeof ids, "%u,%u", pf, pc3);
        uint32_t ch = ProxyVane_AddProxy("chain", PROXY_TYPE_CHAIN, ids, 0, "", "", err, sizeof err);
        check("chain of a SOCKS5 and an HTTP proxy added", pf && pc3 && ch);
        const char *bad[] = { "%u", "%u,", "%u,,%u", "%u,999999", "%u,%u" };
        for (int i = 0; i < 5; i++) {
            snprintf(ids, sizeof ids, bad[i], pf, i == 4 ? ch : pc3);
            char what[128];
            snprintf(what, sizeof what, "AddProxy refuses the chain \"%s\" with a reason", ids);
            err[0] = 0;
            check(what, ProxyVane_AddProxy("bad", PROXY_TYPE_CHAIN, ids, 0, "", "", err, sizeof err) == 0 && err[0]);
        }
        snprintf(ids, sizeof ids, "%u,%u", pf, ch);
        check("EditProxy refuses a chain that names itself", !ProxyVane_EditProxy(ch, "chain", PROXY_TYPE_CHAIN, ids, 0, "", "", err, sizeof err));
        char out[256] = "";
        ProxyVane_TestProxy(ch, "example.com", 80, out, sizeof out);
        check("a chain cannot be tested", strstr(out, "cannot be tested") != NULL);
        check("rule -> chain", ProxyVane_EditRule(r1, "curl", "192.0.2.0/24", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, ch, err, sizeof err));
        expect("through the chain: the last proxy (HTTP c3) is asked for the destination", "192.0.2.5", "hello-from-C dst=192.0.2.5:80");
        check("the log shows the whole chain", strstr(ex_seen, "via CHAIN 127.0.0.1:19084 > 127.0.0.1:19082") != NULL);
        check("DeleteProxy(c3), a proxy of the chain", ProxyVane_DeleteProxy(pc3));
        out[0] = 0;
        fetch("192.0.2.5", out, sizeof out);
        // the relay closes the connection (curl 52/56); direct would time out (28) and a shortened chain would answer
        check("a chain that lost a proxy fails closed, never goes around it", !strstr(out, "hello-from") && (strstr(out, "rc=52") || strstr(out, "rc=56")));
        if (!strstr(out, "rc=52") && !strstr(out, "rc=56")) printf("        got: %.120s\n", out);
        ProxyVane_EditRule(r1, "curl", "192.0.2.0/24", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, 0, err, sizeof err);
        ProxyVane_DeleteProxy(ch);
        ProxyVane_DeleteProxy(pf);
        expect("rule back on the default proxy", "192.0.2.5", "hello-from-C");
    }

    printf("== live connections\n");
    {
        FILE *f = fopen("/tmp/pb_api_live_hold.py", "w");
        if (f) {
            fputs("import socket, time\n"
                  "a = socket.socket(); a.connect(('192.0.2.30', 8888)); a.sendall(b'x' * 1000)\n"
                  "b = socket.socket(); b.connect(('192.0.2.31', 8888))\n"
                  "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.connect(('192.0.2.32', 5300)); u.send(b'hello'); u.send(b'again')\n"
                  "print('ready', flush=True)\n"
                  "time.sleep(6)\n", f);
            fclose(f);
        }
        uint32_t fr1 = ProxyVane_AddRule("python3*", "192.0.2.30-192.0.2.31", "8888", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, pb2, err, sizeof err);
        uint32_t fr2 = ProxyVane_AddRule("python3*", "192.0.2.32", "5300", RULE_PROTOCOL_UDP, RULE_ACTION_PROXY, pb2, err, sizeof err);
        check("rules for the holder process", fr1 && fr2);
        FILE *kid = popen("python3 /tmp/pb_api_live_hold.py", "r");
        char line[64] = "";
        check("holder process started", kid && fgets(line, sizeof line, kid) && strncmp(line, "ready", 5) == 0);
        sleep(2);                                              /* UDP flows are published once a second */
        ProxyVaneFlow fl[PB_FLOWS_MAX];
        uint32_t n = ProxyVane_GetFlows(fl, PB_FLOWS_MAX);
        int tcp = 0, udp = 0;
        bool good = true;
        uint64_t sent_max = 0;
        for (uint32_t i = 0; i < n; i++) {
            if (strncmp(fl[i].name, "python3", 7) != 0) continue;
            good &= fl[i].proxy_id == pb2 && fl[i].age_ms < 10000 && fl[i].id != 0 && !fl[i].is_ipv6;
            if (fl[i].is_udp) { udp++; good &= fl[i].port == 5300 && strcmp(fl[i].host, "192.0.2.32") == 0 && fl[i].sent >= 10; }
            else { tcp++; good &= fl[i].port == 8888 && strncmp(fl[i].host, "192.0.2.3", 9) == 0; if (fl[i].sent > sent_max) sent_max = fl[i].sent; }
        }
        check("GetFlows lists the two held TCP connections and the UDP flow", tcp == 2 && udp == 1);
        check("...with proxy, destination, process name and age", good);
        check("...and the payload counters (sent >= 1000)", sent_max >= 1000);
        check("GetFlows with max 1 returns one entry", ProxyVane_GetFlows(fl, 1) == 1);
        check("GetFlows with no buffer returns 0", ProxyVane_GetFlows(NULL, 10) == 0 && ProxyVane_GetFlows(fl, 0) == 0);
        if (kid) pclose(kid);                                  /* the holder exits: its connections close */
        int left = 99;
        for (int i = 0; i < 40 && left; i++) {
            usleep(100000);
            n = ProxyVane_GetFlows(fl, PB_FLOWS_MAX);
            left = 0;
            for (uint32_t k = 0; k < n; k++) if (!fl[k].is_udp && strncmp(fl[k].name, "python3", 7) == 0) left++;
        }
        check("closed connections leave the list", left == 0);
        check("the extended connection callback names the protocol", strstr(ex_seen, "TCP 192.0.2.30:8888 via ") != NULL && strstr(ex_seen, "UDP 192.0.2.32:5300 via ") != NULL);
        ProxyVane_DeleteRule(fr1);
        ProxyVane_DeleteRule(fr2);
        unlink("/tmp/pb_api_live_hold.py");
    }

    printf("== proxy test helper\n");
    char buf[512] = "";
    check("TestProxy through a SOCKS5 proxy works", ProxyVane_TestProxy(pb2, "192.0.2.77", 80, buf, sizeof buf) == 0);
    printf("        (%s)\n", buf);
    {
        char longhost[5001];
        memset(longhost, 'a', sizeof longhost - 1);
        longhost[sizeof longhost - 1] = 0;
        buf[0] = 0;
        check("TestProxy with a 5000-character target host fails cleanly (no read past the request buffer)", ProxyVane_TestProxy(pb2, longhost, 80, buf, sizeof buf) != 0);
        printf("        (%s)\n", buf);
        check("and the proxy still works afterwards", ProxyVane_TestProxy(pb2, "192.0.2.77", 80, buf, sizeof buf) == 0);
    }
    uint32_t dead = ProxyVane_AddProxy("dead", PROXY_TYPE_SOCKS5, "127.0.0.1", 19999, "", "", err, sizeof err);
    buf[0] = 0; check("TestProxy against a dead proxy fails with a readable message", ProxyVane_TestProxy(dead, "192.0.2.77", 80, buf, sizeof buf) != 0 && strlen(buf) > 5);
    printf("        (%s)\n", buf);

    printf("== batch: a whole configuration reaches the datapath at once\n");
    {
        ProxyVane_ClearRules();
        uint32_t bxa = ProxyVane_AddProxy("batch-a", PROXY_TYPE_SOCKS5, "127.0.0.1", 19080, "", "", err, sizeof err);
        uint32_t bxb = ProxyVane_AddProxy("batch-b", PROXY_TYPE_SOCKS5, "127.0.0.1", 19081, "bob", "pw", err, sizeof err);
        uint32_t keep = ProxyVane_AddRule("curl", "192.0.2.64/26", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, bxa, err, sizeof err);
        expect("a rule before the batch routes", "192.0.2.70", "hello-from-A");
        ProxyVane_BeginBatch();
        ProxyVane_ClearRules();
        uint32_t nr = ProxyVane_AddRule("curl", "192.0.2.128/26", "*", RULE_PROTOCOL_TCP, RULE_ACTION_PROXY, bxb, err, sizeof err);
        check("rules can be changed inside a batch", nr != 0);
        expect("inside a batch the datapath still has the old rules", "192.0.2.70", "hello-from-A");
        expect("inside a batch the new rule is not active yet", "192.0.2.130", NULL);
        ProxyVane_BeginBatch();                              // batches nest
        ProxyVane_EndBatch();
        expect("a nested batch ending does not release the outer one", "192.0.2.130", NULL);
        ProxyVane_EndBatch();
        expect("when the outer batch ends the new configuration is live", "192.0.2.130", "hello-from-B");
        expect("and the old rule is gone", "192.0.2.70", NULL);
        ProxyVane_EndBatch();                                // an unbalanced End is harmless
        ProxyVane_BeginBatch();
        ProxyVane_Stop();
        check("Start inside a batch still loads everything", ProxyVane_Start());
        expect("rules are live after Start inside a batch", "192.0.2.130", "hello-from-B");
        ProxyVane_EndBatch();
        ProxyVane_DeleteRule(nr);
        ProxyVane_DeleteProxy(bxa);
        ProxyVane_DeleteProxy(bxb);
        (void)keep;
    }

    printf("== cleanup\n");
    ProxyVane_ClearRules();
    expect("ClearRules: direct again", "192.0.2.5", NULL);
    check("connection events were reported to the callback", events > 0);
    ProxyVane_Stop();
    printf("\npassed=%d failed=%d\n", pass, fail);
    return fail != 0;
}
