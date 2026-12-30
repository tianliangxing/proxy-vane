#include <stdbool.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../pb_dns.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

// tiny DNS message builder -------------------------------------------------------------------------------------------
struct msg { uint8_t b[2048]; size_t n; };
static void w16(struct msg *m, unsigned v) { m->b[m->n++] = (uint8_t)(v >> 8); m->b[m->n++] = (uint8_t)v; }
static void w32(struct msg *m, unsigned v) { w16(m, v >> 16); w16(m, v & 0xffff); }
static size_t wname(struct msg *m, const char *name)
{
    size_t start = m->n;
    while (*name) {
        const char *dot = strchr(name, '.'); size_t l = dot ? (size_t)(dot - name) : strlen(name);
        m->b[m->n++] = (uint8_t)l; memcpy(m->b + m->n, name, l); m->n += l; name += l + (dot ? 1 : 0);
    }
    m->b[m->n++] = 0;
    return start;
}
static void ptr(struct msg *m, size_t at) { w16(m, 0xC000 | (unsigned)at); }
static void header(struct msg *m, unsigned flags, unsigned qd, unsigned an) { m->n = 0; w16(m, 0x1234); w16(m, flags); w16(m, qd); w16(m, an); w16(m, 0); w16(m, 0); }
static void a_rr(struct msg *m, size_t owner_off, const char *ip) { ptr(m, owner_off); w16(m, 1); w16(m, 1); w32(m, 60); w16(m, 4); struct in_addr a; inet_pton(AF_INET, ip, &a); memcpy(m->b + m->n, &a, 4); m->n += 4; }
static uint32_t H(const char *ip) { struct in_addr a; inet_pton(AF_INET, ip, &a); return ntohl(a.s_addr); }
static bool has(uint32_t ip, const char *name) { char n[8][256]; int c = pb_dns_lookup(ip, n, 8); for (int i = 0; i < c; i++) if (!strcmp(n[i], name)) return true; return false; }

static uint64_t g_test_clock_ms = 10000;
static uint64_t test_clock_ms(void) { return g_test_clock_ms; }

static void count_cb(uint32_t ip, const char *const *names, int n, void *ctx)
{
    (void)ip; (void)names; (void)n;
    (*(int *)ctx)++;
}

int main(void)
{
    struct msg m; struct pb_dns_result r;

    // 1. plain A answer with a compressed owner name
    header(&m, 0x8180, 1, 2); size_t q = wname(&m, "www.Example.COM"); w16(&m, 1); w16(&m, 1);
    a_rr(&m, q, "93.184.216.34"); a_rr(&m, q, "93.184.216.35");
    CHECK(pb_dns_observe(m.b, m.n, &r) == 2 && r.nips == 2);
    CHECK(has(H("93.184.216.34"), "www.example.com") && has(H("93.184.216.35"), "www.example.com"));   // lower-cased

    // 2. CNAME chain: www.shop.test -> cdn.edge.net -> A
    header(&m, 0x8180, 1, 3); q = wname(&m, "www.shop.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 5); w16(&m, 1); w32(&m, 300); size_t lenpos = m.n; w16(&m, 0); size_t t = wname(&m, "cdn.edge.net"); w16(&m, 0); /* patch below */
    m.b[lenpos] = 0; m.b[lenpos + 1] = (uint8_t)(m.n - lenpos - 2 - 2); m.n -= 2;
    a_rr(&m, t, "198.51.100.7");
    // fix an count (we wrote 3 but only 2 RRs)
    m.b[7] = 2;
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    CHECK(has(H("198.51.100.7"), "www.shop.test") && has(H("198.51.100.7"), "cdn.edge.net"));

    // 2b. out-of-bailiwick records are ignored: an unrelated A record and a CNAME that the question does not lead to
    header(&m, 0x8180, 1, 3); q = wname(&m, "q.example"); w16(&m, 1); w16(&m, 1);
    a_rr(&m, q, "203.0.113.1");
    { size_t o = wname(&m, "allowed.corp"); (void)o; w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4);
      struct in_addr a; inet_pton(AF_INET, "203.0.113.2", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    { size_t o = wname(&m, "victim.bank"); (void)o; w16(&m, 5); w16(&m, 1); w32(&m, 60); size_t lp = m.n; w16(&m, 0);
      wname(&m, "q.example"); m.b[lp + 1] = (uint8_t)(m.n - lp - 2); }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1 && r.nips == 1);                                 // only q.example's own address
    CHECK(has(H("203.0.113.1"), "q.example") && !has(H("203.0.113.1"), "allowed.corp") && !has(H("203.0.113.1"), "victim.bank"));
    CHECK(!has(H("203.0.113.2"), "allowed.corp") && !has(H("203.0.113.2"), "q.example"));

    // 3. rejects: query (QR=0), NXDOMAIN, no answers, loopback answers
    header(&m, 0x0100, 1, 0); q = wname(&m, "x.test"); w16(&m, 1); w16(&m, 1);
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0);
    header(&m, 0x8183, 1, 0); q = wname(&m, "x.test"); w16(&m, 1); w16(&m, 1);
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0);
    header(&m, 0x8180, 1, 1); q = wname(&m, "local.test"); w16(&m, 1); w16(&m, 1); a_rr(&m, q, "127.0.0.9");
    pb_dns_observe(m.b, m.n, &r); CHECK(!has(H("127.0.0.9"), "local.test"));

    // 4. hostile input must not crash or loop: pointer loops, truncated records, random garbage
    header(&m, 0x8180, 1, 1); m.b[m.n++] = 0xC0; m.b[m.n++] = 12;            // name pointing at itself
    w16(&m, 1); w16(&m, 1); CHECK(pb_dns_observe(m.b, m.n, &r) == 0);
    header(&m, 0x8180, 1, 1); q = wname(&m, "t.test"); w16(&m, 1); w16(&m, 1); ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 1); w16(&m, 4); m.b[m.n++] = 1;   // rdata truncated
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0);
    srand(7);
    for (int i = 0; i < 200000; i++) {
        size_t n = (size_t)(rand() % 200); uint8_t g[200];
        for (size_t k = 0; k < n; k++) g[k] = (uint8_t)rand();
        if (n >= 12 && (i & 1)) { g[2] = 0x81; g[3] = 0x80; g[5] = 1; g[7] = (uint8_t)(1 + rand() % 3); }
        pb_dns_observe(g, n, &r);
    }

    // 5. bounded table: oldest mappings are evicted and reported
    pb_dns_clear();
    int evicted = 0;
    for (uint32_t i = 0; i < PB_DNS_MAX_ENTRIES + 500; i++) {
        header(&m, 0x8180, 1, 1); q = wname(&m, "bulk.test"); w16(&m, 1); w16(&m, 1);
        ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4); uint32_t ip = 0x0A000000u + 0x010000u + i; m.b[m.n++] = (uint8_t)(ip >> 24); m.b[m.n++] = (uint8_t)(ip >> 16); m.b[m.n++] = (uint8_t)(ip >> 8); m.b[m.n++] = (uint8_t)ip;
        pb_dns_observe(m.b, m.n, &r); evicted += r.nevicted;
    }
    CHECK(pb_dns_count() == PB_DNS_MAX_ENTRIES); CHECK(evicted == 500);
    CHECK(!has(0x0A010000u, "bulk.test") && has(0x0A010000u + 600, "bulk.test"));

    // 6. /etc/hosts style file
    pb_dns_clear();
    FILE *f = fopen("/tmp/pb_dns_test_hosts", "w"); fprintf(f, "# c\n127.0.0.1 localhost\n192.0.2.44 intranet.test wiki.Intranet.test # x\n::1 ip6\nbogus line\n"); fclose(f);
    CHECK(pb_dns_load_hosts("/tmp/pb_dns_test_hosts", &r) == 1);
    CHECK(has(H("192.0.2.44"), "intranet.test") && has(H("192.0.2.44"), "wiki.intranet.test"));
    remove("/tmp/pb_dns_test_hosts");

    // 7. S4.3 strict two-phase validation, TTL=0 rejection (direct & via CNAME), non-IN class, QTYPE, malformed CNAME RDLENGTH
    pb_dns_clear();
    // 7a. Truncated 2nd RR must NOT partially commit the 1st valid A RR
    header(&m, 0x8180, 1, 2); q = wname(&m, "partial.test"); w16(&m, 1); w16(&m, 1);
    a_rr(&m, q, "198.51.100.88");
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4); m.b[m.n++] = 1; // truncated 2nd RR (only 1 of 4 bytes)
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0 && r.nips == 0);
    CHECK(!has(H("198.51.100.88"), "partial.test"));

    // 7b. Direct A RR with TTL=0 must never be cached
    header(&m, 0x8180, 1, 1); q = wname(&m, "zero.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 0); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.89", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0 && r.nips == 0);
    CHECK(!has(H("198.51.100.89"), "zero.test"));

    // 7c. Out-of-order CNAME with TTL=0 propagates TTL=0 to downstream A RR (never cached)
    header(&m, 0x8180, 1, 2); q = wname(&m, "zchain.test"); w16(&m, 1); w16(&m, 1);
    size_t mid = wname(&m, "mid.zchain.test"); w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.90", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    ptr(&m, q); w16(&m, 5); w16(&m, 1); w32(&m, 0); size_t lp0 = m.n; w16(&m, 0); ptr(&m, mid);
    m.b[lp0 + 1] = (uint8_t)(m.n - lp0 - 2);
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0 && r.nips == 0);
    CHECK(!has(H("198.51.100.90"), "zchain.test") && !has(H("198.51.100.90"), "mid.zchain.test"));

    // 7d. Out-of-order valid CNAME chain (TTL > 0) still succeeds
    header(&m, 0x8180, 1, 2); q = wname(&m, "ooo.test"); w16(&m, 1); w16(&m, 1);
    size_t ooo_mid = wname(&m, "cdn.ooo.test"); w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.91", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    ptr(&m, q); w16(&m, 5); w16(&m, 1); w32(&m, 30); size_t lp1 = m.n; w16(&m, 0); ptr(&m, ooo_mid);
    m.b[lp1 + 1] = (uint8_t)(m.n - lp1 - 2);
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1 && r.nips == 1);
    CHECK(has(H("198.51.100.91"), "ooo.test") && has(H("198.51.100.91"), "cdn.ooo.test"));

    // 7e. Malformed CNAME RDLENGTH (extra trailing byte past encoded name) rejected without partial commit
    header(&m, 0x8180, 1, 2); q = wname(&m, "badcname.test"); w16(&m, 1); w16(&m, 1);
    a_rr(&m, q, "198.51.100.92");
    ptr(&m, q); w16(&m, 5); w16(&m, 1); w32(&m, 60); size_t lp2 = m.n; w16(&m, 0); wname(&m, "x.badcname.test");
    m.b[m.n++] = 0xAA; // 1 trailing garbage byte inside RDLENGTH
    m.b[lp2 + 1] = (uint8_t)(m.n - lp2 - 2);
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0 && r.nips == 0);
    CHECK(!has(H("198.51.100.92"), "badcname.test"));

    // 7f. Non-IN class (CH=3) and QTYPE=AAAA carrying unsolicited A record rejected
    header(&m, 0x8180, 1, 1); q = wname(&m, "chaos.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 3 /* CH */); w32(&m, 60); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.93", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0 && !has(H("198.51.100.93"), "chaos.test"));

    header(&m, 0x8180, 1, 1); q = wname(&m, "aaaaonly.test"); w16(&m, 28 /* AAAA */); w16(&m, 1);
    a_rr(&m, q, "198.51.100.94");
    CHECK(pb_dns_observe(m.b, m.n, &r) == 0 && !has(H("198.51.100.94"), "aaaaonly.test"));

    // 8. S5.1 positive monotonic TTL expiration, CNAME min-TTL expiry, clamp >3600s, static /etc/hosts non-expiry, LRU preserved
    pb_dns_clear();
    g_test_clock_ms = 10000;
    pb_dns_set_clock_for_test(test_clock_ms);

    // 8a. CNAME TTL=5s + A TTL=60s -> expires at +5000ms (min-TTL), NOT +60000ms
    header(&m, 0x8180, 1, 2); q = wname(&m, "short.test"); w16(&m, 1); w16(&m, 1);
    size_t c_mid = wname(&m, "edge.short.test"); w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.101", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    ptr(&m, q); w16(&m, 5); w16(&m, 1); w32(&m, 5); size_t lps = m.n; w16(&m, 0); ptr(&m, c_mid);
    m.b[lps + 1] = (uint8_t)(m.n - lps - 2);
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    // Also add a static /etc/hosts entry and a huge-TTL (86400s -> clamped to 3600s) entry
    { FILE *hf = fopen("/tmp/pb_dns_test_hosts_s51", "w"); fprintf(hf, "198.51.100.102 static.test\n"); fclose(hf);
      CHECK(pb_dns_load_hosts("/tmp/pb_dns_test_hosts_s51", &r) == 1); remove("/tmp/pb_dns_test_hosts_s51"); }
    header(&m, 0x8180, 1, 1); q = wname(&m, "clamped.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 86400); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.103", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);

    g_test_clock_ms = 14999; // 4.999s elapsed: short.test still live
    CHECK(has(H("198.51.100.101"), "short.test") && has(H("198.51.100.101"), "edge.short.test"));
    CHECK(pb_dns_count() == 3);

    g_test_clock_ms = 15000; // exact 5.000s deadline: short.test expired in lookup, for_each, and count
    int live_seen = 0;
    pb_dns_for_each(count_cb, &live_seen);
    CHECK(live_seen == 2);
    CHECK(!has(H("198.51.100.101"), "short.test") && pb_dns_count() == 2);
    CHECK(has(H("198.51.100.102"), "static.test") && has(H("198.51.100.103"), "clamped.test"));

    g_test_clock_ms = 10000 + (uint64_t)PB_DNS_MAX_TTL_SEC * 1000ull; // 3600s: clamped.test expires, static.test survives
    CHECK(pb_dns_prune_expired() == 1);
    CHECK(!has(H("198.51.100.103"), "clamped.test"));
    CHECK(has(H("198.51.100.102"), "static.test") && pb_dns_count() == 1);

    // 8b. Shared IP with mixed TTLs: short name expires while longer name + "most recent" order survive
    header(&m, 0x8180, 1, 1); q = wname(&m, "a.shared.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.104", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    header(&m, 0x8180, 1, 1); q = wname(&m, "b.shared.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 20); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.104", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    g_test_clock_ms += 3000;
    CHECK(!has(H("198.51.100.104"), "a.shared.test") && has(H("198.51.100.104"), "b.shared.test"));

    // 8c. Regression: lazy expiry via lookup / add_mapping / for_each / count MUST still advance
    //     pb_dns_prune_and_gen() so maint_loop rearms kernel dom_hit even when pb_dns_prune_expired()==0.
    pb_dns_clear();
    g_test_clock_ms = 50000;
    uint64_t g0 = pb_dns_prune_and_gen();
    // Insert 4 short-lived entries (TTL=2s) to test all 4 lazy-pruning paths
    const char *lazy_hosts[4] = { "lazy-lookup.test", "lazy-add.test", "lazy-foreach.test", "lazy-count.test" };
    const char *lazy_ips[4]   = { "198.51.100.110", "198.51.100.111", "198.51.100.112", "198.51.100.113" };
    for (int i = 0; i < 4; i++) {
        header(&m, 0x8180, 1, 1); q = wname(&m, lazy_hosts[i]); w16(&m, 1); w16(&m, 1);
        ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
        struct in_addr a; inet_pton(AF_INET, lazy_ips[i], &a); memcpy(m.b + m.n, &a, 4); m.n += 4;
        CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    }
    // Before expiry: generation unchanged (no spurious rearm)
    CHECK(pb_dns_prune_and_gen() == g0);

    // Path 1: lookup lazily removes expired entry before maint_loop runs
    g_test_clock_ms = 52000;
    CHECK(!has(H(lazy_ips[0]), lazy_hosts[0]));
    // Suppose only entry 0 was expired (bump others? here test lookup specifically with its own clock):
    pb_dns_clear();
    g_test_clock_ms = 60000;
    uint64_t base_gen = pb_dns_prune_and_gen();
    header(&m, 0x8180, 1, 1); q = wname(&m, "only-lookup.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.120", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    g_test_clock_ms = 62000;
    CHECK(!has(H("198.51.100.120"), "only-lookup.test"));  // lazily removed by lookup
    CHECK(pb_dns_prune_expired() == 0);                     // maint sees 0 newly pruned
    uint64_t g_after_lookup = pb_dns_prune_and_gen();
    CHECK(g_after_lookup > base_gen);                       // yet persistent gen advanced -> maint MUST rearm!
    CHECK(pb_dns_prune_and_gen() == g_after_lookup);        // stable after maint consumes it

    // Path 2: add_mapping lazily removes expired name on same IP
    header(&m, 0x8180, 1, 1); q = wname(&m, "old-add.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.121", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    g_test_clock_ms = 64000;
    header(&m, 0x8180, 1, 1); q = wname(&m, "new-add.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 60); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.121", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);               // add_mapping lazily prunes old-add.test
    CHECK(pb_dns_prune_expired() == 0);
    uint64_t g_after_add = pb_dns_prune_and_gen();
    CHECK(g_after_add > g_after_lookup);

    // Path 3: pb_dns_for_each lazily removes expired entry
    header(&m, 0x8180, 1, 1); q = wname(&m, "only-foreach.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.122", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    g_test_clock_ms = 66000;
    int seen_fe = 0;
    pb_dns_for_each(count_cb, &seen_fe);
    CHECK(pb_dns_prune_expired() == 0);
    uint64_t g_after_fe = pb_dns_prune_and_gen();
    CHECK(g_after_fe > g_after_add);

    // Path 4: pb_dns_count lazily removes expired entry
    header(&m, 0x8180, 1, 1); q = wname(&m, "only-count.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.123", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    g_test_clock_ms = 68000;
    CHECK(pb_dns_count() == 1);                             // only new-add.test (60s) remains
    CHECK(pb_dns_prune_expired() == 0);
    uint64_t g_after_cnt = pb_dns_prune_and_gen();
    CHECK(g_after_cnt > g_after_fe);

    // Path 5: expiry occurring DURING an in-progress rearm is NOT lost when maint records gen_before
    header(&m, 0x8180, 1, 1); q = wname(&m, "mid-rearm.test"); w16(&m, 1); w16(&m, 1);
    ptr(&m, q); w16(&m, 1); w16(&m, 1); w32(&m, 2); w16(&m, 4);
    { struct in_addr a; inet_pton(AF_INET, "198.51.100.124", &a); memcpy(m.b + m.n, &a, 4); m.n += 4; }
    CHECK(pb_dns_observe(m.b, m.n, &r) == 1);
    uint64_t gen_before_rearm = pb_dns_prune_and_gen();
    g_test_clock_ms = 70000;                                // expires while rearm is running
    CHECK(!has(H("198.51.100.124"), "mid-rearm.test"));
    uint64_t last_dns_gen = gen_before_rearm;               // maint records pre-rearm gen
    CHECK(pb_dns_prune_and_gen() != last_dns_gen);          // next tick MUST still see pending rearm!

    pb_dns_set_clock_for_test(NULL);

    printf(fails ? "DNS TESTS FAILED (%d)\n" : "dns tests passed\n", fails);
    return fails != 0;
}
