#include <stdbool.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "pb_dns.h"

#define BUCKETS 16384

struct ent {
    uint32_t ip;
    char *names[PB_DNS_MAX_NAMES];
    uint64_t expire_ms[PB_DNS_MAX_NAMES];   // 0 = static (/etc/hosts, never expires); >0 = monotonic ms deadline
    int n;
    struct ent *hnext;                      // hash chain
    struct ent *prev, *next;                // age order: head = oldest
};

static struct {
    pthread_mutex_t lock;
    struct ent *bucket[BUCKETS];
    struct ent *head, *tail;
    size_t count;
    uint64_t invalidation_gen;              // monotonic count of expired/evicted removals across all paths
} T = { .lock = PTHREAD_MUTEX_INITIALIZER };

static uint64_t (*g_clock_override)(void) = NULL;

static uint64_t dns_now_ms(void)
{
    if (g_clock_override) return g_clock_override();
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

void pb_dns_set_clock_for_test(uint64_t (*clock_ms_fn)(void))
{
    pthread_mutex_lock(&T.lock);
    g_clock_override = clock_ms_fn;
    pthread_mutex_unlock(&T.lock);
}

static unsigned hash_ip(uint32_t ip) { ip *= 2654435761u; return (ip >> 12) & (BUCKETS - 1); }

static void ent_unlink_age(struct ent *e)
{
    if (e->prev) e->prev->next = e->next; else T.head = e->next;
    if (e->next) e->next->prev = e->prev; else T.tail = e->prev;
    e->prev = e->next = NULL;
}

static void ent_push_tail(struct ent *e)
{
    e->prev = T.tail; e->next = NULL;
    if (T.tail) T.tail->next = e; else T.head = e;
    T.tail = e;
}

static void ent_free(struct ent *e)
{
    for (int i = 0; i < e->n; i++) free(e->names[i]);
    free(e);
}

static void ent_remove_locked(struct ent *e)
{
    ent_unlink_age(e);
    for (struct ent **pp = &T.bucket[hash_ip(e->ip)]; *pp; pp = &(*pp)->hnext)
        if (*pp == e) { *pp = e->hnext; break; }
    ent_free(e);
    T.count--;
}

static size_t ent_prune_names_locked(struct ent *e, uint64_t now)
{
    size_t removed = 0;
    int dst = 0;
    for (int i = 0; i < e->n; i++) {
        if (e->expire_ms[i] != 0 && e->expire_ms[i] <= now) {
            free(e->names[i]);
            removed++;
        } else {
            if (dst != i) {
                e->names[dst] = e->names[i];
                e->expire_ms[dst] = e->expire_ms[i];
            }
            dst++;
        }
    }
    e->n = dst;
    if (removed > 0) T.invalidation_gen += removed;
    return removed;
}

static void evict_oldest(struct pb_dns_result *res)
{
    struct ent *e = T.head;
    if (!e) return;
    if (res && res->nevicted < 32) res->evicted[res->nevicted++] = e->ip;
    ent_remove_locked(e);
    T.invalidation_gen++;
}

static struct ent *find(uint32_t ip)
{
    for (struct ent *e = T.bucket[hash_ip(ip)]; e; e = e->hnext) if (e->ip == ip) return e;
    return NULL;
}

// Adds names to ip's entry (creating it), refreshing its LRU age and per-name expiry.
// exp_ms == 0 marks static /etc/hosts entries (never expire); >0 is a CLOCK_MONOTONIC ms deadline.
// Caller holds T.lock.
static void add_mapping(uint32_t ip, char names[][256], int nn, uint64_t exp_ms, uint64_t now, struct pb_dns_result *res)
{
    struct ent *e = find(ip);
    if (e) {
        ent_prune_names_locked(e, now);
    }
    if (!e) {
        while (T.count >= PB_DNS_MAX_ENTRIES) evict_oldest(res);
        e = calloc(1, sizeof *e);
        if (!e) return;
        e->ip = ip;
        unsigned h = hash_ip(ip);
        e->hnext = T.bucket[h]; T.bucket[h] = e;
        T.count++;
    } else {
        ent_unlink_age(e);
    }
    ent_push_tail(e);
    for (int i = 0; i < nn; i++) {
        int existing = -1;
        for (int j = 0; j < e->n; j++) if (!strcmp(e->names[j], names[i])) { existing = j; break; }
        if (existing >= 0) {
            if (exp_ms == 0 || e->expire_ms[existing] == 0) e->expire_ms[existing] = 0;
            else e->expire_ms[existing] = exp_ms;
            continue;
        }
        char *c = strdup(names[i]);
        if (!c) continue;
        if (e->n == PB_DNS_MAX_NAMES) {
            free(e->names[0]);
            memmove(&e->names[0], &e->names[1], (PB_DNS_MAX_NAMES - 1) * sizeof(char *));
            memmove(&e->expire_ms[0], &e->expire_ms[1], (PB_DNS_MAX_NAMES - 1) * sizeof(uint64_t));
            e->n--;
            T.invalidation_gen++;
        }
        e->names[e->n] = c;
        e->expire_ms[e->n] = exp_ms;
        e->n++;
    }
    if (e->n == 0) {
        ent_remove_locked(e);
        return;
    }
    // names[0] is the name the application asked for: keep it last, where the lookup reports "most recent"
    for (int j = 0; j + 1 < e->n && nn > 0; j++) {
        if (strcmp(e->names[j], names[0]) != 0) continue;
        char *q = e->names[j];
        uint64_t qe = e->expire_ms[j];
        memmove(&e->names[j], &e->names[j + 1], (size_t)(e->n - j - 1) * sizeof(char *));
        memmove(&e->expire_ms[j], &e->expire_ms[j + 1], (size_t)(e->n - j - 1) * sizeof(uint64_t));
        e->names[e->n - 1] = q;
        e->expire_ms[e->n - 1] = qe;
        break;
    }
    if (res) {
        bool dup = false;
        for (int i = 0; i < res->nips; i++) if (res->ips[i] == ip) dup = true;
        if (!dup && res->nips < 32) res->ips[res->nips++] = ip;
    }
}


// Reads a (possibly compressed) name at *off into out (lower-case, dotted). Advances *off past the name as stored at that
// position. Returns false on malformed data.
static bool read_name(const uint8_t *m, size_t len, size_t *off, char *out, size_t outsz)
{
    size_t pos = *off, o = 0;
    int hops = 0;
    bool jumped = false;
    for (;;) {
        if (pos >= len) return false;
        uint8_t l = m[pos];
        if (l == 0) { pos++; break; }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return false;
            size_t ptr = ((size_t)(l & 0x3F) << 8) | m[pos + 1];
            if (!jumped) *off = pos + 2;
            jumped = true;
            if (++hops > 16 || ptr >= len) return false;
            pos = ptr;
            continue;
        }
        if (l & 0xC0) return false;
        if (pos + 1 + l > len) return false;
        if (o + l + 2 > outsz) return false;
        if (o) out[o++] = '.';
        for (uint8_t i = 0; i < l; i++) out[o++] = (char)tolower(m[pos + 1 + i]);
        pos += 1u + l;
    }
    out[o] = 0;
    if (!jumped) *off = pos;
    return true;
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

int pb_dns_observe(const uint8_t *m, size_t len, struct pb_dns_result *res)
{
    if (res) memset(res, 0, sizeof *res);
    if (len < 12) return 0;
    uint16_t flags = rd16(m + 2), qd = rd16(m + 4), an = rd16(m + 6);
    if (!(flags & 0x8000) || (flags & 0x7800) || (flags & 0x000F)) return 0;   // response, QUERY opcode, NOERROR only
    if (qd == 0 || qd > 4 || an == 0 || an > 128) return 0;

    char names[PB_DNS_MAX_NAMES][256];
    uint32_t name_ttl[PB_DNS_MAX_NAMES];
    int nn = 0;
    bool want_a = false;
    size_t off = 12;
    char buf[256];
    for (int i = 0; i < qd; i++) {
        if (!read_name(m, len, &off, buf, sizeof buf) || off + 4 > len) return 0;
        uint16_t qtype = rd16(m + off), qclass = rd16(m + off + 2);
        off += 4;
        if (qclass != 1) return 0;
        if (qtype == 1 || qtype == 255) want_a = true;
        if (buf[0] && nn < PB_DNS_MAX_NAMES) {
            bool dup = false;
            for (int k = 0; k < nn; k++) if (!strcmp(names[k], buf)) dup = true;
            if (!dup) { strcpy(names[nn], buf); name_ttl[nn] = UINT32_MAX; nn++; }
        }
    }
    if (!want_a || !nn) return 0;

    // Phase 1: strictly parse and bounds-check EVERY answer RR before publishing anything.
    uint32_t ips[64];
    uint32_t ip_ttl[64];
    int nips = 0;
    struct { size_t rdata; uint32_t ttl; uint16_t type, rclass, rdlen; char owner[256]; char cname_target[256]; } rr[128];
    int nrr = 0;
    for (int i = 0; i < an; i++) {
        char owner[256];
        if (!read_name(m, len, &off, owner, sizeof owner) || off + 10 > len) return 0;
        uint16_t type = rd16(m + off), rclass = rd16(m + off + 2), rdlen = rd16(m + off + 8);
        uint32_t ttl = rd32(m + off + 4);
        size_t rd = off + 10;
        if (rd + rdlen > len) return 0;
        rr[nrr].cname_target[0] = '\0';
        if (rclass == 1 && type == 5) {
            size_t o2 = rd;
            if (!read_name(m, len, &o2, rr[nrr].cname_target, sizeof rr[nrr].cname_target) || o2 != rd + rdlen)
                return 0;
        }
        strcpy(rr[nrr].owner, owner);
        rr[nrr].type = type;
        rr[nrr].rclass = rclass;
        rr[nrr].ttl = ttl;
        rr[nrr].rdlen = rdlen;
        rr[nrr].rdata = rd;
        nrr++;
        off = rd + rdlen;
    }

    // Phase 2: fixed-point CNAME expansion (handles out-of-order chains) with true min-TTL propagation.
    // Only records descending from the question count; out-of-bailiwick records are ignored.
    for (int round = 0; round < 8; round++) {
        bool grew = false;
        for (int i = 0; i < nrr; i++) {
            if (rr[i].rclass != 1 || rr[i].type != 5 || rr[i].cname_target[0] == '\0') continue;
            int oi = -1;
            for (int k = 0; k < nn; k++) if (!strcmp(names[k], rr[i].owner)) { oi = k; break; }
            if (oi < 0) continue;
            uint32_t chain_ttl = rr[i].ttl < name_ttl[oi] ? rr[i].ttl : name_ttl[oi];
            int ti = -1;
            for (int k = 0; k < nn; k++) if (!strcmp(names[k], rr[i].cname_target)) { ti = k; break; }
            if (ti >= 0) {
                if (chain_ttl < name_ttl[ti]) { name_ttl[ti] = chain_ttl; grew = true; }
            } else if (nn < PB_DNS_MAX_NAMES) {
                strcpy(names[nn], rr[i].cname_target);
                name_ttl[nn] = chain_ttl;
                nn++;
                grew = true;
            }
        }
        if (!grew) break;
    }

    // Phase 3: collect validated IN A records whose effective chain TTL > 0 (TTL 0 is never cached).
    for (int i = 0; i < nrr; i++) {
        if (rr[i].rclass != 1 || rr[i].type != 1 || rr[i].rdlen != 4 || nips >= 64) continue;
        int oi = -1;
        for (int k = 0; k < nn; k++) if (!strcmp(names[k], rr[i].owner)) { oi = k; break; }
        if (oi < 0) continue;                              // out of bailiwick
        uint32_t eff_ttl = rr[i].ttl < name_ttl[oi] ? rr[i].ttl : name_ttl[oi];
        if (eff_ttl == 0) continue;
        if (eff_ttl > PB_DNS_MAX_TTL_SEC) eff_ttl = PB_DNS_MAX_TTL_SEC;
        ips[nips] = ((uint32_t)m[rr[i].rdata] << 24) | ((uint32_t)m[rr[i].rdata + 1] << 16) | ((uint32_t)m[rr[i].rdata + 2] << 8) | m[rr[i].rdata + 3];
        ip_ttl[nips] = eff_ttl;
        nips++;
    }
    if (!nips) return 0;

    char cache_names[PB_DNS_MAX_NAMES][256];
    int cnn = 0;
    for (int k = 0; k < nn; k++) {
        if (name_ttl[k] > 0) strcpy(cache_names[cnn++], names[k]);
    }
    if (!cnn) return 0;

    pthread_mutex_lock(&T.lock);
    uint64_t now = dns_now_ms();
    for (int i = 0; i < nips; i++) {
        uint32_t ip = ips[i];
        if ((ip >> 24) == 127 || ip == 0) continue;              // answers pointing at loopback/unspecified are never redirected
        uint64_t exp_ms = now + (uint64_t)ip_ttl[i] * 1000ull;
        if (exp_ms == 0) exp_ms = 1;
        add_mapping(ip, cache_names, cnn, exp_ms, now, res);
    }
    pthread_mutex_unlock(&T.lock);
    return nips;
}

int pb_dns_lookup(uint32_t ip, char out[][256], int max)
{
    int n = 0;
    pthread_mutex_lock(&T.lock);
    struct ent *e = find(ip);
    if (e) {
        uint64_t now = dns_now_ms();
        ent_prune_names_locked(e, now);
        if (e->n == 0) {
            ent_remove_locked(e);
        } else {
            for (; n < e->n && n < max; n++) snprintf(out[n], 256, "%s", e->names[n]);
        }
    }
    pthread_mutex_unlock(&T.lock);
    return n;
}

int pb_dns_load_hosts(const char *path, struct pb_dns_result *res)
{
    if (res) memset(res, 0, sizeof *res);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[1024];
    int added = 0;
    while (fgets(line, sizeof line, f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = 0;
        char *save = NULL, *ipstr = strtok_r(line, " \t\r\n", &save);
        struct in_addr a;
        if (!ipstr || inet_pton(AF_INET, ipstr, &a) != 1) continue;
        uint32_t ip = ntohl(a.s_addr);
        if ((ip >> 24) == 127 || ip == 0) continue;
        char names[PB_DNS_MAX_NAMES][256];
        int nn = 0;
        for (char *nm; nn < PB_DNS_MAX_NAMES && (nm = strtok_r(NULL, " \t\r\n", &save)); ) {
            snprintf(names[nn], 256, "%s", nm);
            for (char *c = names[nn]; *c; c++) *c = (char)tolower((unsigned char)*c);
            nn++;
        }
        if (!nn) continue;
        pthread_mutex_lock(&T.lock);
        uint64_t now = dns_now_ms();
        add_mapping(ip, names, nn, 0 /* static: never expires */, now, res);
        pthread_mutex_unlock(&T.lock);
        added++;
    }
    fclose(f);
    return added;
}

static size_t prune_expired_locked(uint64_t now)
{
    size_t removed = 0;
    for (struct ent *e = T.head, *next; e; e = next) {
        next = e->next;
        removed += ent_prune_names_locked(e, now);
        if (e->n == 0) ent_remove_locked(e);
    }
    return removed;
}

size_t pb_dns_prune_expired(void)
{
    pthread_mutex_lock(&T.lock);
    size_t removed = prune_expired_locked(dns_now_ms());
    pthread_mutex_unlock(&T.lock);
    return removed;
}

uint64_t pb_dns_prune_and_gen(void)
{
    pthread_mutex_lock(&T.lock);
    prune_expired_locked(dns_now_ms());
    uint64_t gen = T.invalidation_gen;
    pthread_mutex_unlock(&T.lock);
    return gen;
}

void pb_dns_for_each(void (*cb)(uint32_t, const char *const *, int, void *), void *ctx)
{
    pthread_mutex_lock(&T.lock);
    uint64_t now = dns_now_ms();
    for (struct ent *e = T.head, *next; e; e = next) {
        next = e->next;
        ent_prune_names_locked(e, now);
        if (e->n == 0) {
            ent_remove_locked(e);
            continue;
        }
        cb(e->ip, (const char *const *)e->names, e->n, ctx);
    }
    pthread_mutex_unlock(&T.lock);
}

void pb_dns_clear(void)
{
    pthread_mutex_lock(&T.lock);
    while (T.head) evict_oldest(NULL);
    pthread_mutex_unlock(&T.lock);
}

size_t pb_dns_count(void)
{
    pthread_mutex_lock(&T.lock);
    prune_expired_locked(dns_now_ms());
    size_t n = T.count;
    pthread_mutex_unlock(&T.lock);
    return n;
}
