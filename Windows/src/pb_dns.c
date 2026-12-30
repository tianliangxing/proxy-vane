#include "pb_internal.h"

// DNS snoop cache: maps intercepted A/AAAA answers back to hostnames.
#define DNS_CACHE_MAX_ENTRIES 4096

static LONG g_dns_v4_count = 0;
static LONG g_dns_v6_count = 0;

static BOOL dns_is_safe_host(const char *s)
{
    if (!s || s[0] == '\0') return FALSE;
    size_t n = strlen(s);
    if (n > 253 || s[0] == '.' || s[n - 1] == '.') return FALSE;
    BOOL all_num_or_dot = TRUE;
    for (size_t i = 0; i < n; i++)
    {
        unsigned char c = (unsigned char)s[i];
        BOOL ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return FALSE;
        if (!((c >= '0' && c <= '9') || c == '.')) all_num_or_dot = FALSE;
    }
    return !all_num_or_dot;
}

static BOOL dns_is_bad_ipv4(UINT32 ip_be)
{
    const UINT8 *b = (const UINT8 *)&ip_be;
    return b[0] == 0 || b[0] == 127;
}

static BOOL dns_is_bad_ipv6(const UINT8 ip6[16])
{
    static const UINT8 unspec[16] = {0};
    static const UINT8 loop6[16]  = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const UINT8 v4map[12]  = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    if (memcmp(ip6, unspec, 16) == 0 || memcmp(ip6, loop6, 16) == 0) return TRUE;
    if (memcmp(ip6, v4map, 12) == 0 && (ip6[12] == 0 || ip6[12] == 127)) return TRUE;
    return FALSE;
}

static ULONGLONG dns_clamp_ttl_ms(UINT32 ttl_sec)
{
    if (ttl_sec == 0) return 0; // TTL 0 must never be persistently cached
    if (ttl_sec > 3600) ttl_sec = 3600;
    return (ULONGLONG)ttl_sec * 1000ull;
}

static void dns_lower_ascii(char *s)
{
    for (; *s; s++)
        if (*s >= 'A' && *s <= 'Z') *s = (char)(*s + ('a' - 'A'));
}

// dns cache
void dns_cache_init(void)
{
    InitializeSRWLock(&g_dns_cache_lock);
    memset(g_dns_cache,    0, sizeof(g_dns_cache));
    memset(g_dns_cache_v6, 0, sizeof(g_dns_cache_v6));
    g_dns_v4_count = 0;
    g_dns_v6_count = 0;
}

UINT32 dns_bucket(UINT32 ip)
{
    return (ip * 2654435761u) >> (32 - 10);  // Knuth multiplicative hash 1024 buckets
}

static void dns_cache_store_ttl(UINT32 ip, const char *domain, ULONGLONG ttl_ms)
{
    if (!domain || domain[0] == '\0' || dns_is_bad_ipv4(ip)) return;
    char norm[256];
    strncpy_s(norm, sizeof(norm), domain, _TRUNCATE);
    dns_lower_ascii(norm);
    if (!dns_is_safe_host(norm)) return;

    UINT32 bucket = dns_bucket(ip);
    ULONGLONG now = GetTickCount64();

    AcquireSRWLockExclusive(&g_dns_cache_lock);
    DNS_CACHE_ENTRY *e = g_dns_cache[bucket];
    while (e)
    {
        if (e->ip == ip)
        {
            strncpy_s(e->domain, sizeof(e->domain), norm, _TRUNCATE);
            e->expire_tick = now + ttl_ms;
            ReleaseSRWLockExclusive(&g_dns_cache_lock);
            return;
        }
        e = e->next;
    }
    if (g_dns_v4_count >= DNS_CACHE_MAX_ENTRIES)
    {
        // Reclaim expired entries from this bucket before dropping new inserts.
        DNS_CACHE_ENTRY **pp = &g_dns_cache[bucket];
        while (*pp != NULL)
        {
            if ((*pp)->expire_tick <= now)
            {
                DNS_CACHE_ENTRY *dead = *pp;
                *pp = dead->next;
                free(dead);
                g_dns_v4_count--;
            }
            else pp = &(*pp)->next;
        }
    }
    if (g_dns_v4_count < DNS_CACHE_MAX_ENTRIES)
    {
        DNS_CACHE_ENTRY *ne = (DNS_CACHE_ENTRY *)malloc(sizeof(DNS_CACHE_ENTRY));
        if (ne)
        {
            ne->ip          = ip;
            ne->expire_tick = now + ttl_ms;
            strncpy_s(ne->domain, sizeof(ne->domain), norm, _TRUNCATE);
            ne->next            = g_dns_cache[bucket];
            g_dns_cache[bucket] = ne;
            g_dns_v4_count++;
        }
    }
    ReleaseSRWLockExclusive(&g_dns_cache_lock);
}

void dns_cache_store(UINT32 ip, const char *domain)
{
    dns_cache_store_ttl(ip, domain, DNS_CACHE_TTL_MS);
}

BOOL dns_cache_lookup(UINT32 ip, char *out_domain, size_t out_size)
{
    UINT32 bucket = dns_bucket(ip);
    ULONGLONG now = GetTickCount64();
    BOOL found = FALSE;

    AcquireSRWLockShared(&g_dns_cache_lock);
    DNS_CACHE_ENTRY *e = g_dns_cache[bucket];
    while (e)
    {
        if (e->ip == ip && e->expire_tick > now)
        {
            strncpy_s(out_domain, out_size, e->domain, _TRUNCATE);
            found = TRUE;
            break;
        }
        e = e->next;
    }
    ReleaseSRWLockShared(&g_dns_cache_lock);
    return found;
}

UINT32 dns_bucket_v6(const UINT8 ip6[16])
{
    // FNV-1a over 16 bytes, folded to DNS_CACHE_BUCKETS
    UINT32 h = 2166136261u;
    for (int i = 0; i < 16; i++)
        h = (h ^ ip6[i]) * 16777619u;
    return h & (DNS_CACHE_BUCKETS - 1);
}

static void dns_cache_store_v6_ttl(const UINT8 ip6[16], const char *domain, ULONGLONG ttl_ms)
{
    if (!domain || domain[0] == '\0' || dns_is_bad_ipv6(ip6)) return;
    char norm[256];
    strncpy_s(norm, sizeof(norm), domain, _TRUNCATE);
    dns_lower_ascii(norm);
    if (!dns_is_safe_host(norm)) return;

    UINT32 bucket = dns_bucket_v6(ip6);
    ULONGLONG now = GetTickCount64();

    AcquireSRWLockExclusive(&g_dns_cache_lock);
    DNS_CACHE_ENTRY_V6 *e = g_dns_cache_v6[bucket];
    while (e)
    {
        if (memcmp(e->ip6, ip6, 16) == 0)
        {
            strncpy_s(e->domain, sizeof(e->domain), norm, _TRUNCATE);
            e->expire_tick = now + ttl_ms;
            ReleaseSRWLockExclusive(&g_dns_cache_lock);
            return;
        }
        e = e->next;
    }
    if (g_dns_v6_count >= DNS_CACHE_MAX_ENTRIES)
    {
        DNS_CACHE_ENTRY_V6 **pp6 = &g_dns_cache_v6[bucket];
        while (*pp6 != NULL)
        {
            if ((*pp6)->expire_tick <= now)
            {
                DNS_CACHE_ENTRY_V6 *dead = *pp6;
                *pp6 = dead->next;
                free(dead);
                g_dns_v6_count--;
            }
            else pp6 = &(*pp6)->next;
        }
    }
    if (g_dns_v6_count < DNS_CACHE_MAX_ENTRIES)
    {
        DNS_CACHE_ENTRY_V6 *ne = (DNS_CACHE_ENTRY_V6 *)malloc(sizeof(DNS_CACHE_ENTRY_V6));
        if (ne)
        {
            memcpy(ne->ip6, ip6, 16);
            ne->expire_tick = now + ttl_ms;
            strncpy_s(ne->domain, sizeof(ne->domain), norm, _TRUNCATE);
            ne->next = g_dns_cache_v6[bucket];
            g_dns_cache_v6[bucket] = ne;
            g_dns_v6_count++;
        }
    }
    ReleaseSRWLockExclusive(&g_dns_cache_lock);
}

void dns_cache_store_v6(const UINT8 ip6[16], const char *domain)
{
    dns_cache_store_v6_ttl(ip6, domain, DNS_CACHE_TTL_MS);
}

BOOL dns_cache_lookup_v6(const UINT8 ip6[16], char *out_domain, size_t out_size)
{
    UINT32 bucket = dns_bucket_v6(ip6);
    ULONGLONG now = GetTickCount64();
    BOOL found = FALSE;

    AcquireSRWLockShared(&g_dns_cache_lock);
    DNS_CACHE_ENTRY_V6 *e = g_dns_cache_v6[bucket];
    while (e)
    {
        if (memcmp(e->ip6, ip6, 16) == 0 && e->expire_tick > now)
        {
            strncpy_s(out_domain, out_size, e->domain, _TRUNCATE);
            found = TRUE;
            break;
        }
        e = e->next;
    }
    ReleaseSRWLockShared(&g_dns_cache_lock);
    return found;
}

// Parse a DNS name (with pointer compression) at msg[*offset] into dst.
// Advances *offset past the name on success.
BOOL dns_parse_name(const UINT8 *msg, int msg_len, int *offset, char *dst, int dst_len)
{
    if (!msg || !offset || !dst || dst_len <= 1 || *offset < 0) return FALSE;
    int pos    = *offset;
    int out    = 0;
    int jumps  = 0;
    BOOL jumped      = FALSE;
    int  jumped_end  = -1;

    while (pos < msg_len)
    {
        UINT8 b = msg[pos];
        if (b == 0x00)
        {
            dst[out] = '\0';
            if (!jumped) *offset = pos + 1;
            else         *offset = jumped_end;
            return TRUE;
        }
        if ((b & 0xC0) == 0xC0)
        {
            if (pos + 1 >= msg_len) return FALSE;
            int target = ((b & 0x3F) << 8) | msg[pos + 1];
            if (target >= msg_len || target == pos) return FALSE;
            if (!jumped) jumped_end = pos + 2;
            jumped = TRUE;
            pos = target;
            if (++jumps > 16) return FALSE;
            continue;
        }
        if ((b & 0xC0) != 0) return FALSE;   // reserved EDNS/extended label bits
        int label_len = (int)b;
        if (label_len > 63) return FALSE;
        pos++;
        if (pos + label_len > msg_len)       return FALSE;
        if (out + label_len + (out > 0 ? 1 : 0) >= dst_len || out + label_len + (out > 0 ? 1 : 0) > 253)
            return FALSE;
        if (out > 0) dst[out++] = '.';
        for (int k = 0; k < label_len; k++)
        {
            UINT8 ch = msg[pos + k];
            if (ch >= 'A' && ch <= 'Z') ch = (UINT8)(ch + ('a' - 'A'));
            dst[out++] = (char)ch;
        }
        pos += label_len;
    }
    return FALSE;
}

// Snoop an inbound DNS response (UDP payload starting at the DNS header).
// NOTE: Passive snoop path has no active query context, so it cannot claim (server, txid, qname, qtype)
// correlation with an outgoing query. It performs full two-phase validation of every answer RR,
// supports out-of-order multi-hop CNAME chains with true minimum TTL propagation (never raising
// short TTLs and never caching TTL == 0), and skips loopback/unspecified addresses.
typedef struct {
    char owner[256];
    char cname_target[256];
    UINT16 type;
    UINT16 rclass;
    UINT32 ttl;
    int offset;
    UINT16 rdlen;
} DNS_PARSED_RR;

void snoop_dns_response(const UINT8 *payload, int payload_len)
{
    if (!payload || payload_len < 12) return;

    UINT16 flags   = ((UINT16)payload[2] << 8) | payload[3];
    if (!(flags & 0x8000)) return;   // not a response (QR=0)
    if  (flags & 0x7800)   return;   // OPCODE != QUERY
    if  (flags & 0x000F)   return;   // RCODE != NOERROR

    UINT16 qdcount = ((UINT16)payload[4] << 8) | payload[5];
    UINT16 ancount = ((UINT16)payload[6] << 8) | payload[7];
    if (qdcount == 0 || ancount == 0 || ancount > 64) return;

    int offset = 12;

    // Extract the first question's name/type/class as the canonical hostname for this answer.
    char qname[256];
    if (!dns_parse_name(payload, payload_len, &offset, qname, sizeof(qname))) return;
    if (!dns_is_safe_host(qname)) return;
    if (offset + 4 > payload_len) return;
    UINT16 qtype  = ((UINT16)payload[offset + 0] << 8) | payload[offset + 1];
    UINT16 qclass = ((UINT16)payload[offset + 2] << 8) | payload[offset + 3];
    if (qclass != 1) return;
    offset += 4;

    // Skip any remaining questions
    for (int q = 1; q < qdcount && offset < payload_len; q++)
    {
        char tmp[256];
        if (!dns_parse_name(payload, payload_len, &offset, tmp, sizeof(tmp))) return;
        if (offset + 4 > payload_len) return;
        offset += 4;
    }

    // Phase 1: strictly parse and bounds-check EVERY answer RR before publishing anything.
    DNS_PARSED_RR rrs[64];
    int nrrs = 0;
    for (int i = 0; i < ancount; i++)
    {
        DNS_PARSED_RR *rr = &rrs[nrrs];
        memset(rr, 0, sizeof(*rr));
        if (!dns_parse_name(payload, payload_len, &offset, rr->owner, sizeof(rr->owner))) return;
        if (offset + 10 > payload_len) return;

        rr->type   = ((UINT16)payload[offset + 0] << 8) | payload[offset + 1];
        rr->rclass = ((UINT16)payload[offset + 2] << 8) | payload[offset + 3];
        rr->ttl    = ((UINT32)payload[offset + 4] << 24) | ((UINT32)payload[offset + 5] << 16) |
                     ((UINT32)payload[offset + 6] << 8)  | (UINT32)payload[offset + 7];
        rr->rdlen  = ((UINT16)payload[offset + 8] << 8) | payload[offset + 9];
        offset += 10;
        if (offset + rr->rdlen > payload_len) return;
        rr->offset = offset;

        if (rr->rclass == 1 && rr->type == 5 /* CNAME */)
        {
            int cname_off = offset;
            char target[256];
            if (!dns_parse_name(payload, payload_len, &cname_off, target, sizeof(target)) ||
                cname_off > offset + rr->rdlen)
                return;
            if (dns_is_safe_host(target))
                strncpy_s(rr->cname_target, sizeof(rr->cname_target), target, _TRUNCATE);
        }
        offset += rr->rdlen;
        nrrs++;
    }

    // Phase 2: fixed-point CNAME expansion (supports out-of-order multi-hop chains) with min TTL propagation.
    char owners[9][256];
    UINT32 owner_ttl[9];
    int nowners = 1;
    strncpy_s(owners[0], sizeof(owners[0]), qname, _TRUNCATE);
    owner_ttl[0] = 0xFFFFFFFFu;

    for (int pass = 0; pass < 8; pass++)
    {
        BOOL changed = FALSE;
        for (int i = 0; i < nrrs; i++)
        {
            const DNS_PARSED_RR *rr = &rrs[i];
            if (rr->rclass != 1 || rr->type != 5 || rr->cname_target[0] == '\0') continue;
            int pi = -1;
            for (int k = 0; k < nowners; k++)
                if (strcmp(rr->owner, owners[k]) == 0) { pi = k; break; }
            if (pi < 0) continue;
            UINT32 chain_ttl = rr->ttl < owner_ttl[pi] ? rr->ttl : owner_ttl[pi];
            int ti = -1;
            for (int k = 0; k < nowners; k++)
                if (strcmp(rr->cname_target, owners[k]) == 0) { ti = k; break; }
            if (ti >= 0)
            {
                if (chain_ttl < owner_ttl[ti]) { owner_ttl[ti] = chain_ttl; changed = TRUE; }
            }
            else if (nowners < 9)
            {
                strncpy_s(owners[nowners], sizeof(owners[0]), rr->cname_target, _TRUNCATE);
                owner_ttl[nowners] = chain_ttl;
                nowners++;
                changed = TRUE;
            }
        }
        if (!changed) break;
    }

    // Phase 3: commit only validated A/AAAA matching qtype (or ANY) with effective TTL > 0.
    BOOL want_a    = (qtype == 1 || qtype == 255);
    BOOL want_aaaa = (qtype == 28 || qtype == 255);
    for (int i = 0; i < nrrs; i++)
    {
        const DNS_PARSED_RR *rr = &rrs[i];
        if (rr->rclass != 1) continue;
        int oi = -1;
        for (int k = 0; k < nowners; k++)
            if (strcmp(rr->owner, owners[k]) == 0) { oi = k; break; }
        if (oi < 0) continue;
        UINT32 eff_ttl = rr->ttl < owner_ttl[oi] ? rr->ttl : owner_ttl[oi];
        ULONGLONG ttl_ms = dns_clamp_ttl_ms(eff_ttl);
        if (ttl_ms == 0) continue;
        if (want_a && rr->type == 1 && rr->rdlen == 4)
        {
            UINT32 ip;
            memcpy(&ip, &payload[rr->offset], 4);
            dns_cache_store_ttl(ip, qname, ttl_ms);
        }
        else if (want_aaaa && rr->type == 28 && rr->rdlen == 16)
        {
            dns_cache_store_v6_ttl(&payload[rr->offset], qname, ttl_ms);
        }
    }
}

// Prune expired DNS-snoop entries (IPv4 + IPv6) so the caches don't grow without bound.
void cleanup_stale_dns_cache(void)
{
    ULONGLONG now = GetTickCount64();

    AcquireSRWLockExclusive(&g_dns_cache_lock);
    for (int i = 0; i < DNS_CACHE_BUCKETS; i++)
    {
        DNS_CACHE_ENTRY **pp = &g_dns_cache[i];
        while (*pp != NULL)
        {
            if ((*pp)->expire_tick <= now)
            {
                DNS_CACHE_ENTRY *to_free = *pp;
                *pp = (*pp)->next;
                free(to_free);
                if (g_dns_v4_count > 0) g_dns_v4_count--;
            }
            else
            {
                pp = &(*pp)->next;
            }
        }

        DNS_CACHE_ENTRY_V6 **pp6 = &g_dns_cache_v6[i];
        while (*pp6 != NULL)
        {
            if ((*pp6)->expire_tick <= now)
            {
                DNS_CACHE_ENTRY_V6 *to_free = *pp6;
                *pp6 = (*pp6)->next;
                free(to_free);
                if (g_dns_v6_count > 0) g_dns_v6_count--;
            }
            else
            {
                pp6 = &(*pp6)->next;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_dns_cache_lock);
}

// Flush the Windows DNS resolver cache so applications re-resolve hostnames on the
// wire, where our port-53 snoop can capture the IP->hostname mapping. Without this a
// domain that was resolved before a domain rule existed would have no cached mapping
// and the rule could not match. DnsFlushResolverCache is loaded dynamically so we
// avoid a hard dnsapi.lib dependency (keeps the MinGW/GCC build path unchanged).
void flush_dns_resolver_cache(void)
{
    HMODULE dnsapi = LoadLibraryA("dnsapi.dll");
    if (dnsapi == NULL)
        return;
    typedef BOOL (WINAPI *DnsFlushFn)(void);
    DnsFlushFn fn = (DnsFlushFn)GetProcAddress(dnsapi, "DnsFlushResolverCache");
    if (fn != NULL)
        fn();
    FreeLibrary(dnsapi);
}

