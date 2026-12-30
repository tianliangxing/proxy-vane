package io.github.shuangxingtian.proxyvane.router;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads the question name/type and the A and AAAA answers of a DNS response with strict two-phase validation.
 * Supports out-of-order multi-hop CNAME chains with true minimum TTL propagation (never raising short TTLs,
 * never caching TTL == 0).
 */
final class DnsParser {
    private static final int TYPE_A = 1;
    private static final int TYPE_CNAME = 5;
    private static final int TYPE_AAAA = 28;
    private static final int TYPE_ANY = 255;
    private static final long MAX_TTL_SECONDS = 3600;
    private static final int MAX_POINTER_JUMPS = 16;
    private static final int MAX_CNAME_HOPS = 8;

    static final class Query {
        final int txid;
        final String domain;
        final int qtype;

        Query(int txid, String domain, int qtype) {
            this.txid = txid;
            this.domain = domain;
            this.qtype = qtype;
        }
    }

    static final class Record {
        final byte[] address;
        final long ttlSeconds;

        Record(byte[] address, long ttlSeconds) {
            this.address = address;
            this.ttlSeconds = ttlSeconds;
        }
    }

    static final class Answer {
        final int txid;
        final String domain;
        final int qtype;
        final List<Record> records;
        final List<byte[]> addresses;
        final long minTtlSeconds;

        Answer(int txid, String domain, int qtype, List<Record> records, long minTtlSeconds) {
            this.txid = txid;
            this.domain = domain;
            this.qtype = qtype;
            this.records = records;
            this.addresses = new ArrayList<>(records.size());
            for (Record r : records) {
                this.addresses.add(r.address);
            }
            this.minTtlSeconds = minTtlSeconds;
        }
    }

    private static final class RawRR {
        final String owner;
        final int type;
        final int rclass;
        final long ttl;
        final int rdataStart;
        final int rdataLen;
        final String cnameTarget;

        RawRR(String owner, int type, int rclass, long ttl, int rdataStart, int rdataLen, String cnameTarget) {
            this.owner = owner;
            this.type = type;
            this.rclass = rclass;
            this.ttl = ttl;
            this.rdataStart = rdataStart;
            this.rdataLen = rdataLen;
            this.cnameTarget = cnameTarget;
        }
    }

    private DnsParser() {
    }

    static Query parseQuery(byte[] packet, int length) {
        if (packet == null || length < 12) {
            return null;
        }
        int flags = u16(packet, 2);
        if ((flags & 0x8000) != 0 || (flags & 0x7800) != 0) {
            return null;
        }
        if (u16(packet, 4) != 1) {
            return null;
        }
        int[] end = new int[1];
        String name = readName(packet, length, 12, end);
        if (name == null || end[0] + 4 > length) {
            return null;
        }
        String norm = name.toLowerCase(Locale.ROOT);
        if (!isSafeHostname(norm)) {
            return null;
        }
        int qtype = u16(packet, end[0]);
        int qclass = u16(packet, end[0] + 2);
        if (qclass != 1) {
            return null;
        }
        return new Query(u16(packet, 0), norm, qtype);
    }

    /** Returns null when the packet is not a valid NOERROR response with safe, fully validated answers. */
    static Answer parse(byte[] packet, int length) {
        if (packet == null || length < 12) {
            return null;
        }
        int txid = u16(packet, 0);
        int flags = u16(packet, 2);
        if ((flags & 0x8000) == 0 || (flags & 0x7800) != 0 || (flags & 0x000F) != 0) {
            return null;
        }
        int questions = u16(packet, 4);
        int answers = u16(packet, 6);
        if (questions != 1 || answers < 1) {
            return null;
        }
        int[] end = new int[1];
        String rawName = readName(packet, length, 12, end);
        if (rawName == null || end[0] + 4 > length) {
            return null;
        }
        String qname = rawName.toLowerCase(Locale.ROOT);
        if (!isSafeHostname(qname)) {
            return null;
        }
        int qtype = u16(packet, end[0]);
        int qclass = u16(packet, end[0] + 2);
        if (qclass != 1) {
            return null;
        }

        // Phase 1: strictly parse and bounds-check EVERY answer RR before publishing anything.
        int i = end[0] + 4;
        List<RawRR> rrs = new ArrayList<>(Math.min(answers, 64));
        for (int a = 0; a < answers; a++) {
            int[] ownerEnd = new int[1];
            String rawOwner = readName(packet, length, i, ownerEnd);
            if (rawOwner == null || ownerEnd[0] + 10 > length) {
                return null;
            }
            String owner = rawOwner.toLowerCase(Locale.ROOT);
            int off = ownerEnd[0];
            int type = u16(packet, off);
            int rclass = u16(packet, off + 2);
            long ttl = ((packet[off + 4] & 0xFFL) << 24) | ((packet[off + 5] & 0xFFL) << 16)
                    | ((packet[off + 6] & 0xFFL) << 8) | (packet[off + 7] & 0xFFL);
            int size = u16(packet, off + 8);
            int start = off + 10;
            if (start + size > length) {
                return null;
            }
            String cnameTarget = null;
            if (rclass == 1 && type == TYPE_CNAME) {
                int[] cnameEnd = new int[1];
                String target = readName(packet, length, start, cnameEnd);
                if (target == null || cnameEnd[0] > start + size) {
                    return null;
                }
                String norm = target.toLowerCase(Locale.ROOT);
                if (isSafeHostname(norm)) {
                    cnameTarget = norm;
                }
            }
            rrs.add(new RawRR(owner, type, rclass, ttl, start, size, cnameTarget));
            i = start + size;
        }

        // Phase 2: fixed-point CNAME expansion (handles out-of-order multi-hop chains) with min TTL propagation.
        Map<String, Long> ownerTtl = new HashMap<>();
        ownerTtl.put(qname, Long.MAX_VALUE);
        for (int pass = 0; pass < MAX_CNAME_HOPS; pass++) {
            boolean changed = false;
            for (RawRR rr : rrs) {
                if (rr.rclass != 1 || rr.type != TYPE_CNAME || rr.cnameTarget == null) {
                    continue;
                }
                Long parentTtl = ownerTtl.get(rr.owner);
                if (parentTtl == null) {
                    continue;
                }
                long chainTtl = Math.min(parentTtl, rr.ttl);
                Long existing = ownerTtl.get(rr.cnameTarget);
                if (existing == null || chainTtl < existing) {
                    ownerTtl.put(rr.cnameTarget, chainTtl);
                    changed = true;
                }
            }
            if (!changed) {
                break;
            }
        }

        boolean wantA = (qtype == TYPE_A || qtype == TYPE_ANY);
        boolean wantAaaa = (qtype == TYPE_AAAA || qtype == TYPE_ANY);
        List<Record> records = new ArrayList<>();
        long minTtl = MAX_TTL_SECONDS;
        boolean sawTtl = false;

        for (RawRR rr : rrs) {
            if (rr.rclass != 1) {
                continue;
            }
            Long chainTtl = ownerTtl.get(rr.owner);
            if (chainTtl == null) {
                continue;
            }
            long effTtl = Math.min(MAX_TTL_SECONDS, Math.min(chainTtl, rr.ttl));
            if (effTtl == 0) {
                continue; // TTL 0 must never be persistently cached
            }
            if (wantA && rr.type == TYPE_A && rr.rdataLen == 4) {
                if (!isBadIpv4(packet, rr.rdataStart)) {
                    records.add(new Record(Arrays.copyOfRange(packet, rr.rdataStart, rr.rdataStart + 4), effTtl));
                    minTtl = sawTtl ? Math.min(minTtl, effTtl) : effTtl;
                    sawTtl = true;
                }
            } else if (wantAaaa && rr.type == TYPE_AAAA && rr.rdataLen == 16) {
                if (!isBadIpv6(packet, rr.rdataStart)) {
                    records.add(new Record(Arrays.copyOfRange(packet, rr.rdataStart, rr.rdataStart + 16), effTtl));
                    minTtl = sawTtl ? Math.min(minTtl, effTtl) : effTtl;
                    sawTtl = true;
                }
            }
        }
        return records.isEmpty() ? null : new Answer(txid, qname, qtype, records, minTtl);
    }

    static boolean isSafeHostname(String host) {
        if (host == null || host.isEmpty() || host.length() > 253) {
            return false;
        }
        if (host.charAt(0) == '.' || host.charAt(host.length() - 1) == '.') {
            return false;
        }
        boolean allNumOrDot = true;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
            if (!ok) {
                return false;
            }
            if (!((c >= '0' && c <= '9') || c == '.')) {
                allNumOrDot = false;
            }
        }
        return !allNumOrDot;
    }

    private static boolean isBadIpv4(byte[] b, int off) {
        int first = b[off] & 0xFF;
        return first == 0 || first == 127;
    }

    private static boolean isBadIpv6(byte[] b, int off) {
        boolean allZero = true;
        for (int k = 0; k < 16; k++) {
            if (b[off + k] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            return true;
        }
        boolean loop = b[off + 15] == 1;
        for (int k = 0; k < 15 && loop; k++) {
            if (b[off + k] != 0) {
                loop = false;
            }
        }
        if (loop) {
            return true;
        }
        boolean v4mapped = (b[off + 10] & 0xFF) == 0xFF && (b[off + 11] & 0xFF) == 0xFF;
        for (int k = 0; k < 10 && v4mapped; k++) {
            if (b[off + k] != 0) {
                v4mapped = false;
            }
        }
        if (v4mapped) {
            int first = b[off + 12] & 0xFF;
            return first == 0 || first == 127;
        }
        return false;
    }

    private static int u16(byte[] b, int at) {
        return (b[at] & 0xFF) << 8 | b[at + 1] & 0xFF;
    }

    /** Reads a possibly compressed name. {@code end[0]} receives the offset right after it. */
    private static String readName(byte[] b, int length, int start, int[] end) {
        if (start < 0 || start >= length) {
            return null;
        }
        StringBuilder name = new StringBuilder();
        int i = start;
        int resume = -1;
        int jumps = 0;
        while (i < length) {
            int size = b[i] & 0xFF;
            if (size == 0) {
                end[0] = resume >= 0 ? resume : i + 1;
                return name.toString();
            }
            if ((size & 0xC0) == 0xC0) {
                if (i + 1 >= length) {
                    return null;
                }
                int target = (size & 0x3F) << 8 | b[i + 1] & 0xFF;
                if (target >= length || target == i) {
                    return null;
                }
                if (resume < 0) {
                    resume = i + 2;
                }
                i = target;
                if (++jumps > MAX_POINTER_JUMPS) {
                    return null;
                }
                continue;
            }
            if ((size & 0xC0) != 0 || size > 63 || i + 1 + size > length) {
                return null;
            }
            int nextLen = name.length() + (name.length() > 0 ? 1 : 0) + size;
            if (nextLen > 253) {
                return null;
            }
            String label = new String(b, i + 1, size, StandardCharsets.US_ASCII);
            if (label.isEmpty()) {
                return null;
            }
            if (name.length() > 0) {
                name.append('.');
            }
            name.append(label);
            i += 1 + size;
        }
        return null;
    }
}
