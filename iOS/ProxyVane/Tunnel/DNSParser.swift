import Foundation

/// Reads the question name/type and the A and AAAA answers of a DNS response (and query context for correlation).
/// Performs full two-phase validation before returning any record; supports out-of-order multi-hop CNAME chains
/// with true minimum TTL propagation (never raising short TTLs, never caching TTL == 0).
enum DNSParser {
    struct Query {
        let txid: UInt16
        let domain: String
        let qtype: UInt16
    }

    struct Record {
        let ip: String
        let ttl: UInt32
    }

    struct Answer {
        let txid: UInt16
        let domain: String
        let qtype: UInt16
        let records: [Record]
        var ips: [String] { records.map(\.ip) }
        let minTTL: UInt32
    }

    private struct RawRR {
        let owner: String
        let type: UInt16
        let rclass: UInt16
        let ttl: UInt32
        let rdataStart: Int
        let rdataLen: Int
        let cnameTarget: String?
    }

    private static let typeA: UInt16 = 1
    private static let typeCNAME: UInt16 = 5
    private static let typeAAAA: UInt16 = 28
    private static let typeANY: UInt16 = 255
    private static let maxTTL: UInt32 = 3600
    private static let maxCNAMEHops = 8

    static func parseQuery(_ b: [UInt8]) -> Query? {
        guard b.count >= 12 else { return nil }
        let flags = UInt16(b[2]) << 8 | UInt16(b[3])
        guard (flags & 0x8000) == 0, (flags & 0x7800) == 0 else { return nil }
        let questions = Int(b[4]) << 8 | Int(b[5])
        guard questions == 1, let (rawName, afterName) = readName(b, at: 12), afterName + 4 <= b.count else { return nil }
        let name = rawName.lowercased()
        guard DNSMapStore.isSafeHostname(name) else { return nil }
        let qtype = UInt16(b[afterName]) << 8 | UInt16(b[afterName + 1])
        let qclass = UInt16(b[afterName + 2]) << 8 | UInt16(b[afterName + 3])
        guard qclass == 1 else { return nil }
        return Query(txid: UInt16(b[0]) << 8 | UInt16(b[1]), domain: name, qtype: qtype)
    }

    static func parse(_ b: [UInt8]) -> Answer? {
        guard b.count >= 12 else { return nil }
        let txid = UInt16(b[0]) << 8 | UInt16(b[1])
        let flags = UInt16(b[2]) << 8 | UInt16(b[3])
        guard (flags & 0x8000) != 0,   // QR=1
              (flags & 0x7800) == 0,   // OPCODE=0
              (flags & 0x000F) == 0    // RCODE=0 (NXDOMAIN/NODATA forwarded separately, never cached)
        else { return nil }

        let questions = Int(b[4]) << 8 | Int(b[5])
        let answers = Int(b[6]) << 8 | Int(b[7])
        guard questions == 1, answers >= 1,
              let (rawName, afterName) = readName(b, at: 12),
              afterName + 4 <= b.count else { return nil }
        let qname = rawName.lowercased()
        guard DNSMapStore.isSafeHostname(qname) else { return nil }
        let qtype = UInt16(b[afterName]) << 8 | UInt16(b[afterName + 1])
        let qclass = UInt16(b[afterName + 2]) << 8 | UInt16(b[afterName + 3])
        guard qclass == 1 else { return nil }

        // Phase 1: strictly parse and bounds-check EVERY answer RR before publishing anything.
        var i = afterName + 4
        var rrs: [RawRR] = []
        rrs.reserveCapacity(min(answers, 64))
        for _ in 0..<answers {
            guard let (rawOwner, afterOwner) = readName(b, at: i), afterOwner + 10 <= b.count else { return nil }
            let owner = rawOwner.lowercased()
            let type = UInt16(b[afterOwner]) << 8 | UInt16(b[afterOwner + 1])
            let rclass = UInt16(b[afterOwner + 2]) << 8 | UInt16(b[afterOwner + 3])
            let ttl = UInt32(b[afterOwner + 4]) << 24 | UInt32(b[afterOwner + 5]) << 16 |
                      UInt32(b[afterOwner + 6]) << 8  | UInt32(b[afterOwner + 7])
            let length = Int(b[afterOwner + 8]) << 8 | Int(b[afterOwner + 9])
            let start = afterOwner + 10
            guard start + length <= b.count else { return nil }

            var cnameTarget: String?
            if rclass == 1 && type == typeCNAME {
                guard let (target, cnameEnd) = readName(b, at: start), cnameEnd <= start + length else { return nil }
                let norm = target.lowercased()
                if DNSMapStore.isSafeHostname(norm) {
                    cnameTarget = norm
                }
            }
            rrs.append(RawRR(owner: owner, type: type, rclass: rclass, ttl: ttl,
                             rdataStart: start, rdataLen: length, cnameTarget: cnameTarget))
            i = start + length
        }

        // Phase 2: fixed-point CNAME expansion (handles out-of-order multi-hop chains) with min TTL propagation.
        var ownerTTL: [String: UInt32] = [qname: UInt32.max]
        for _ in 0..<maxCNAMEHops {
            var changed = false
            for rr in rrs where rr.rclass == 1 && rr.type == typeCNAME {
                guard let target = rr.cnameTarget, let parentTTL = ownerTTL[rr.owner] else { continue }
                let chainTTL = min(parentTTL, rr.ttl)
                if let existing = ownerTTL[target] {
                    if chainTTL < existing {
                        ownerTTL[target] = chainTTL
                        changed = true
                    }
                } else {
                    ownerTTL[target] = chainTTL
                    changed = true
                }
            }
            if !changed { break }
        }

        let wantA = (qtype == typeA || qtype == typeANY)
        let wantAAAA = (qtype == typeAAAA || qtype == typeANY)
        var records: [Record] = []
        var minTTL: UInt32 = maxTTL
        var saw = false

        for rr in rrs where rr.rclass == 1 {
            guard let chainTTL = ownerTTL[rr.owner] else { continue }
            let effTTL = min(maxTTL, min(chainTTL, rr.ttl))
            if effTTL == 0 { continue } // TTL 0 must never be persistently cached.
            if wantA && rr.type == typeA && rr.rdataLen == 4 {
                if !(b[rr.rdataStart] == 0 || b[rr.rdataStart] == 127) {
                    records.append(Record(ip: RuleMatch.ipString(Array(b[rr.rdataStart..<rr.rdataStart + 4])), ttl: effTTL))
                    minTTL = saw ? min(minTTL, effTTL) : effTTL
                    saw = true
                }
            } else if wantAAAA && rr.type == typeAAAA && rr.rdataLen == 16 {
                let bytes = Array(b[rr.rdataStart..<rr.rdataStart + 16])
                if !isBadIPv6(bytes) {
                    records.append(Record(ip: RuleMatch.ipString(bytes), ttl: effTTL))
                    minTTL = saw ? min(minTTL, effTTL) : effTTL
                    saw = true
                }
            }
        }
        return records.isEmpty ? nil : Answer(txid: txid, domain: qname, qtype: qtype, records: records, minTTL: minTTL)
    }

    private static func isBadIPv6(_ b: [UInt8]) -> Bool {
        if b.allSatisfy({ $0 == 0 }) { return true }
        if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return true }
        let isV4Mapped = b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF
        if isV4Mapped && (b[12] == 0 || b[12] == 127) { return true }
        return false
    }

    /// Reads a possibly compressed name. Returns the name and the offset right after it.
    private static func readName(_ b: [UInt8], at start: Int) -> (String, Int)? {
        var labels: [String] = []
        var totalLen = 0
        var i = start
        var resume: Int?
        var jumps = 0
        while i < b.count {
            let length = Int(b[i])
            if length == 0 {
                return (labels.joined(separator: "."), resume ?? i + 1)
            }
            if length & 0xC0 == 0xC0 {
                guard i + 1 < b.count else { return nil }
                let target = (length & 0x3F) << 8 | Int(b[i + 1])
                guard target < b.count, target != i else { return nil }
                resume = resume ?? i + 2
                i = target
                jumps += 1
                if jumps > 16 { return nil }
                continue
            }
            guard (length & 0xC0) == 0, length <= 63, i + 1 + length <= b.count else { return nil }
            let nextLen = totalLen + (labels.isEmpty ? 0 : 1) + length
            guard nextLen <= 253 else { return nil }
            guard let label = String(bytes: b[(i + 1)..<(i + 1 + length)], encoding: .ascii), !label.isEmpty else { return nil }
            labels.append(label)
            totalLen = nextLen
            i += 1 + length
        }
        return nil
    }
}
