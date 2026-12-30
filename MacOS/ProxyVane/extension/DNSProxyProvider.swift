import NetworkExtension

// Intercepts system DNS, forwards each query to the real resolver, and records
// the resulting IP -> domain mapping so the transparent proxy can match rules by
// domain. DoH/DoT that an app does itself is not visible here (by design).
class DNSProxyProvider: NEDNSProxyProvider {
    // one udp session per (flow, resolver), reused for every query on that flow.
    // the system resolver keeps a handful of long-lived flows, so this replaces a
    // socket per query with a few sockets total
    private final class FlowSessions {
        private struct QueryKey: Hashable {
            let server: String
            let txid: UInt16
            let domain: String
            let qtype: UInt16
        }

        private var sessions: [String: NWUDPSession] = [:]
        private var inflight: [QueryKey: Date] = [:]
        private let lock = NSLock()
        private var closed = false
        private static let maxInflight = 256
        private static let inflightTTL: TimeInterval = 10

        func recordQuery(server: String, txid: UInt16, domain: String, qtype: UInt16, now: Date = Date()) {
            lock.lock()
            defer { lock.unlock() }
            if closed { return }
            if inflight.count >= Self.maxInflight {
                inflight = inflight.filter { $0.value > now }
                if inflight.count >= Self.maxInflight, let oldest = inflight.min(by: { $0.value < $1.value })?.key {
                    inflight.removeValue(forKey: oldest)
                }
            }
            let key = QueryKey(server: server, txid: txid, domain: domain, qtype: qtype)
            inflight[key] = now.addingTimeInterval(Self.inflightTTL)
        }

        func matchResponse(server: String, txid: UInt16, domain: String, qtype: UInt16, now: Date = Date()) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            let key = QueryKey(server: server, txid: txid, domain: domain, qtype: qtype)
            guard let expiresAt = inflight[key], expiresAt > now else { return false }
            inflight.removeValue(forKey: key)
            return true
        }

        func session(for server: NWHostEndpoint, create: () -> NWUDPSession, onNew: (NWUDPSession) -> Void) -> NWUDPSession? {
            let key = "\(server.hostname):\(server.port)"
            lock.lock()
            defer { lock.unlock() }
            if closed { return nil }
            if let existing = sessions[key], existing.state == .ready || existing.state == .preparing || existing.state == .waiting {
                return existing
            }
            if let old = sessions[key] {
                old.setReadHandler({ _, _ in }, maxDatagrams: 1)
                old.cancel()
            }
            let fresh = create()
            sessions[key] = fresh
            onNew(fresh)
            return fresh
        }

        func closeAll() {
            lock.lock()
            closed = true
            let all = sessions.values
            sessions.removeAll()
            inflight.removeAll()
            lock.unlock()
            all.forEach {
                $0.setReadHandler({ _, _ in }, maxDatagrams: 1)
                $0.cancel()
            }
        }
    }

    private var flowStates: [ObjectIdentifier: FlowSessions] = [:]
    private let statesLock = NSLock()

    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        // start with a clean map so old browsing domains don't linger on disk
        DNSMapStore.shared.clear()
        ProviderDiagnostics.note("DNS proxy starting")
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        ProviderDiagnostics.note("DNS proxy stopping: \(ProviderDiagnostics.text(for: reason))")
        statesLock.lock()
        let all = Array(flowStates.values)
        flowStates.removeAll()
        statesLock.unlock()
        all.forEach { $0.closeAll() }
        DNSMapStore.shared.clear()
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        // only proxy udp dns, let tcp dns (large responses) pass through untouched
        guard let udp = flow as? NEAppProxyUDPFlow else { return false }
        udp.open(withLocalEndpoint: nil) { [weak self] error in
            guard error == nil, let self = self else {
                udp.closeReadWithError(error)
                udp.closeWriteWithError(error)
                return
            }
            let state = FlowSessions()
            self.statesLock.lock()
            self.flowStates[ObjectIdentifier(udp)] = state
            self.statesLock.unlock()
            self.readQueries(udp, state)
        }
        return true
    }

    private func finish(_ flow: NEAppProxyUDPFlow, _ state: FlowSessions) {
        statesLock.lock()
        flowStates.removeValue(forKey: ObjectIdentifier(flow))
        statesLock.unlock()
        state.closeAll()
        flow.closeReadWithError(nil)
        flow.closeWriteWithError(nil)
    }

    private func readQueries(_ flow: NEAppProxyUDPFlow, _ state: FlowSessions) {
        flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self = self else { return }

            guard error == nil, let datagrams = datagrams, let endpoints = endpoints, !datagrams.isEmpty else {
                self.finish(flow, state)
                return
            }

            for i in 0..<min(datagrams.count, endpoints.count) {
                guard let server = endpoints[i] as? NWHostEndpoint else { continue }
                self.forward(query: datagrams[i], to: server, on: flow, state: state)
            }

            self.readQueries(flow, state)
        }
    }

    // forward one query to its resolver over the flow's shared session
    private func forward(query: Data, to server: NWHostEndpoint, on flow: NEAppProxyUDPFlow, state: FlowSessions) {
        let serverKey = "\(server.hostname):\(server.port)"
        if let q = DNSParser.parseQuery(query) {
            state.recordQuery(server: serverKey, txid: q.txid, domain: q.domain, qtype: q.qtype)
        }
        let session = state.session(for: server, create: { createUDPSession(to: server, from: nil) }, onNew: { fresh in
            // Replies are cached only after full validation and (server, txid, qname, qtype) correlation.
            // NXDOMAIN/NODATA/TTL=0 responses are still forwarded verbatim to the app.
            fresh.setReadHandler({ responses, _ in
                guard let responses = responses else { return }
                for response in responses {
                    if let parsed = DNSParser.parseDetailed(response),
                       state.matchResponse(server: serverKey, txid: parsed.txid, domain: parsed.domain, qtype: parsed.qtype) {
                        for rec in parsed.records {
                            DNSMapStore.shared.record(domain: parsed.domain, ips: [rec.ip], ttlSeconds: TimeInterval(rec.ttl))
                        }
                    }
                }
                flow.writeDatagrams(responses, sentBy: [NWEndpoint](repeating: server, count: responses.count)) { _ in }
            }, maxDatagrams: 16)
        })
        session?.writeDatagram(query) { _ in }
    }
}

// Strict two-phase DNS message parser: validates flags, compression pointers, ALL answer RRs
// before publishing anything, handles out-of-order multi-hop CNAME chains with true min TTL
// propagation (never raising short TTLs, never caching TTL == 0), and rejects loopback/unspecified IPs.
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

    struct ParsedResponse {
        let txid: UInt16
        let domain: String
        let qtype: UInt16
        let records: [Record]
        var ips: [String] { records.map { $0.ip } }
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

    private static let maxTTL: UInt32 = 3600
    private static let maxCNAMEHops = 8

    static func parseQuery(_ data: Data) -> Query? {
        let b = [UInt8](data)
        guard b.count >= 12 else { return nil }
        let flags = UInt16(b[2]) << 8 | UInt16(b[3])
        guard (flags & 0x8000) == 0, (flags & 0x7800) == 0 else { return nil } // QR=0, OPCODE=0
        let qdCount = Int(b[4]) << 8 | Int(b[5])
        guard qdCount == 1 else { return nil }
        var i = 12
        guard let qname = readName(b, &i), i + 4 <= b.count else { return nil }
        let norm = qname.lowercased()
        guard DNSMapStore.isSafeHostname(norm) else { return nil }
        let qtype = UInt16(b[i]) << 8 | UInt16(b[i + 1])
        let qclass = UInt16(b[i + 2]) << 8 | UInt16(b[i + 3])
        guard qclass == 1 else { return nil }
        return Query(txid: UInt16(b[0]) << 8 | UInt16(b[1]), domain: norm, qtype: qtype)
    }

    static func parse(_ data: Data) -> (domain: String, ips: [String])? {
        guard let r = parseDetailed(data) else { return nil }
        return (r.domain, r.ips)
    }

    static func parseDetailed(_ data: Data) -> ParsedResponse? {
        let b = [UInt8](data)
        guard b.count >= 12 else { return nil }

        let txid = UInt16(b[0]) << 8 | UInt16(b[1])
        let flags = UInt16(b[2]) << 8 | UInt16(b[3])
        guard (flags & 0x8000) != 0,   // QR == 1 (response)
              (flags & 0x7800) == 0,   // OPCODE == 0 (standard query)
              (flags & 0x000F) == 0    // RCODE == 0 (NOERROR)
        else { return nil }

        let qdCount = Int(b[4]) << 8 | Int(b[5])
        let anCount = Int(b[6]) << 8 | Int(b[7])
        guard qdCount == 1, anCount >= 1 else { return nil }

        var i = 12
        guard let rawQname = readName(b, &i), i + 4 <= b.count else { return nil }
        let qname = rawQname.lowercased()
        guard DNSMapStore.isSafeHostname(qname) else { return nil }
        let qtype = UInt16(b[i]) << 8 | UInt16(b[i + 1])
        let qclass = UInt16(b[i + 2]) << 8 | UInt16(b[i + 3])
        guard qclass == 1 else { return nil }
        i += 4

        // Phase 1: parse and bounds-check EVERY answer RR before publishing anything.
        var rrs: [RawRR] = []
        rrs.reserveCapacity(min(anCount, 64))
        for _ in 0..<anCount {
            guard let rawOwner = readName(b, &i), i + 10 <= b.count else { return nil }
            let owner = rawOwner.lowercased()
            let type = UInt16(b[i]) << 8 | UInt16(b[i + 1])
            let rclass = UInt16(b[i + 2]) << 8 | UInt16(b[i + 3])
            let ttl = UInt32(b[i + 4]) << 24 | UInt32(b[i + 5]) << 16 | UInt32(b[i + 6]) << 8 | UInt32(b[i + 7])
            let rdlen = Int(b[i + 8]) << 8 | Int(b[i + 9])
            i += 10
            guard i + rdlen <= b.count else { return nil }

            var cnameTarget: String?
            if rclass == 1 && type == 5 {
                var cnameOffset = i
                guard let target = readName(b, &cnameOffset), cnameOffset <= i + rdlen else { return nil }
                let norm = target.lowercased()
                if DNSMapStore.isSafeHostname(norm) {
                    cnameTarget = norm
                }
            }
            rrs.append(RawRR(owner: owner, type: type, rclass: rclass, ttl: ttl,
                             rdataStart: i, rdataLen: rdlen, cnameTarget: cnameTarget))
            i += rdlen
        }

        // Phase 2: fixed-point CNAME expansion (handles out-of-order multi-hop chains) with min TTL propagation.
        var ownerTTL: [String: UInt32] = [qname: UInt32.max]
        for _ in 0..<maxCNAMEHops {
            var changed = false
            for rr in rrs where rr.rclass == 1 && rr.type == 5 {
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

        let wantA = (qtype == 1 || qtype == 255)
        let wantAAAA = (qtype == 28 || qtype == 255)
        var records: [Record] = []
        var minTTL: UInt32 = maxTTL
        var sawTTL = false

        for rr in rrs where rr.rclass == 1 {
            guard let chainTTL = ownerTTL[rr.owner] else { continue }
            let effTTL = min(maxTTL, min(chainTTL, rr.ttl))
            if effTTL == 0 { continue }
            let start = rr.rdataStart
            if wantA && rr.type == 1 && rr.rdataLen == 4 {
                if !(b[start] == 0 || b[start] == 127) {
                    records.append(Record(ip: "\(b[start]).\(b[start + 1]).\(b[start + 2]).\(b[start + 3])", ttl: effTTL))
                    minTTL = sawTTL ? min(minTTL, effTTL) : effTTL
                    sawTTL = true
                }
            } else if wantAAAA && rr.type == 28 && rr.rdataLen == 16 {
                let bytes = Array(b[start..<(start + 16)])
                if !isBadIPv6(bytes) {
                    var parts: [String] = []
                    for k in stride(from: 0, to: 16, by: 2) {
                        parts.append(String(format: "%x", Int(bytes[k]) << 8 | Int(bytes[k + 1])))
                    }
                    records.append(Record(ip: parts.joined(separator: ":"), ttl: effTTL))
                    minTTL = sawTTL ? min(minTTL, effTTL) : effTTL
                    sawTTL = true
                }
            }
        }

        return records.isEmpty ? nil : ParsedResponse(txid: txid, domain: qname, qtype: qtype, records: records, minTTL: minTTL)
    }

    private static func isBadIPv6(_ b: [UInt8]) -> Bool {
        if b.allSatisfy({ $0 == 0 }) { return true } // ::
        if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return true } // ::1
        let isV4Mapped = b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF
        if isV4Mapped && (b[12] == 0 || b[12] == 127) { return true }
        return false
    }

    // reads a name into a string, following compression pointers with strict bounds and cycle limits
    private static func readName(_ b: [UInt8], _ i: inout Int) -> String? {
        var labels: [String] = []
        var totalLen = 0
        var j = i
        var jumped = false
        var hops = 0
        while j < b.count {
            let len = Int(b[j])
            if len == 0 {
                if !jumped { i = j + 1 }
                return labels.joined(separator: ".")
            }
            if len & 0xC0 == 0xC0 {
                guard j + 1 < b.count else { return nil }
                let target = (len & 0x3F) << 8 | Int(b[j + 1])
                guard target < b.count, target != j else { return nil }
                hops += 1
                if hops > 16 { return nil }
                if !jumped { i = j + 2 }
                jumped = true
                j = target
                continue
            }
            guard (len & 0xC0) == 0, len <= 63, j + 1 + len <= b.count else { return nil }
            let nextLen = totalLen + (labels.isEmpty ? 0 : 1) + len
            guard nextLen <= 253 else { return nil }
            guard let label = String(bytes: b[(j + 1)..<(j + 1 + len)], encoding: .ascii), !label.isEmpty else { return nil }
            labels.append(label)
            totalLen = nextLen
            j += 1 + len
        }
        return nil
    }
}
