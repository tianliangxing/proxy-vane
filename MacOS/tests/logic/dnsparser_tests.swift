// DNSParser strict validation & response correlation tests. Compiled as main.swift by run.sh.
import Foundation

var fails = 0
func t(_ name: String, _ ok: Bool) { if !ok { fails += 1; print("FAIL", name) } }

func dnsName(_ host: String) -> [UInt8] {
    var out: [UInt8] = []
    for label in host.split(separator: ".") {
        let bytes = Array(label.utf8)
        out.append(UInt8(bytes.count))
        out.append(contentsOf: bytes)
    }
    out.append(0)
    return out
}

func makePacket(txid: UInt16 = 0x1234, flags: UInt16 = 0x8180, qd: UInt16 = 1, qname: String = "www.example.com", qtype: UInt16 = 1,
                answers: [(ownerBytes: [UInt8], type: UInt16, rclass: UInt16, ttl: UInt32, rdata: [UInt8])]) -> Data {
    var b: [UInt8] = [
        UInt8(txid >> 8), UInt8(txid & 0xFF),
        UInt8(flags >> 8), UInt8(flags & 0xFF),
        UInt8(qd >> 8), UInt8(qd & 0xFF),
        UInt8(answers.count >> 8), UInt8(answers.count & 0xFF),
        0, 0, 0, 0,
    ]
    if qd > 0 {
        b.append(contentsOf: dnsName(qname))
        b.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0, 1])
    }
    for a in answers {
        b.append(contentsOf: a.ownerBytes)
        b.append(contentsOf: [UInt8(a.type >> 8), UInt8(a.type & 0xFF)])
        b.append(contentsOf: [UInt8(a.rclass >> 8), UInt8(a.rclass & 0xFF)])
        b.append(contentsOf: [UInt8((a.ttl >> 24) & 0xFF), UInt8((a.ttl >> 16) & 0xFF), UInt8((a.ttl >> 8) & 0xFF), UInt8(a.ttl & 0xFF)])
        b.append(contentsOf: [UInt8(a.rdata.count >> 8), UInt8(a.rdata.count & 0xFF)])
        b.append(contentsOf: a.rdata)
    }
    return Data(b)
}

// Valid A reply
let okPkt = makePacket(qname: "WWW.Example.COM", answers: [([0xC0, 0x0C], 1, 1, 120, [93, 184, 216, 34])])
let parsedOk = DNSParser.parseDetailed(okPkt)
t("valid A lowercased", parsedOk?.domain == "www.example.com" && parsedOk?.ips == ["93.184.216.34"] && parsedOk?.minTTL == 120)

// Query parsing
let qPkt = makePacket(txid: 0x4321, flags: 0x0100, qname: "api.example.com", answers: [])
let parsedQ = DNSParser.parseQuery(qPkt)
t("query parse", parsedQ?.txid == 0x4321 && parsedQ?.domain == "api.example.com")
t("query rejected by response parser", DNSParser.parseDetailed(qPkt) == nil)

// Bad flags (OPCODE!=0, RCODE!=0, QD=0)
t("opcode rejected", DNSParser.parseDetailed(makePacket(flags: 0x8980, answers: [([0xC0, 0x0C], 1, 1, 60, [1, 2, 3, 4])])) == nil)
t("rcode rejected", DNSParser.parseDetailed(makePacket(flags: 0x8183, answers: [([0xC0, 0x0C], 1, 1, 60, [1, 2, 3, 4])])) == nil)
t("qd=0 rejected", DNSParser.parseDetailed(makePacket(qd: 0, answers: [([0xC0, 0x0C], 1, 1, 60, [1, 2, 3, 4])])) == nil)

// Loopback & unspecified rejected
t("loopback v4 rejected", DNSParser.parseDetailed(makePacket(answers: [([0xC0, 0x0C], 1, 1, 60, [127, 0, 0, 1])])) == nil)
t("unspecified v4 rejected", DNSParser.parseDetailed(makePacket(answers: [([0xC0, 0x0C], 1, 1, 60, [0, 0, 0, 0])])) == nil)
var loop6 = [UInt8](repeating: 0, count: 16); loop6[15] = 1
t("loopback v6 rejected", DNSParser.parseDetailed(makePacket(qtype: 28, answers: [([0xC0, 0x0C], 28, 1, 60, loop6)])) == nil)
let valid6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
let parsedV6 = DNSParser.parseDetailed(makePacket(qname: "v6.example.com", qtype: 28, answers: [([0xC0, 0x0C], 28, 1, 90, valid6)]))
t("valid AAAA accepted", parsedV6?.domain == "v6.example.com" && parsedV6?.ips == ["2001:db8:0:0:0:0:0:1"] && parsedV6?.minTTL == 90)

// Legitimate CNAME chain accepted; unrelated owner rejected; short TTL preserved (never raised to 30)
let cnamePkt = makePacket(qname: "app.example.com", answers: [
    ([0xC0, 0x0C], 5, 1, 60, dnsName("cdn.example.net")),
    (dnsName("cdn.example.net"), 1, 1, 15, [203, 0, 113, 9]),
    (dnsName("evil.example.org"), 1, 1, 60, [198, 51, 100, 7]),
])
let parsedCname = DNSParser.parseDetailed(cnamePkt)
t("cname followed and evil ignored", parsedCname?.domain == "app.example.com" && parsedCname?.ips == ["203.0.113.9"] && parsedCname?.minTTL == 15)

// Out-of-order 2-hop CNAME with CNAME TTL=5 < A TTL=60 -> minTTL == 5
let oooPkt = makePacket(qname: "ooo.example.com", answers: [
    (dnsName("hop2.example.net"), 1, 1, 60, [203, 0, 113, 24]),
    (dnsName("hop1.example.net"), 5, 1, 60, dnsName("hop2.example.net")),
    ([0xC0, 0x0C], 5, 1, 5, dnsName("hop1.example.net")),
])
let parsedOoo = DNSParser.parseDetailed(oooPkt)
t("out-of-order multi-hop cname minTTL", parsedOoo?.ips == ["203.0.113.24"] && parsedOoo?.minTTL == 5)

// TTL=0 (on A or CNAME) must not be persistently cached
t("ttl 0 A rejected", DNSParser.parseDetailed(makePacket(answers: [([0xC0, 0x0C], 1, 1, 0, [203, 0, 113, 22])])) == nil)
t("ttl 0 CNAME rejected", DNSParser.parseDetailed(makePacket(qname: "z.example.com", answers: [
    ([0xC0, 0x0C], 5, 1, 0, dnsName("t.example.net")),
    (dnsName("t.example.net"), 1, 1, 60, [203, 0, 113, 22]),
])) == nil)

// Truncated RR#2 must reject entire packet (never publish RR#1)
var truncBytes = [UInt8](makePacket(answers: [([0xC0, 0x0C], 1, 1, 60, [203, 0, 113, 21])]))
truncBytes[7] = 2 // claim 2 answers
truncBytes.append(contentsOf: [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1]) // truncated RR#2
t("truncated RR#2 aborts RR#1 commit", DNSParser.parseDetailed(Data(truncBytes)) == nil)

// Mismatched qtype (AAAA question with A answer) rejected
var wrongType = [UInt8](makePacket(qname: "qt.example.com", answers: [([0xC0, 0x0C], 1, 1, 60, [203, 0, 113, 25])]))
let qtOff = 12 + dnsName("qt.example.com").count
wrongType[qtOff] = 0; wrongType[qtOff + 1] = 28 // QTYPE=AAAA
t("wrong qtype A in AAAA rejected", DNSParser.parseDetailed(Data(wrongType)) == nil)

// Compression pointer loop rejected
let loopPkt = Data([0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1])
t("pointer loop rejected", DNSParser.parseDetailed(loopPkt) == nil)

print(fails == 0 ? "dnsparser_tests: all passed" : "dnsparser_tests: \(fails) failed")
exit(fails == 0 ? 0 : 1)
