// Unit checks for the rule engine, DNS parsing, SOCKS5 framing and the name map, plus a "serve" mode that runs the
// router for router_e2e.py. Compiled as main.swift by run.sh against the real tunnel sources.
import Foundation

var failures = 0
func check(_ name: String, _ condition: Bool) {
    if !condition { failures += 1; print("FAIL", name) }
}

func rule(_ hosts: String, ports: String = "", proto: RuleProtocol = .any, action: RuleAction = .block) -> ProxyRule {
    var rule = ProxyRule()
    rule.hosts = hosts
    rule.ports = ports
    rule.proto = proto
    rule.action = action
    return rule
}

func flow(_ ip: String, port: Int = 80, udp: Bool = false, domains: [String] = []) -> FlowInfo {
    FlowInfo(ip: ip, port: port, isUDP: udp, domains: domains)
}

func engine(_ rules: [ProxyRule], proxies: [ProxyConfig] = [], action: RuleAction = .direct) -> RuleEngine {
    RuleEngine(config: AppConfig(proxies: proxies, rules: rules, defaultAction: action))
}

func isBlock(_ route: Route) -> Bool { if case .block = route { return true }; return false }
func isDirect(_ route: Route) -> Bool { if case .direct = route { return true }; return false }

func proxyId(_ route: Route) -> UUID? { if case .proxy(let proxy) = route { return proxy.id }; return nil }

// Only the app may initialize missing storage. A tunnel reload must preserve its last good routing.
do {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let file = dir.appendingPathComponent("config.json")
    let store = ConfigStore(fileURL: file)
    check("tunnel rejects missing config", (try? store.load()) == nil)
    check("first app launch initializes", (try store.load(initialize: true)).rules.isEmpty)
    let good = AppConfig(rules: [rule("*")], defaultAction: .block)
    try store.save(good)
    var active = try store.load()
    for bad in ["{", "{}", #"{"proxies":[],"rules":[]}"#, #"{"rules":"bad","proxies":[]}"#] {
        try Data(bad.utf8).write(to: file)
        if let replacement = try? store.load() { active = replacement }
        check("corrupt reload keeps previous rules", active == good)
        check("invalid file not reinitialized", (try? store.load(initialize: true)) == nil)
        check("invalid file preserved", (try? Data(contentsOf: file)) == Data(bad.utf8))
    }
    let unavailable = ConfigStore(fileURL: nil)
    check("container unavailable", (try? unavailable.load(initialize: true)) == nil)
    check("write failure propagates", (try? unavailable.save(good)) == nil)
}

// MARK: serve mode

if CommandLine.arguments.count > 2, CommandLine.arguments[1] == "serve" {
    let config = try! JSONDecoder().decode(AppConfig.self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2])))
    DNSMapStore.shared.record(domain: "blocked.test", ips: ["127.0.0.1"])
    DNSMapStore.shared.record(domain: "localhost", ips: ["127.0.0.1"])   // the newest name, so it is the one a proxy gets
    let server = LocalSocks5Server()
    server.update(config)
    server.dnsUpstreams = SystemResolvers.current()
    server.start { result in
        if case .success(let port) = result { print("PORT \(port)"); fflush(stdout) } else { print("start failed"); exit(1) }
    }
    dispatchMain()
}

// MARK: matching helpers

check("glob star", RuleMatch.glob("*.google.com", "mail.google.com"))
check("glob miss", !RuleMatch.glob("*.google.com", "google.org"))
check("prefix equal /20", RuleMatch.prefixEqual([192, 168, 16, 0], [192, 168, 31, 255], bits: 20))
check("prefix differs /20", !RuleMatch.prefixEqual([192, 168, 16, 0], [192, 168, 32, 1], bits: 20))
check("ip round trip v4", RuleMatch.ipString(RuleMatch.ipToBytes("10.1.2.3")!) == "10.1.2.3")
check("ip round trip v6", RuleMatch.ipString(RuleMatch.ipToBytes("2001:db8::5")!) == "2001:db8::5")

// MARK: rule engine

for (cidr, inside, outside) in [("10.0.0.0/8", "10.9.8.7", "11.0.0.1"), ("192.168.16.0/20", "192.168.31.255", "192.168.32.1"),
                                ("192.168.1.0/25", "192.168.1.100", "192.168.1.200"), ("172.16.0.0/12", "172.31.1.1", "172.32.0.1"),
                                ("2001:db8::/32", "2001:db8:1::5", "2001:db9::1")] {
    let subject = engine([rule(cidr)])
    check("cidr \(cidr) inside", isBlock(subject.route(for: flow(inside))))
    check("cidr \(cidr) outside", isDirect(subject.route(for: flow(outside))))
}
check("bad prefix length does not match", isDirect(engine([rule("10.0.0.0/99")]).route(for: flow("10.0.0.1"))))
check("single ip", isBlock(engine([rule("1.2.3.4")]).route(for: flow("1.2.3.4"))))
check("ipv6 written two ways", isBlock(engine([rule("::1")]).route(for: flow("0:0:0:0:0:0:0:1"))))
check("domain", isBlock(engine([rule("*.github.com")]).route(for: flow("1.1.1.1", domains: ["api.github.com"]))))
check("apex of a wildcard", isBlock(engine([rule("*.github.com")]).route(for: flow("1.1.1.1", domains: ["github.com"]))))
check("any of several names", isBlock(engine([rule("*.github.com")]).route(for: flow("1.1.1.1", domains: ["other.org", "api.github.com"]))))
check("empty hosts matches all", isBlock(engine([rule("")]).route(for: flow("5.5.5.5"))))
check("ports list", isBlock(engine([rule("", ports: "80; 443")]).route(for: flow("5.5.5.5", port: 443))))
check("ports star matches any port", isBlock(engine([rule("", ports: "*")]).route(for: flow("5.5.5.5", port: 8443))))
check("port miss", isDirect(engine([rule("", ports: "443")]).route(for: flow("5.5.5.5", port: 80))))
check("tcp rule skips udp", isDirect(engine([rule("", proto: .tcp)]).route(for: flow("5.5.5.5", udp: true))))
check("udp rule skips tcp", isDirect(engine([rule("", proto: .udp)]).route(for: flow("5.5.5.5"))))
check("udp rule matches udp", isBlock(engine([rule("", proto: .udp)]).route(for: flow("5.5.5.5", udp: true))))
check("first matching rule wins", isDirect(engine([rule("1.2.3.4", action: .direct), rule("", action: .block)]).route(for: flow("1.2.3.4"))))
check("disabled rule is ignored", isDirect(engine([{ var r = rule("1.2.3.4"); r.enabled = false; return r }()]).route(for: flow("1.2.3.4"))))
check("default action applies", isBlock(engine([], action: .block).route(for: flow("5.5.5.5"))))

var first = ProxyConfig(), second = ProxyConfig()
first.host = "a"
second.host = "b"
var viaSecond = rule("", action: .proxy)
viaSecond.proxyId = second.id
check("rule uses the proxy it names", proxyId(engine([viaSecond], proxies: [first, second]).route(for: flow("5.5.5.5"))) == second.id)
check("first proxy is the default", proxyId(engine([rule("", action: .proxy)], proxies: [first, second]).route(for: flow("5.5.5.5"))) == first.id)
check("proxy action without proxies blocks by default", isBlock(engine([rule("", action: .proxy)]).route(for: flow("5.5.5.5"))))

// Explicit fallback policy checks (default block, opt-in direct, explicit direct preserved)
var missingNamed = rule("", action: .proxy)
missingNamed.proxyId = UUID()
check("missing named proxy blocks under default policy",
      isBlock(RuleEngine(config: AppConfig(proxies: [first], rules: [missingNamed], defaultAction: .direct, proxyFallbackPolicy: .block)).route(for: flow("5.5.5.5"))))
check("missing named proxy goes direct when opted in",
      isDirect(RuleEngine(config: AppConfig(proxies: [first], rules: [missingNamed], defaultAction: .direct, proxyFallbackPolicy: .direct)).route(for: flow("5.5.5.5"))))
var httpProxy = ProxyConfig()
httpProxy.kind = .http
httpProxy.host = "127.0.0.1"
var viaHttp = rule("", action: .proxy)
viaHttp.proxyId = httpProxy.id
let directRule = rule("1.1.1.1", action: .direct)
let httpBlockEngine = RuleEngine(config: AppConfig(proxies: [httpProxy], rules: [directRule, viaHttp], defaultAction: .direct, proxyFallbackPolicy: .block))
check("HTTP proxy UDP blocks under default policy", isBlock(httpBlockEngine.route(for: flow("8.8.8.8", port: 53, udp: true))))
check("HTTP proxy TCP still proxies", proxyId(httpBlockEngine.route(for: flow("8.8.8.8", port: 443, udp: false))) == httpProxy.id)
check("explicit direct rule stays direct regardless of fallback policy", isDirect(httpBlockEngine.route(for: flow("1.1.1.1", port: 53, udp: true))))
let httpDirectEngine = RuleEngine(config: AppConfig(proxies: [httpProxy], rules: [viaHttp], defaultAction: .direct, proxyFallbackPolicy: .direct))
check("HTTP proxy UDP goes direct when opted in", isDirect(httpDirectEngine.route(for: flow("8.8.8.8", port: 53, udp: true))))
check("fallback reason is reported", httpBlockEngine.evaluate(for: flow("8.8.8.8", port: 53, udp: true)).fallbackReason != nil)

// Backward-compatible AppConfig decode defaults proxyFallbackPolicy to .block
let legacyAppCfg = try! JSONDecoder().decode(AppConfig.self, from: Data(#"{"proxies":[],"rules":[],"defaultAction":"direct"}"#.utf8))
check("legacy AppConfig defaults proxyFallbackPolicy to block", legacyAppCfg.proxyFallbackPolicy == .block)

var removed = AppConfig(proxies: [first, second], rules: [viaSecond])
removed.removeProxies(at: IndexSet(integer: 1))
let reloaded = try JSONDecoder().decode(AppConfig.self, from: JSONEncoder().encode(removed))
check("deleted named proxy remains named after restart", reloaded.rules.first?.proxyId == second.id)
check("deletion cannot reroute through first", isBlock(RuleEngine(config: reloaded).route(for: flow("5.5.5.5"))))

let sharedPath = ProcessInfo.processInfo.environment["PB_SHARED_CASES"] ?? "tests/shared_rule_cases.json"
let suite = try JSONDecoder().decode(SharedSuite.self, from: Data(contentsOf: URL(fileURLWithPath: sharedPath)))
precondition(!suite.matchCases.isEmpty && !suite.priorityCases.isEmpty)
for tc in suite.matchCases {
    let r = rule(tc.pattern, ports: tc.ports, proto: tc.proto == "UDP" ? .udp : .tcp)
    let route = engine([r]).route(for: flow(tc.ip, port: tc.port, udp: tc.proto == "UDP", domains: tc.domains))
    check("shared/\(tc.id)", isBlock(route) == tc.expect)
}
for pc in suite.priorityCases {
    let input = pc.sample
    let rules = pc.rules.map { item -> ProxyRule in
        var r = rule(item.hosts, ports: item.ports, proto: item.proto == "TCP" ? .tcp : (item.proto == "UDP" ? .udp : .any),
                     action: item.action == "DIRECT" ? .direct : .block)
        r.enabled = item.enabled
        return r
    }
    let sample = flow(input.ip, port: input.port, udp: input.proto == "UDP", domains: input.domains)
    let result = engine(rules, action: .block).route(for: sample)
    check("shared/\(pc.id)", pc.expectAction == "DIRECT" ? isDirect(result) : isBlock(result))
}
let fallbackCases = suite.fallbackCases ?? []
check("shared/fallbackCases_non_empty", !fallbackCases.isEmpty)
for fc in fallbackCases {
    var idMap: [String: UUID] = [:]
    var proxies: [ProxyConfig] = []
    for (idx, name) in fc.proxies.enumerated() {
        var p = ProxyConfig()
        p.id = UUID(uuidString: String(format: "00000000-0000-0000-0000-%012d", idx + 1))!
        p.name = name
        p.kind = name.lowercased().hasPrefix("http") ? .http : .socks5
        p.host = "127.0.0.1"
        p.port = p.kind == .http ? 8080 + idx : 1080 + idx
        idMap[name] = p.id
        proxies.append(p)
    }
    guard let action = RuleAction(rawValue: fc.ruleAction.lowercased()),
          let policy = ProxyFallbackPolicy(rawValue: fc.fallbackPolicy),
          let proto = RuleProtocol(rawValue: fc.proto.lowercased()), proto != .any else {
        check("shared/fallback/invalid_fixture/\(fc.id)", false)
        continue
    }
    var r = rule("", ports: "*", proto: proto, action: action)
    if let pidName = fc.proxyId {
        r.proxyId = idMap[pidName] ?? UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
    }
    let eng = RuleEngine(config: AppConfig(proxies: proxies, rules: [r], defaultAction: fc.expectRoute == "DIRECT" ? .block : .direct, proxyFallbackPolicy: policy))
    let res = eng.route(for: flow("8.8.8.8", port: fc.proto == "UDP" ? 53 : 443, udp: fc.proto == "UDP"))
    let got = isBlock(res) ? "BLOCK" : (isDirect(res) ? "DIRECT" : "PROXY")
    check("shared/fallback/\(fc.id)", got == fc.expectRoute)
}

// MARK: config

let oldConfig = #"{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","name":"x","kind":"socks5","host":"h","port":1080,"username":"","password":""}"#
check("a saved proxy without the host name option loads with it on", (try? JSONDecoder().decode(ProxyConfig.self, from: Data(oldConfig.utf8)))?.sendHostname == true)
check("the option is kept when saved", {
    var proxy = ProxyConfig()
    proxy.sendHostname = false
    let data = try! JSONEncoder().encode(proxy)
    return try! JSONDecoder().decode(ProxyConfig.self, from: data).sendHostname == false
}())

// MARK: DNS

let response: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 3, 119, 119, 119, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1,
                         0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
                         0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x26, 0x06, 0x28, 0, 0x2, 0x20, 0, 1, 0x2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46]
let answer = DNSParser.parse(response)
check("dns name", answer?.domain == "www.example.com")
check("dns addresses match qtype A only", answer?.ips == ["93.184.216.34"])
var aaaaResp = response
aaaaResp[12 + 1 + 3 + 1 + 7 + 1 + 3 + 1 + 1] = 28 // QTYPE=AAAA
check("dns addresses match qtype AAAA only", DNSParser.parse(aaaaResp)?.ips == ["2606:2800:220:1:248:1893:25c8:1946"])
// P0-6: out-of-order 2-hop CNAME with CNAME TTL=5 < A TTL=60 -> minTTL == 5
let oooResp: [UInt8] = [
    0x22, 0x33, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0,
    3, 111, 111, 111, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1,
    4, 104, 111, 112, 50, 3, 110, 101, 116, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 24,
    4, 104, 111, 112, 49, 3, 110, 101, 116, 0, 0, 5, 0, 1, 0, 0, 0, 60, 0, 10, 4, 104, 111, 112, 50, 3, 110, 101, 116, 0,
    0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 5, 0, 10, 4, 104, 111, 112, 49, 3, 110, 101, 116, 0,
]
let oooParsed = DNSParser.parse(oooResp)
check("dns out-of-order cname minTTL 5", oooParsed?.ips == ["203.0.113.24"] && oooParsed?.minTTL == 5)
var ttl0Resp = oooResp; ttl0Resp[oooResp.count - 13] = 0
check("dns cname ttl 0 rejected", DNSParser.parse(ttl0Resp) == nil)
var truncResp = response; truncResp[7] = 3; truncResp.append(contentsOf: [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1])
check("dns truncated RR aborts entire parse", DNSParser.parse(truncResp) == nil)
// P0-5: UtunSelector strict ownership verification (zero, single wrong, single match, multi unique, multi zero, multi ambiguous)
check("utun 0 candidates rejected", UtunSelector.selectTunnelFileDescriptor(candidates: [], matchingInterfaces: ["utun3"]) == nil)
check("utun 1 wrong candidate rejected", UtunSelector.selectTunnelFileDescriptor(candidates: [(5, "utun2")], matchingInterfaces: ["utun3"]) == nil)
check("utun 1 matching candidate accepted", UtunSelector.selectTunnelFileDescriptor(candidates: [(5, "utun3")], matchingInterfaces: ["utun3"]) == 5)
check("utun multi unique match accepted", UtunSelector.selectTunnelFileDescriptor(candidates: [(4, "utun1"), (7, "utun3")], matchingInterfaces: ["utun3"]) == 7)
check("utun multi 0 match rejected", UtunSelector.selectTunnelFileDescriptor(candidates: [(4, "utun1"), (7, "utun2")], matchingInterfaces: ["utun3"]) == nil)
check("utun multi ambiguous rejected", UtunSelector.selectTunnelFileDescriptor(candidates: [(4, "utun3"), (7, "utun3")], matchingInterfaces: ["utun3"]) == nil)
// P1: LocalSocks5Server onNetworkChanged bumps dnsEpoch, clears DNSMapStore, and applies fallback when empty
do {
    DNSMapStore.shared.record(domain: "stale.test", ips: ["203.0.113.99"], ttlSeconds: 60, now: 100)
    let srv = LocalSocks5Server()
    let e0 = srv.dnsEpoch
    srv.onNetworkChanged(dnsServers: [TunnelNetwork.dnsServer, TunnelNetwork.address])
    check("network change bumps epoch", srv.dnsEpoch == e0 + 1)
    check("network change clears dns cache", DNSMapStore.shared.domains(forIP: "203.0.113.99", now: 101).isEmpty)
    check("network change uses explicit fallback when empty", !srv.dnsUpstreams.isEmpty && !srv.dnsUpstreams.contains(TunnelNetwork.dnsServer))
}
// P0-6: DNSMapStore TTL=0 never stored, short TTL expires
do {
    DNSMapStore.shared.clear()
    DNSMapStore.shared.record(domain: "z.test", ips: ["203.0.113.50"], ttlSeconds: 0, now: 100)
    check("ios dns map ignores ttl 0", DNSMapStore.shared.domains(forIP: "203.0.113.50", now: 100).isEmpty)
    DNSMapStore.shared.record(domain: "s.test", ips: ["203.0.113.51"], ttlSeconds: 5, now: 100)
    check("ios dns map keeps before ttl expiry", DNSMapStore.shared.domains(forIP: "203.0.113.51", now: 104) == ["s.test"])
    check("ios dns map expires at ttl deadline", DNSMapStore.shared.domains(forIP: "203.0.113.51", now: 105).isEmpty)
}
var loop = response
loop[12] = 0xC0
loop[13] = 12
check("dns pointer loop is rejected", DNSParser.parse(loop) == nil)
check("dns garbage is rejected", DNSParser.parse([1, 2, 3]) == nil)

// C9 DNS hardening: bad flags, loopback, unrelated owner, valid CNAME chain, parseQuery
var queryPkt = response
queryPkt[2] = 0x01; queryPkt[3] = 0x00
check("dns query rejected by response parser", DNSParser.parse(queryPkt) == nil)
let parsedQ = DNSParser.parseQuery(queryPkt)
check("dns parseQuery extracts txid and domain", parsedQ?.txid == 0x1234 && parsedQ?.domain == "www.example.com")
var nxPkt = response; nxPkt[3] = 0x83
check("dns RCODE!=0 rejected", DNSParser.parse(nxPkt) == nil)
var opPkt = response; opPkt[2] = 0x89
check("dns OPCODE!=0 rejected", DNSParser.parse(opPkt) == nil)
let unrelated: [UInt8] = [
    0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
    4, 103, 111, 111, 100, 3, 99, 111, 109, 0, 0, 1, 0, 1,
    4, 101, 118, 105, 108, 3, 99, 111, 109, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4
]
check("dns unrelated owner rejected", DNSParser.parse(unrelated) == nil)
let loopA: [UInt8] = [
    0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
    4, 108, 111, 111, 112, 3, 99, 111, 109, 0, 0, 1, 0, 1,
    0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1
]
check("dns loopback A rejected", DNSParser.parse(loopA) == nil)

// C7 ProxyClient IPv6 authority/Host bracketing, Basic auth, and status line parsing
check("ipv6 CONNECT authority bracketed", ProxyClient.formatAuthority(host: "2001:db8::1", port: 443) == "[2001:db8::1]:443")
let req6 = ProxyClient.buildConnectRequest(host: "2001:db8::1", port: 443, username: "u", password: "p")
check("ipv6 CONNECT request has brackets and auth",
      req6.contains("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n") &&
      req6.contains("Host: [2001:db8::1]:443\r\n") &&
      req6.contains("Proxy-Authorization: Basic dTpw\r\n"))
check("CONNECT 200 status accepted", ProxyClient.isSuccessStatusLine(Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8)))
check("CONNECT 201 status accepted", ProxyClient.isSuccessStatusLine(Array("HTTP/1.0 201 OK\r\n\r\n".utf8)))
check("CONNECT 407 status rejected", !ProxyClient.isSuccessStatusLine(Array("HTTP/1.1 407 Proxy Auth Required\r\nX-Note: 200\r\n\r\n".utf8)))

// C7 PendingUDPBudget enforces global byte budget with idempotent release
let budget = PendingUDPBudget(maxGlobalBytes: 100)
check("udp budget reserve 60", budget.reserve(60) && budget.usedBytes == 60)
check("udp budget refuses over cap", !budget.reserve(50) && budget.usedBytes == 60)
check("udp budget allows exact fit", budget.reserve(40) && budget.usedBytes == 100)
budget.release(60)
check("udp budget release frees bytes", budget.usedBytes == 40)
budget.release(100)
check("udp budget never goes negative", budget.usedBytes == 0)

// MARK: name map

let map = DNSMapStore.shared
map.clear()
map.record(domain: "Old.Example", ips: ["9.9.9.9"], now: 100)
map.record(domain: "new.example", ips: ["9.9.9.9"], now: 200)
check("names are lowercased and newest first", map.domains(forIP: "9.9.9.9", now: 200) == ["new.example", "old.example"])
check("the proxy gets the newest name", map.hostname(forIP: "9.9.9.9", now: 250) == "new.example")
check("a name that is too old is not used", map.hostname(forIP: "9.9.9.9", now: 200 + 301) == nil)
check("an unknown address has no name", map.hostname(forIP: "8.8.8.8", now: 250) == nil)
check("unsafe names are refused", !DNSMapStore.isSafeHostname("bad name") && !DNSMapStore.isSafeHostname("a\r\nb") && !DNSMapStore.isSafeHostname("1.2.3.4") && !DNSMapStore.isSafeHostname(".x") && DNSMapStore.isSafeHostname("a-b_c.example"))
map.clear()

// MARK: SOCKS5 framing

let framed = Socks5.frame(host: "1.2.3.4", port: 53, payload: Data([9, 8]))!
let parsed = Socks5.parseDatagram([UInt8](framed))
check("udp frame round trip", parsed?.host == "1.2.3.4" && parsed?.port == 53 && parsed?.payload == Data([9, 8]))
check("udp frame ipv6", Socks5.parseDatagram([UInt8](Socks5.frame(host: "2001:db8::1", port: 443, payload: Data([1]))!))?.host == "2001:db8::1")
check("udp frame refuses a name", Socks5.frame(host: "example.com", port: 1, payload: Data()) == nil)
check("address encoding of a name", Socks5.encode(host: "a.io", port: 80) == [3, 4, 97, 46, 105, 111, 0, 80])

print(failures == 0 ? "logic tests: ALL PASS" : "logic tests: \(failures) FAILED")
exit(failures == 0 ? 0 : 1)
