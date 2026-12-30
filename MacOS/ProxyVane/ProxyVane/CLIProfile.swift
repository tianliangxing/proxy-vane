import Foundation

// a profile as the command line needs it. same layout the app writes when it exports a
// profile (and keeps per profile in its preferences), read without touching the GUI's state
struct CLIProxy: Decodable, Equatable, ProxyEntry {
    let id: String
    let name: String
    let type: String
    let host: String
    let port: Int
    let username: String?
    let password: String?
    let sendDomain: Bool
    let chain: [String]?

    enum CodingKeys: String, CodingKey { case id, name, type, host, port, username, password, sendDomain, chain }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        type = try c.decode(String.self, forKey: .type)
        host = try c.decode(String.self, forKey: .host)
        port = try c.decode(Int.self, forKey: .port)
        username = try c.decodeIfPresent(String.self, forKey: .username)
        password = try c.decodeIfPresent(String.self, forKey: .password)
        // proxies saved before the option existed behave like the app's default
        sendDomain = try c.decodeIfPresent(Bool.self, forKey: .sendDomain) ?? true
        chain = try c.decodeIfPresent([String].self, forKey: .chain)
    }

    var label: String { type.lowercased() == ProxyChain.type ? "CHAIN of \(chain?.count ?? 0)" : "\(type.uppercased()) \(host):\(port)" }
}

struct CLIProfile {
    var name: String
    var proxies: [CLIProxy]
    var rules: [[String: Any]]      // as saved by the app: processNames, targetHosts, targetPorts, protocol, action, enabled
    var dnsEnabled: Bool = true     // the profile's Enable DNS setting, on when the profile has none
    var defaultProxyId: String?     // the proxy rules set to "DEFAULT" use, the first proxy when missing
}

enum CLIProfileError: Error, Equatable {
    case invalid(String)
    var message: String { if case .invalid(let m) = self { return m }; return "" }
}

enum CLIProfileLoader {
    // reads a preferences value, injected so tests don't need the real app's preferences
    typealias Reader = (String) -> Any?

    // the app's preferences, read by its bundle identifier so it also works when the
    // executable is started through a link or a launcher script
    static let appReader: Reader = { key in
        CFPreferencesCopyAppValue(key as CFString, "io.github.shuangxingtian.proxyvane" as CFString)
    }

    // an exported profile json: supports Unified Schema v1 (schemaVersion/proxies/rules)
    // and legacy macOS layout (proxyConfigs/proxyRules). Rejects unknown, mixed, or mistyped layouts.
    static func parse(json data: Data) throws -> CLIProfile {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            throw CLIProfileError.invalid("The profile is not valid JSON.")
        }
        let hasWindowsPascal = obj["ProxyConfigs"] != nil || obj["ProxyRules"] != nil
        let hasV1 = obj["schemaVersion"] != nil || obj["proxies"] != nil || obj["rules"] != nil
        let hasMacLegacy = obj["proxyConfigs"] != nil || obj["proxyRules"] != nil

        if hasWindowsPascal && !hasV1 && !hasMacLegacy {
            throw CLIProfileError.invalid("This does not look like a ProxyVane macOS profile (no proxyConfigs or proxyRules). Profiles exported from the Windows app use a different layout and can't be loaded here.")
        }
        let formatCount = (hasV1 ? 1 : 0) + (hasMacLegacy ? 1 : 0) + (hasWindowsPascal ? 1 : 0)
        if formatCount == 0 {
            throw CLIProfileError.invalid("This does not look like a ProxyVane macOS profile (expected schemaVersion/proxies/rules or proxyConfigs/proxyRules).")
        }
        if formatCount > 1 {
            throw CLIProfileError.invalid("The profile mixes incompatible formats and cannot be loaded.")
        }

        let proxiesKey: String
        let rulesKey: String
        let strictV1 = hasV1 && obj["schemaVersion"] != nil
        if hasV1 {
            if let sv = obj["schemaVersion"] {
                let isCFBool = (sv as? NSNumber).map { CFGetTypeID($0) == CFBooleanGetTypeID() } ?? false
                guard !isCFBool, let ver = sv as? Int, ver == 1 else {
                    throw CLIProfileError.invalid("Unsupported profile schemaVersion (expected 1).")
                }
                guard obj["proxies"] is [Any] else {
                    throw CLIProfileError.invalid("Schema v1 profile is missing required 'proxies' array.")
                }
                guard obj["rules"] is [[String: Any]] else {
                    throw CLIProfileError.invalid("Schema v1 profile is missing required 'rules' array.")
                }
            }
            proxiesKey = "proxies"
            rulesKey = "rules"
        } else {
            proxiesKey = "proxyConfigs"
            rulesKey = "proxyRules"
        }

        let proxies: [CLIProxy]
        if let rawProxies = obj[proxiesKey], !(rawProxies is NSNull) {
            guard rawProxies is [Any] else {
                throw CLIProfileError.invalid("The '\(proxiesKey)' field in the profile must be an array.")
            }
            proxies = try decodeProxies(rawProxies)
        } else {
            proxies = []
        }

        let rules: [[String: Any]]
        if let rawRules = obj[rulesKey], !(rawRules is NSNull) {
            guard let typedRules = rawRules as? [[String: Any]] else {
                throw CLIProfileError.invalid("The '\(rulesKey)' field in the profile must be an array of rule objects.")
            }
            rules = typedRules
        } else {
            rules = []
        }

        let name: String
        if let rawName = obj["name"], !(rawName is NSNull) {
            if strictV1 && !(rawName is String) {
                throw CLIProfileError.invalid("The 'name' field in a Schema v1 profile must be a string.")
            }
            name = (rawName as? String) ?? "profile"
        } else {
            name = "profile"
        }

        let dnsEnabled: Bool
        if let rawDns = obj["dnsEnabled"], !(rawDns is NSNull) {
            if let num = rawDns as? NSNumber, CFGetTypeID(num) == CFBooleanGetTypeID() {
                dnsEnabled = num.boolValue
            } else if strictV1 {
                throw CLIProfileError.invalid("The 'dnsEnabled' field in a Schema v1 profile must be a boolean.")
            } else {
                dnsEnabled = true
            }
        } else {
            dnsEnabled = true
        }

        let defaultProxyId: String?
        if let rawDefault = obj["defaultProxyId"], !(rawDefault is NSNull) {
            if let s = rawDefault as? String {
                defaultProxyId = s
            } else if strictV1 {
                throw CLIProfileError.invalid("The 'defaultProxyId' field in a Schema v1 profile must be a string or null.")
            } else {
                defaultProxyId = nil
            }
        } else {
            defaultProxyId = nil
        }

        return CLIProfile(name: name, proxies: proxies, rules: rules,
                          dnsEnabled: dnsEnabled,
                          defaultProxyId: defaultProxyId)
    }

    // a profile saved in the app. the active profile lives in the working keys
    // ("proxyConfigs", "proxyRules"), the others in "profile.<name>.*" snapshots
    static func saved(named name: String, read: Reader) throws -> CLIProfile {
        let names = read("profiles") as? [String] ?? []
        guard names.contains(name) else {
            let list = names.isEmpty ? "none saved yet" : names.joined(separator: ", ")
            throw CLIProfileError.invalid("No saved profile named '\(name)' (available: \(list)). Use --list-profiles.")
        }
        let active = read("activeProfile") as? String
        let configsKey = name == active ? "proxyConfigs" : "profile.\(name).proxyConfigs"
        let rulesKey = name == active ? "proxyRules" : "profile.\(name).proxyRules"
        let dnsKey = name == active ? "dnsEnabled" : "profile.\(name).dnsEnabled"
        let defaultKey = name == active ? "defaultProxyId" : "profile.\(name).defaultProxyId"
        let proxies = try decodeProxies(read(configsKey) ?? [])
        let rules = read(rulesKey) as? [[String: Any]] ?? []
        return CLIProfile(name: name, proxies: proxies, rules: rules, dnsEnabled: read(dnsKey) as? Bool ?? true,
                          defaultProxyId: read(defaultKey) as? String)
    }

    static func savedNames(read: Reader) -> (names: [String], active: String?) {
        (read("profiles") as? [String] ?? [], read("activeProfile") as? String)
    }

    // the proxy list is stored as json Data (or an already decoded array in an export)
    private static func decodeProxies(_ value: Any) throws -> [CLIProxy] {
        let data: Data
        if let d = value as? Data { data = d }
        else if JSONSerialization.isValidJSONObject(value), let d = try? JSONSerialization.data(withJSONObject: value) { data = d }
        else { return [] }
        do { return try JSONDecoder().decode([CLIProxy].self, from: data) }
        catch { throw CLIProfileError.invalid("The proxy list in the profile could not be read: \(error.localizedDescription)") }
    }

    // true when a target hosts entry is a name and not an IP address, a range or a wildcard of numbers
    static func hasHostName(_ hosts: String) -> Bool {
        hosts.split(separator: ";").contains { part in
            let t = part.trimmingCharacters(in: .whitespaces)
            return !t.isEmpty && t.range(of: "^[0-9a-fA-F:.*-]+$", options: .regularExpression) == nil
        }
    }

    static let maxProxies = 100
    static let maxRules = 5000

    // problems that make the profile unusable. the extension would silently drop some of these
    // (a rule with an unknown protocol or missing proxy reference) or fail open to direct traffic,
    // so they stop the run immediately (matching the Rust desktop controller).
    static func errors(for profile: CLIProfile) -> [String] {
        var out: [String] = []
        if profile.proxies.count > maxProxies { out.append("the profile has \(profile.proxies.count) proxies, the limit is \(maxProxies)") }
        if profile.rules.count > maxRules { out.append("the profile has \(profile.rules.count) rules, the limit is \(maxRules)") }
        var ids = Set<String>()
        for p in profile.proxies {
            let trimmedId = p.id.trimmingCharacters(in: .whitespaces)
            if trimmedId.isEmpty { out.append("a proxy has an empty id") }
            if !ids.insert(p.id).inserted { out.append("two proxies have the same id '\(p.id)'") }
            if DefaultProxy.reservedActions.contains(p.id) { out.append("a proxy has the id '\(p.id)', which is a rule action and cannot be a proxy id") }
            let type = p.type.lowercased()
            if type == ProxyChain.type { continue }   // a chain has no address of its own, ProxyChain.problems checks it
            if p.host.trimmingCharacters(in: .whitespaces).isEmpty { out.append("a \(p.type) proxy has no host") }
            if !(1...65535).contains(p.port) { out.append("proxy \(p.host) has the port \(p.port), it must be 1-65535") }
            if type != "socks5" && type != "http" { out.append("proxy \(p.label) has the type '\(p.type)', it must be socks5, http or chain") }
            if type == "socks5", (p.username?.utf8.count ?? 0) > 255 || (p.password?.utf8.count ?? 0) > 255 {
                out.append("proxy \(p.label) has a username or password longer than 255 bytes, SOCKS5 can't carry that")
            }
        }
        out += ProxyChain.problems(in: profile.proxies)
        if let defId = profile.defaultProxyId?.trimmingCharacters(in: .whitespaces), !defId.isEmpty, !ids.contains(defId) {
            out.append("defaultProxyId '\(defId)' does not match any proxy in this profile")
        }
        for (i, rule) in profile.rules.enumerated() {
            let proto = rule["protocol"] as? String ?? "BOTH"
            if !["TCP", "UDP", "BOTH"].contains(proto) { out.append("rule \(i + 1) has the protocol '\(proto)', it must be TCP, UDP or BOTH") }

            let action: String
            if let rawAction = rule["action"] {
                if rawAction is NSNull {
                    out.append("rule \(i + 1) has null action")
                    continue
                }
                guard let actionStr = rawAction as? String else {
                    out.append("rule \(i + 1) has an invalid action type")
                    continue
                }
                action = actionStr.trimmingCharacters(in: .whitespaces)
            } else {
                action = "DIRECT"
            }

            if action.isEmpty {
                out.append("rule \(i + 1) has an empty action")
            } else if action == DefaultProxy.action {
                if profile.proxies.isEmpty {
                    out.append("rule \(i + 1) uses the default proxy, but the profile has no proxies")
                }
            } else if action != "DIRECT" && action != "BLOCK" && !ids.contains(action) {
                out.append("rule \(i + 1) references missing proxy id '\(action)'")
            }
        }
        return out
    }

    // problems that don't stop the run but the user should know about
    static func warnings(for profile: CLIProfile) -> [String] {
        var out: [String] = []
        if profile.rules.isEmpty { out.append("the profile has no rules, nothing will be redirected") }
        if !profile.dnsEnabled {
            for (i, rule) in profile.rules.enumerated() where hasHostName(rule["targetHosts"] as? String ?? "") {
                out.append("rule \(i + 1) uses a host name, but DNS is off in this profile, so it will not match")
            }
        }
        return out
    }
}
