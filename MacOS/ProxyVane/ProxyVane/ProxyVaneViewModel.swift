import Foundation
import NetworkExtension
import SystemExtensions
import Combine
import AppKit

class ProxyVaneViewModel: NSObject, ObservableObject {
    @Published var connections: [ConnectionLog] = []
    @Published var activityLogs: [ActivityLog] = []
    @Published var isProxyActive = false
    @Published private(set) var isPaused = false
    let routing = RoutingCommit()
    @Published private(set) var routingError: String?
    @Published var isTrafficLoggingEnabled = true
    // the system DNS proxy lets the extension learn which names belong to which addresses, which
    // host name rules and "send hostname" need. per profile, on by default
    @Published var isDNSEnabled = true
    // the proxy rules set to "Default" use (issue #274). per profile. nil, or an id that no longer exists,
    // means the first proxy. see DefaultProxy
    @Published private(set) var defaultProxyId: String?
    // connection log filters and whether the log keeps only its last 500 entries (#315). per profile
    @Published private(set) var logFilters: [LogFilter] = []
    @Published private(set) var isLogAutoClear = true
    // in-memory session cache of proxy test results (shared between WKWebView UI and Menu Bar Popover)
    @Published var proxyHealth: [String: (fingerprint: String, result: [String: Any])] = [:]

    static func proxyFingerprint(_ p: ProxyConfig) -> String {
        let chain = p.chain?.joined(separator: ",") ?? ""
        return "\(p.type)|\(p.host)|\(p.port)|\(p.username ?? "")|\(p.password ?? "")|\(p.sendDomain)|\(chain)"
    }

    static func effectiveProxyFingerprint(_ p: ProxyConfig, in all: [ProxyConfig]) -> String {
        let base = proxyFingerprint(p)
        guard p.isChain else { return base }
        let hops = p.chain ?? []
        let hopFps = hops.map { hid -> String in
            if let hop = all.first(where: { $0.id == hid }) {
                return proxyFingerprint(hop)
            }
            return "<missing:\(hid)>"
        }
        return "\(base)||hops:[\(hopFps.joined(separator: ";"))]"
    }

    func health(for proxy: ProxyConfig) -> [String: Any]? {
        guard let entry = proxyHealth[proxy.id],
              entry.fingerprint == Self.effectiveProxyFingerprint(proxy, in: proxyConfigs) else {
            return nil
        }
        return entry.result
    }

    @discardableResult
    func recordHealth(_ result: [String: Any], for proxy: ProxyConfig,
                      expectedProfile: String, expectedRev: Int) -> Bool {
        guard activeProfile == expectedProfile,
              routing.revision == expectedRev,
              let live = proxyConfigs.first(where: { $0.id == proxy.id }) else {
            return false
        }
        let fp = Self.effectiveProxyFingerprint(proxy, in: proxyConfigs)
        guard Self.effectiveProxyFingerprint(live, in: proxyConfigs) == fp else {
            return false
        }
        proxyHealth[proxy.id] = (fingerprint: fp, result: result)
        return true
    }

    private func pruneProxyHealth(matching configs: [ProxyConfig]) {
        let valid = Dictionary(uniqueKeysWithValues: configs.map {
            ($0.id, Self.effectiveProxyFingerprint($0, in: configs))
        })
        proxyHealth = proxyHealth.filter { key, value in
            valid[key] == value.fingerprint
        }
    }

    // event hooks for the unified WebBridgeHandler shell
    var onConnectionsAppended: (([ConnectionLog]) -> Void)?
    var onActivityAppended: (([ActivityLog]) -> Void)?
    var onExternalStateChanged: (() -> Void)?

    var exitIpCheckEnabled: Bool {
        get { UserDefaults.standard.object(forKey: "exitIpCheckEnabled") as? Bool ?? true }
        set {
            UserDefaults.standard.set(newValue, forKey: "exitIpCheckEnabled")
            objectWillChange.send()
        }
    }

    var exitIpEndpoint: String {
        get {
            let stored = UserDefaults.standard.string(forKey: "exitIpEndpoint")?.trimmingCharacters(in: .whitespacesAndNewlines)
            return (stored?.isEmpty == false) ? stored! : ProxyTester.defaultExitIpEndpoint
        }
        set {
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            UserDefaults.standard.set(trimmed.isEmpty ? ProxyTester.defaultExitIpEndpoint : trimmed, forKey: "exitIpEndpoint")
            objectWillChange.send()
        }
    }
    // set once the extension is installed, the DNS entry is only touched after that
    private var extensionReady = false
    // the tunnel start is watched: macOS can stop it again at once without saying why (#282)
    private var tunnelStartPending = false
    private var tunnelWatchdog: DispatchWorkItem?
    private var tunnelFailureObserver: NSObjectProtocol?
    private var tunnelRepairTried = false
    
    var tunnelSession: NETunnelProviderSession?
    private var logTimer: Timer?
    @Published private(set) var proxyConfigs: [ProxyConfig] = []
    @Published private(set) var profiles: [String] = []
    @Published private(set) var activeProfile: String = "Default"
    
    private let maxLogEntries = 500
    // trim back to this when the cap is hit, so we don't shift on every entry
    private let trimToEntries = 400
    // with auto clear off the connection log still stops growing here, like the windows app
    private let maxKeptConnections = 4000
    private let logPollingInterval = 1.0
    private let extensionIdentifier = "io.github.shuangxingtian.proxyvane.extension"
    private let timestampFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()
    private var connectionIdCounter: Int = 0
    private var activityIdCounter: Int = 0
    
    struct ProxyConfig: Identifiable, Codable {
        let id: String
        var name: String
        let type: String
        let host: String
        let port: Int
        let username: String?
        let password: String?
        // same as the windows app: true = the proxy gets the host name the app resolved
        // (socks5h / CONNECT host:port), false = it gets the ip. per proxy, on by default
        var sendDomain: Bool
        // ids of the proxies a chain goes through, in order. nil for an ordinary proxy (see ProxyChain)
        var chain: [String]?

        var isChain: Bool { type.lowercased() == ProxyChain.type }

        // name is optional, show type and host:port either way
        var displayName: String {
            let server = isChain ? "CHAIN of \(chain?.count ?? 0)" : "\(type.uppercased()) \(host):\(port)"
            return name.isEmpty ? server : "\(name) = \(server)"
        }

        init(id: String = UUID().uuidString, name: String = "", type: String, host: String, port: Int, username: String?, password: String?, sendDomain: Bool = true, chain: [String]? = nil) {
            self.chain = chain
            self.sendDomain = sendDomain
            self.id = id
            self.name = name
            self.type = type
            self.host = host
            self.port = port
            self.username = username
            self.password = password
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.id = try c.decode(String.self, forKey: .id)
            self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
            self.type = try c.decode(String.self, forKey: .type)
            self.host = try c.decode(String.self, forKey: .host)
            self.port = try c.decode(Int.self, forKey: .port)
            self.username = try c.decodeIfPresent(String.self, forKey: .username)
            self.password = try c.decodeIfPresent(String.self, forKey: .password)
            // proxies saved before this option existed behave like the windows default
            self.sendDomain = try c.decodeIfPresent(Bool.self, forKey: .sendDomain) ?? true
            self.chain = try c.decodeIfPresent([String].self, forKey: .chain)
        }
    }
    
    struct ConnectionLog: Identifiable {
        let id: Int
        let timestamp: String
        let connectionProtocol: String
        let process: String
        let destination: String
        let port: String
        let proxy: String
    }
    
    struct ActivityLog: Identifiable {
        let id: Int
        let timestamp: String
        let level: String
        let message: String
    }
    
    // when every window is hidden or minimized there's no point polling logs
    private var isWindowVisible = true

    override init() {
        super.init()
        // both arrays are capped at maxLogEntries, reserve up front so a busy
        // session doesn't keep reallocating the backing storage as it fills
        connections.reserveCapacity(maxLogEntries)
        activityLogs.reserveCapacity(maxLogEntries)
        loadTrafficLoggingSetting()
        loadDNSSetting()
        loadDefaultProxySetting()
        loadLogFilterSettings()
        loadProfiles()
        loadProxyConfig()
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(occlusionChanged),
            name: NSApplication.didChangeOcclusionStateNotification,
            object: nil
        )
        installAndStartProxy()
    }

    @objc private func occlusionChanged() {
        isWindowVisible = NSApp.occlusionState.contains(.visible)
        updatePollingState()
    }

    // single place that decides whether the poll timer should be running
    private func updatePollingState() {
        if isTrafficLoggingEnabled && tunnelSession != nil && isWindowVisible {
            startLogPollingTimer()
        } else {
            stopLogPollingTimer()
        }
    }

    private func stopLogPollingTimer() {
        DispatchQueue.main.async { [weak self] in
            self?.logTimer?.invalidate()
            self?.logTimer = nil
        }
    }
    
    private func loadTrafficLoggingSetting() {
        isTrafficLoggingEnabled = UserDefaults.standard.object(forKey: "trafficLoggingEnabled") as? Bool ?? true
    }
    
    func toggleTrafficLogging() {
        isTrafficLoggingEnabled.toggle()
        UserDefaults.standard.set(isTrafficLoggingEnabled, forKey: "trafficLoggingEnabled")
        sendTrafficLoggingToExtension(isTrafficLoggingEnabled)
        updatePollingState()
    }
    
    private func loadLogFilterSettings() {
        let d = UserDefaults.standard
        logFilters = d.data(forKey: "logFilters").flatMap { try? JSONDecoder().decode([LogFilter].self, from: $0) } ?? []
        isLogAutoClear = d.object(forKey: "logAutoClear") as? Bool ?? true
    }

    func setLogFilters(_ filters: [LogFilter]) {
        logFilters = filters
        UserDefaults.standard.set(try? JSONEncoder().encode(filters), forKey: "logFilters")
    }

    func toggleLogAutoClear() {
        isLogAutoClear.toggle()
        UserDefaults.standard.set(isLogAutoClear, forKey: "logAutoClear")
    }

    private func loadDNSSetting() {
        isDNSEnabled = UserDefaults.standard.object(forKey: "dnsEnabled") as? Bool ?? true
    }

    func toggleDNS() {
        isDNSEnabled.toggle()
        UserDefaults.standard.set(isDNSEnabled, forKey: "dnsEnabled")
        applyDNSProxy()
        onExternalStateChanged?()
    }

    private var savedRules: [[String: Any]] {
        UserDefaults.standard.array(forKey: "proxyRules") as? [[String: Any]] ?? []
    }

    private func applyRouting(rules: [[String: Any]], configs: [ProxyConfig], defaultId: String?,
                              paused: Bool, expectedRevision: Int? = nil,
                              commit: () -> Void) async throws {
        let ids = configs.map { $0.id }
        let targets = Set(ids)
        guard targets.count == ids.count, !targets.contains(""),
              defaultId.map(targets.contains) ?? true,
              ProxyChain.problems(in: configs).isEmpty,
              configs.allSatisfy({ $0.isChain || (!$0.host.isEmpty && (1...65535).contains($0.port)) }),
              rules.allSatisfy({ rule in
                  guard let action = rule["action"] as? String else { return false }
                  return DefaultProxy.reservedActions.contains(action) || targets.contains(action)
              }) else { throw RoutingCommit.Failure(message: "Invalid proxy, chain or rule target") }
        let session = tunnelSession
        let action = DefaultProxy.effectiveAction(defaultId: defaultId, proxyIds: ids)
        try await routing.apply(session: session, rules: paused ? [] : rules,
                                configs: ProxyChain.messages(configs), defaultAction: action,
                                expectedRevision: expectedRevision) {
            if let session, session !== self.tunnelSession || session.status != .connected {
                throw RoutingCommit.Failure(message: "Network extension disconnected during update")
            }
            commit()
        }
        routingError = nil
        onExternalStateChanged?()
    }

    func saveRules(_ rules: [[String: Any]], expectedRevision: Int) async throws {
        try await applyRouting(rules: rules, configs: proxyConfigs, defaultId: defaultProxyId,
                               paused: isPaused, expectedRevision: expectedRevision) {
            UserDefaults.standard.set(rules, forKey: "proxyRules")
        }
    }

    func setPaused(_ paused: Bool) async throws {
        guard isPaused != paused else { return }
        guard tunnelSession != nil else { throw RoutingCommit.Failure(message: "Network extension is offline") }
        try await applyRouting(rules: savedRules, configs: proxyConfigs, defaultId: defaultProxyId, paused: paused) {
            isPaused = paused
        }
        addLog(paused ? "WARN" : "INFO", paused ? "Proxy routing paused" : "Proxy routing resumed")
    }

    func syncRouting() async throws {
        guard tunnelSession != nil else { throw RoutingCommit.Failure(message: "Network extension is offline") }
        try await applyRouting(rules: savedRules, configs: proxyConfigs, defaultId: defaultProxyId, paused: isPaused) {}
    }

    func runRoutingAction(_ action: @escaping @MainActor () async throws -> Void) {
        Task { @MainActor in
            do { try await action() }
            catch {
                routingError = error.localizedDescription
                addLog("ERROR", error.localizedDescription)
                onExternalStateChanged?()
            }
        }
    }

    private func sendTrafficLoggingToExtension(_ enabled: Bool) {
        guard let session = tunnelSession else { return }
        
        let message: [String: Any] = [
            "action": "setTrafficLogging",
            "enabled": enabled
        ]
        
        guard let data = try? JSONSerialization.data(withJSONObject: message) else { return }
        
        try? session.sendProviderMessage(data) { _ in }
    }
    
    private func loadProxyConfig() {
        if let data = UserDefaults.standard.data(forKey: "proxyConfigs"),
           let configs = try? JSONDecoder().decode([ProxyConfig].self, from: data) {
            proxyConfigs = configs
        } else {
            proxyConfigs = []
        }
    }

    // MARK: - Profiles
    //
    // a profile bundles the proxy configs + rules. the live "proxyConfigs" and
    // "proxyRules" UserDefaults keys always hold the active profile so the rest
    // of the app and the extension keep reading them unchanged. switching just
    // snapshots the current profile and swaps in another one's data.

    private func profileConfigsKey(_ name: String) -> String { "profile.\(name).proxyConfigs" }
    private func profileRulesKey(_ name: String) -> String { "profile.\(name).proxyRules" }
    private func profileLoggingKey(_ name: String) -> String { "profile.\(name).trafficLoggingEnabled" }
    private func profileCloseKey(_ name: String) -> String { "profile.\(name).closeToMenuBar" }
    private func profileStartupKey(_ name: String) -> String { "profile.\(name).runAtStartup" }
    private func profileDNSKey(_ name: String) -> String { "profile.\(name).dnsEnabled" }
    private func profileDefaultProxyKey(_ name: String) -> String { "profile.\(name).defaultProxyId" }
    private func profileLogFiltersKey(_ name: String) -> String { "profile.\(name).logFilters" }
    private func profileAutoClearKey(_ name: String) -> String { "profile.\(name).logAutoClear" }

    private func loadProfiles() {
        let d = UserDefaults.standard
        var names = d.stringArray(forKey: "profiles") ?? []
        if names.isEmpty {
            // first run, seed a Default profile from whatever is already stored
            names = ["Default"]
            d.set(names, forKey: "profiles")
            d.set("Default", forKey: "activeProfile")
            flushWorkingSet(to: "Default")
        }
        profiles = names
        activeProfile = d.string(forKey: "activeProfile") ?? names.first ?? "Default"
    }

    // copy the live working keys into a profile's snapshot
    private func flushWorkingSet(to name: String) {
        let d = UserDefaults.standard
        d.set(d.data(forKey: "proxyConfigs"), forKey: profileConfigsKey(name))
        d.set(d.array(forKey: "proxyRules"), forKey: profileRulesKey(name))
        d.set(isTrafficLoggingEnabled, forKey: profileLoggingKey(name))
        d.set(d.bool(forKey: "closeToMenuBar"), forKey: profileCloseKey(name))
        d.set(d.bool(forKey: "runAtStartup"), forKey: profileStartupKey(name))
        d.set(isDNSEnabled, forKey: profileDNSKey(name))
        if let id = defaultProxyId { d.set(id, forKey: profileDefaultProxyKey(name)) } else { d.removeObject(forKey: profileDefaultProxyKey(name)) }
        d.set(d.data(forKey: "logFilters"), forKey: profileLogFiltersKey(name))
        d.set(isLogAutoClear, forKey: profileAutoClearKey(name))
    }

    // load a profile's snapshot into the live working keys
    private func loadWorkingSet(from name: String) {
        let d = UserDefaults.standard
        if let data = d.data(forKey: profileConfigsKey(name)) {
            d.set(data, forKey: "proxyConfigs")
        } else {
            d.removeObject(forKey: "proxyConfigs")
        }
        d.set(d.array(forKey: profileRulesKey(name)) ?? [], forKey: "proxyRules")
        // traffic logging is per profile, default on when the snapshot has none
        d.set(d.object(forKey: profileLoggingKey(name)) as? Bool ?? true, forKey: "trafficLoggingEnabled")
        // window + startup behaviour are per profile too, default off
        d.set(d.object(forKey: profileCloseKey(name)) as? Bool ?? false, forKey: "closeToMenuBar")
        d.set(d.object(forKey: profileStartupKey(name)) as? Bool ?? false, forKey: "runAtStartup")
        // DNS is on by default, also for profiles saved before the setting existed
        d.set(d.object(forKey: profileDNSKey(name)) as? Bool ?? true, forKey: "dnsEnabled")
        if let id = d.string(forKey: profileDefaultProxyKey(name)) { d.set(id, forKey: "defaultProxyId") } else { d.removeObject(forKey: "defaultProxyId") }
        // no filters and auto clear on, also for profiles saved before these existed
        d.set(d.data(forKey: profileLogFiltersKey(name)), forKey: "logFilters")
        d.set(d.object(forKey: profileAutoClearKey(name)) as? Bool ?? true, forKey: "logAutoClear")
    }

    // reload in-memory state from the working keys and push it to the extension
    private func applyActiveProfile() {
        loadProxyConfig()
        loadTrafficLoggingSetting()
        loadDNSSetting()
        loadDefaultProxySetting()
        loadLogFilterSettings()
        // window-close behaviour is read live from the key, only startup needs applying
        LoginItem.applyToSystem(UserDefaults.standard.bool(forKey: "runAtStartup"))
        sendTrafficLoggingToExtension(isTrafficLoggingEnabled)
        applyDNSProxy()
        updatePollingState()
    }

    func switchProfile(to name: String) async throws {
        guard name != activeProfile, profiles.contains(name) else { return }
        let d = UserDefaults.standard
        let savedConfigs = d.object(forKey: profileConfigsKey(name))
        guard savedConfigs == nil || savedConfigs is Data else {
            throw RoutingCommit.Failure(message: "Invalid profile proxies")
        }
        let data = savedConfigs as? Data
        let configs = try data.map { try JSONDecoder().decode([ProxyConfig].self, from: $0) } ?? []
        guard let rules = (d.object(forKey: profileRulesKey(name)) ?? []) as? [[String: Any]] else {
            throw RoutingCommit.Failure(message: "Invalid profile rules")
        }
        try await applyRouting(rules: rules, configs: configs, defaultId: d.string(forKey: profileDefaultProxyKey(name)),
                               paused: isPaused) {
            flushWorkingSet(to: activeProfile)
            loadWorkingSet(from: name)
            activeProfile = name
            d.set(name, forKey: "activeProfile")
            proxyHealth.removeAll()
            applyActiveProfile()
        }
    }

    private func activateNewProfile(_ name: String) async throws {
        profiles.append(name)
        do {
            try await switchProfile(to: name)
            UserDefaults.standard.set(profiles, forKey: "profiles")
        } catch {
            removeProfileData(name)
            throw error
        }
    }

    func createProfile(_ rawName: String) async throws {
        let name = rawName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty, !profiles.contains(name) else { return }
        // new profiles start empty
        UserDefaults.standard.removeObject(forKey: profileConfigsKey(name))
        UserDefaults.standard.set([[String: Any]](), forKey: profileRulesKey(name))
        try await activateNewProfile(name)
    }

    func duplicateProfile(from source: String, to rawName: String) async throws {
        let name = rawName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty, profiles.contains(source), !profiles.contains(name) else { return }
        if source == activeProfile { flushWorkingSet(to: source) }
        let d = UserDefaults.standard
        // Keep invalid values visible to switchProfile's validation instead of turning them into empty lists.
        d.set(d.object(forKey: profileConfigsKey(source)), forKey: profileConfigsKey(name))
        d.set(d.object(forKey: profileRulesKey(source)) ?? [], forKey: profileRulesKey(name))
        d.set(d.object(forKey: profileLoggingKey(source)) as? Bool ?? true, forKey: profileLoggingKey(name))
        d.set(d.object(forKey: profileCloseKey(source)) as? Bool ?? false, forKey: profileCloseKey(name))
        d.set(d.object(forKey: profileStartupKey(source)) as? Bool ?? false, forKey: profileStartupKey(name))
        d.set(d.object(forKey: profileDNSKey(source)) as? Bool ?? true, forKey: profileDNSKey(name))
        if let id = d.string(forKey: profileDefaultProxyKey(source)) {
            d.set(id, forKey: profileDefaultProxyKey(name))
        } else {
            d.removeObject(forKey: profileDefaultProxyKey(name))
        }
        d.set(d.data(forKey: profileLogFiltersKey(source)), forKey: profileLogFiltersKey(name))
        d.set(d.object(forKey: profileAutoClearKey(source)) as? Bool ?? true, forKey: profileAutoClearKey(name))
        try await activateNewProfile(name)
    }

    func renameProfile(_ old: String, to rawNew: String) {
        let new = rawNew.trimmingCharacters(in: .whitespaces)
        guard !new.isEmpty, profiles.contains(old), !profiles.contains(new) else { return }
        let d = UserDefaults.standard
        // make sure the active profile's snapshot is current before moving it
        if old == activeProfile { flushWorkingSet(to: old) }
        d.set(d.data(forKey: profileConfigsKey(old)), forKey: profileConfigsKey(new))
        d.set(d.array(forKey: profileRulesKey(old)), forKey: profileRulesKey(new))
        d.set(d.object(forKey: profileLoggingKey(old)), forKey: profileLoggingKey(new))
        d.set(d.object(forKey: profileCloseKey(old)), forKey: profileCloseKey(new))
        d.set(d.object(forKey: profileStartupKey(old)), forKey: profileStartupKey(new))
        d.set(d.object(forKey: profileDNSKey(old)), forKey: profileDNSKey(new))
        d.set(d.object(forKey: profileDefaultProxyKey(old)), forKey: profileDefaultProxyKey(new))
        d.set(d.object(forKey: profileLogFiltersKey(old)), forKey: profileLogFiltersKey(new))
        d.set(d.object(forKey: profileAutoClearKey(old)), forKey: profileAutoClearKey(new))
        d.removeObject(forKey: profileLogFiltersKey(old))
        d.removeObject(forKey: profileAutoClearKey(old))
        d.removeObject(forKey: profileConfigsKey(old))
        d.removeObject(forKey: profileRulesKey(old))
        d.removeObject(forKey: profileLoggingKey(old))
        d.removeObject(forKey: profileCloseKey(old))
        d.removeObject(forKey: profileStartupKey(old))
        d.removeObject(forKey: profileDNSKey(old))
        d.removeObject(forKey: profileDefaultProxyKey(old))
        if let i = profiles.firstIndex(of: old) { profiles[i] = new }
        d.set(profiles, forKey: "profiles")
        if activeProfile == old {
            activeProfile = new
            d.set(new, forKey: "activeProfile")
        }
    }

    func deleteProfile(_ name: String) async throws {
        guard profiles.count > 1, profiles.contains(name) else { return }
        // can't delete the one we're on, move to another first
        if name == activeProfile, let other = profiles.first(where: { $0 != name }) {
            try await switchProfile(to: other)
        }
        removeProfileData(name)
    }

    private func removeProfileData(_ name: String) {
        let d = UserDefaults.standard
        d.removeObject(forKey: profileConfigsKey(name))
        d.removeObject(forKey: profileRulesKey(name))
        d.removeObject(forKey: profileLoggingKey(name))
        d.removeObject(forKey: profileCloseKey(name))
        d.removeObject(forKey: profileStartupKey(name))
        d.removeObject(forKey: profileDNSKey(name))
        d.removeObject(forKey: profileDefaultProxyKey(name))
        d.removeObject(forKey: profileLogFiltersKey(name))
        d.removeObject(forKey: profileAutoClearKey(name))
        profiles.removeAll { $0 == name }
        d.set(profiles, forKey: "profiles")
    }

    // create a new profile from a portable JSON (Unified Schema v1 or legacy macOS layout) and switch to it.
    // Validates format, proxies, chains, rules, and filters BEFORE writing anything to UserDefaults.
    @discardableResult
    func importProfile(from data: Data) async throws -> Bool {
        let parsed: CLIProfile
        do {
            parsed = try CLIProfileLoader.parse(json: data)
        } catch let err as CLIProfileError {
            throw NSError(domain: "ProxyVane.Import", code: 1, userInfo: [NSLocalizedDescriptionKey: err.message])
        }
        let problems = CLIProfileLoader.errors(for: parsed)
        if !problems.isEmpty {
            throw NSError(domain: "ProxyVane.Import", code: 2, userInfo: [NSLocalizedDescriptionKey: problems.joined(separator: "; ")])
        }

        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let configs = parsed.proxies.map { p in
            ProxyConfig(
                id: p.id,
                name: p.name,
                type: p.type,
                host: p.host,
                port: p.port,
                username: p.username,
                password: p.password,
                sendDomain: p.sendDomain,
                chain: p.chain
            )
        }
        let configsData = try JSONEncoder().encode(configs)

        let filters: [LogFilter]
        if let rawFilters = obj["logFilters"], !(rawFilters is NSNull) {
            guard let arr = rawFilters as? [[String: Any]] else {
                throw NSError(domain: "ProxyVane.Import", code: 3, userInfo: [NSLocalizedDescriptionKey: "The 'logFilters' field must be an array of filter objects."])
            }
            filters = try LogFilter.decodeStrict(from: arr)
        } else {
            filters = []
        }
        let filtersData = try JSONEncoder().encode(filters)

        var base = parsed.name.trimmingCharacters(in: .whitespaces)
        if base.isEmpty { base = "Imported" }
        let name = uniqueProfileName(base)

        let d = UserDefaults.standard
        let trafficLogging = (obj["trafficLogging"] as? Bool) ?? (obj["trafficLoggingEnabled"] as? Bool) ?? true
        let autoClear = (obj["autoClearLogs"] as? Bool) ?? (obj["logAutoClear"] as? Bool) ?? true
        d.set(configsData, forKey: profileConfigsKey(name))
        d.set(parsed.rules, forKey: profileRulesKey(name))
        d.set(trafficLogging, forKey: profileLoggingKey(name))
        d.set(obj["closeToMenuBar"] as? Bool ?? false, forKey: profileCloseKey(name))
        d.set(obj["runAtStartup"] as? Bool ?? false, forKey: profileStartupKey(name))
        d.set(parsed.dnsEnabled, forKey: profileDNSKey(name))
        if let id = parsed.defaultProxyId, !id.isEmpty {
            d.set(id, forKey: profileDefaultProxyKey(name))
        } else {
            d.removeObject(forKey: profileDefaultProxyKey(name))
        }
        d.set(filtersData, forKey: profileLogFiltersKey(name))
        d.set(autoClear, forKey: profileAutoClearKey(name))

        do {
            try await activateNewProfile(name)
            return true
        } catch {
            removeProfileData(name)
            throw error
        }
    }

    private func uniqueProfileName(_ base: String) -> String {
        if !profiles.contains(base) { return base }
        var i = 2
        while profiles.contains("\(base) (\(i))") { i += 1 }
        return "\(base) (\(i))"
    }

    // MARK: - Default proxy

    private func loadDefaultProxySetting() {
        defaultProxyId = UserDefaults.standard.string(forKey: "defaultProxyId")
    }

    // the proxy rules set to "Default" use right now, nil when there is no proxy
    var effectiveDefaultProxy: ProxyConfig? {
        guard let id = DefaultProxy.effectiveId(defaultId: defaultProxyId, proxyIds: proxyConfigs.map { $0.id }) else { return nil }
        return proxyConfigs.first { $0.id == id }
    }

    func setDefaultProxy(_ id: String) async throws {
        try await replaceProxyConfigs(proxyConfigs, defaultId: id, expectedRevision: routing.revision)
    }

    func replaceProxyConfigs(_ configs: [ProxyConfig], defaultId: String?, expectedRevision: Int) async throws {
        let data = try JSONEncoder().encode(configs)
        let id = defaultId ?? configs.first?.id
        try await applyRouting(rules: savedRules, configs: configs, defaultId: id,
                               paused: isPaused, expectedRevision: expectedRevision) {
            proxyConfigs = configs
            defaultProxyId = id
            pruneProxyHealth(matching: configs)
            UserDefaults.standard.set(data, forKey: "proxyConfigs")
            UserDefaults.standard.set(id, forKey: "defaultProxyId")
        }
    }

    private func installAndStartProxy() {
        // Stop any existing tunnel first so macOS replaces the running extension
        // binary with the newly installed one instead of reusing the old cached process.
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            
            if let existing = managers?.first,
               let session = existing.connection as? NETunnelProviderSession,
               session.status != .disconnected && session.status != .invalid {
                session.stopTunnel()
                // Brief pause to let the old extension fully terminate
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                    self.submitExtensionActivationRequest()
                }
            } else {
                self.submitExtensionActivationRequest()
            }
        }
    }
    
    private func submitExtensionActivationRequest() {
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: extensionIdentifier,
            queue: .main
        )
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }
    
    func startProxy() {
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            
            if let error = error {
                self.addLog("ERROR", "Failed to load managers: \(error.localizedDescription)")
                return
            }
            
            let manager = managers?.first ?? NETransparentProxyManager()
            manager.localizedDescription = "ProxyVane Transparent Proxy"
            manager.isEnabled = true
            
            let providerProtocol = NETunnelProviderProtocol()
            providerProtocol.providerBundleIdentifier = self.extensionIdentifier
            providerProtocol.serverAddress = "ProxyVane"
            manager.protocolConfiguration = providerProtocol
            
            manager.saveToPreferences { saveError in
                if let saveError = saveError {
                    self.addLog("ERROR", "Failed to save preferences: \(saveError.localizedDescription)")
                    return
                }
                
                self.addLog("INFO", "Configuration saved")
                self.reloadAndStartTunnel(manager: manager)
            }
        }
    }

    // makes the system DNS proxy entry match the profile's Enable DNS setting. on: the extension sees
    // the dns answers and can build the ip -> name map used by host name rules and "send hostname".
    // off: the entry is switched off so macOS sends dns the normal way and another tool can use the
    // one dns proxy slot macOS has. only our own entry is ever changed.
    func applyDNSProxy() {
        guard extensionReady else { return }
        let enable = isDNSEnabled
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [weak self] loadError in
            guard let self = self else { return }
            let ours = manager.providerProtocol?.providerBundleIdentifier == self.extensionIdentifier
            if enable {
                if loadError == nil, ours, manager.isEnabled {
                    DispatchQueue.main.async { self.addLog("INFO", "DNS proxy enabled") }
                    return
                }
                let proto = NEDNSProxyProviderProtocol()
                proto.providerBundleIdentifier = self.extensionIdentifier
                manager.providerProtocol = proto
                manager.localizedDescription = "ProxyVane DNS"
                manager.isEnabled = true
                manager.saveToPreferences { error in
                    DispatchQueue.main.async {
                        if let error = error {
                            self.addLog("ERROR", "DNS proxy setup failed: \(error.localizedDescription)")
                        } else {
                            self.addLog("INFO", "DNS proxy enabled")
                        }
                    }
                }
            } else {
                let note = "DNS proxy is off (Enable DNS in the Proxy menu). Host name rules and send hostname do not work."
                guard loadError == nil, ours, manager.isEnabled else {
                    DispatchQueue.main.async { self.addLog("INFO", note) }
                    return
                }
                manager.isEnabled = false
                manager.saveToPreferences { error in
                    DispatchQueue.main.async {
                        if let error = error {
                            self.addLog("ERROR", "Could not switch the DNS proxy off: \(error.localizedDescription)")
                        } else {
                            self.addLog("INFO", note)
                        }
                    }
                }
            }
        }
    }

    private func reloadAndStartTunnel(manager: NETransparentProxyManager) {
        manager.loadFromPreferences { [weak self] loadError in
            guard let self = self else { return }

            if let loadError = loadError {
                self.addLog("ERROR", "Failed to reload preferences: \(loadError.localizedDescription)")
                return
            }

            guard let session = manager.connection as? NETunnelProviderSession else { return }

            // register before startTunnel so we can't miss a fast .connected transition
            // remove the observer the moment it fires in oneshot to avoid configuring twice
            var observer: NSObjectProtocol?
            observer = NotificationCenter.default.addObserver(
                forName: .NEVPNStatusDidChange,
                object: session,
                queue: .main
            ) { [weak self] _ in
                guard let self = self, session.status == .connected else { return }
                if let obs = observer { NotificationCenter.default.removeObserver(obs) }
                observer = nil

                self.setupLogPolling(session: session)
                self.runRoutingAction { try await self.syncRouting() }
            }

            do {
                DispatchQueue.main.async { self.watchTunnelStart(session: session) }
                try session.startTunnel()
                DispatchQueue.main.async {
                    self.isProxyActive = true
                    self.addLog("INFO", "Proxy tunnel started")
                }
            } catch {
                if let obs = observer { NotificationCenter.default.removeObserver(obs) }
                observer = nil
                DispatchQueue.main.async { self.tunnelStartPending = false }
                self.addLog("ERROR", "Failed to start tunnel: \(error.localizedDescription)")
            }
        }
    }

    // a start that macOS stops again at once, or that never finishes, is reported with the reason macOS
    // recorded. the first time, the saved network configuration is removed and created again, a bad one
    // is the usual cause. the second time the user gets the steps to do by hand.
    private func watchTunnelStart(session: NETunnelProviderSession) {
        tunnelStartPending = true
        tunnelWatchdog?.cancel()
        if let old = tunnelFailureObserver { NotificationCenter.default.removeObserver(old) }
        var sawConnecting = false
        tunnelFailureObserver = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: session, queue: .main) { [weak self] _ in
            guard let self = self, self.tunnelStartPending else { return }
            switch session.status {
            case .connecting:
                sawConnecting = true
            case .connected:
                self.tunnelStartPending = false
                self.tunnelWatchdog?.cancel()
            case .disconnected, .invalid:
                if sawConnecting { self.tunnelStartFailed(session: session, why: "The tunnel stopped before it was ready") }
            default:
                break
            }
        }
        let watchdog = DispatchWorkItem { [weak self] in
            guard let self = self, self.tunnelStartPending, session.status != .connected else { return }
            self.tunnelStartFailed(session: session, why: "The tunnel did not start in 30 seconds")
        }
        tunnelWatchdog = watchdog
        DispatchQueue.main.asyncAfter(deadline: .now() + 30, execute: watchdog)
    }

    private func tunnelStartFailed(session: NETunnelProviderSession, why: String) {
        guard tunnelStartPending else { return }
        tunnelStartPending = false
        tunnelWatchdog?.cancel()
        isProxyActive = false
        TunnelRepair.lastDisconnectReason(session) { [weak self] reason in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.addLog("ERROR", "\(why). macOS says: \(reason)")
                if self.tunnelRepairTried {
                    self.addLog("ERROR", "Remove the ProxyVane entries in System Settings, Network, restart the Mac and open ProxyVane again. If it still fails, report it with the output of: systemextensionsctl list")
                    return
                }
                self.tunnelRepairTried = true
                self.addLog("INFO", "Removing the saved network configuration and creating a new one. macOS may ask you to allow it again")
                TunnelRepair.removeSavedConfigurations(extensionIdentifier: self.extensionIdentifier) { summary in
                    DispatchQueue.main.async {
                        self.addLog("INFO", summary)
                        self.startProxy()
                        self.applyDNSProxy()
                    }
                }
            }
        }
    }
    
    func stopProxy() {
        guard let session = tunnelSession else {
            isProxyActive = false
            logTimer?.invalidate()
            logTimer = nil
            return
        }
        
        clearExtensionMemory(session: session) { [weak self] in
            guard let self = self else { return }
            
            NETransparentProxyManager.loadAllFromPreferences { managers, error in
                if let manager = managers?.first {
                    (manager.connection as? NETunnelProviderSession)?.stopTunnel()
                    self.isProxyActive = false
                    self.logTimer?.invalidate()
                    self.logTimer = nil
                    self.tunnelSession = nil
                    self.addLog("INFO", "Proxy stopped and extension memory cleared")
                }
            }
        }
    }
    
    private func clearExtensionMemory(session: NETunnelProviderSession, completion: @escaping () -> Void) {
        // clearing rules fixes #51 where rules stayed active after the app closed
        RuleManager.clearRules(session: session) { success, message in
            let clearConfigMessage: [String: Any] = [
                "action": "clearConfig"
            ]
            
            guard let data = try? JSONSerialization.data(withJSONObject: clearConfigMessage) else {
                completion()
                return
            }
            
            try? session.sendProviderMessage(data) { _ in
                completion()
            }
        }
    }
    
    private func setupLogPolling(session: NETunnelProviderSession) {
        tunnelSession = session
        sendTrafficLoggingToExtension(isTrafficLoggingEnabled)
        updatePollingState()
    }
    
    private func startLogPollingTimer() {
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            // already running, don't reset the cadence
            guard self.logTimer == nil else { return }
            self.logTimer = Timer.scheduledTimer(
                withTimeInterval: self.logPollingInterval,
                repeats: true
            ) { [weak self] _ in
                self?.pollLogs()
            }
        }
    }
    
    private func pollLogs() {
        guard let session = tunnelSession else { return }
        
        let message = ["action": "getLogs"]
        guard let data = try? JSONSerialization.data(withJSONObject: message) else { return }
        
        try? session.sendProviderMessage(data) { [weak self] response in
            guard let self = self,
                  let responseData = response,
                  let logs = try? JSONSerialization.jsonObject(with: responseData) as? [[String: String]],
                  !logs.isEmpty else {
                return
            }

            // build the batch first, then touch the published arrays once each
            // so a busy second is one ui update instead of a hundred
            DispatchQueue.main.async {
                var newConnections: [ConnectionLog] = []
                var newActivity: [ActivityLog] = []
                for log in logs {
                    if log["type"] == "connection" {
                        if let c = self.makeConnectionLog(log) { newConnections.append(c) }
                    } else {
                        if let a = self.makeActivityLog(log) { newActivity.append(a) }
                    }
                }
                self.appendConnections(newConnections)
                self.appendActivity(newActivity)
            }
        }
    }

    private func appendConnections(_ items: [ConnectionLog]) {
        guard !items.isEmpty else { return }
        connections.append(contentsOf: items)
        let cap = isLogAutoClear ? maxLogEntries : maxKeptConnections
        if connections.count > cap {
            connections.removeFirst(connections.count - cap * 4 / 5)
        }
        onConnectionsAppended?(items)
    }

    private func appendActivity(_ items: [ActivityLog]) {
        guard !items.isEmpty else { return }
        activityLogs.append(contentsOf: items)
        if activityLogs.count > maxLogEntries {
            activityLogs.removeFirst(activityLogs.count - trimToEntries)
        }
        onActivityAppended?(items)
    }

    private func makeConnectionLog(_ log: [String: String]) -> ConnectionLog? {
        guard isTrafficLoggingEnabled else { return nil }

        guard let proto = log["protocol"],
              let process = log["process"],
              let dest = log["destination"],
              let port = log["port"],
              let proxy = log["proxy"] else {
            return nil
        }
        guard LogFilter.passes(logFilters, proto: proto, process: process, destination: dest, port: port, proxy: proxy) else { return nil }

        connectionIdCounter &+= 1
        return ConnectionLog(
            id: connectionIdCounter,
            timestamp: getCurrentTimestamp(),
            connectionProtocol: proto,
            process: process,
            destination: dest,
            port: port,
            proxy: proxy
        )
    }

    private func makeActivityLog(_ log: [String: String]) -> ActivityLog? {
        guard let timestamp = log["timestamp"],
              let level = log["level"],
              let message = log["message"] else {
            return nil
        }

        activityIdCounter &+= 1
        return ActivityLog(
            id: activityIdCounter,
            timestamp: timestamp,
            level: level,
            message: message
        )
    }

    func clearConnections() {
        connections.removeAll()
    }
    
    func clearActivityLogs() {
        activityLogs.removeAll()
    }
    
    private func addLog(_ level: String, _ message: String) {
        activityIdCounter &+= 1
        let log = ActivityLog(
            id: activityIdCounter,
            timestamp: getCurrentTimestamp(),
            level: level,
            message: message
        )
        appendActivity([log])
    }
    
    private func getCurrentTimestamp() -> String {
        return timestampFormatter.string(from: Date())
    }
    
    deinit {
        NotificationCenter.default.removeObserver(self)
        logTimer?.invalidate()
        stopProxy()
    }
}

extension ProxyVaneViewModel: OSSystemExtensionRequestDelegate {
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        DispatchQueue.main.async {
            self.addLog("INFO", "Extension installed successfully")
            self.extensionReady = true
            self.startProxy()
            self.applyDNSProxy()
        }
    }
    
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        DispatchQueue.main.async {
            self.addLog("ERROR", "Extension failed: \(error.localizedDescription)")
        }
    }
    
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        DispatchQueue.main.async {
            self.addLog("INFO", "Extension needs user approval in System Settings")
        }
    }
    
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties, withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        print("Replacing existing extension")
        return .replace
    }
}

extension ProxyVaneViewModel.ProxyConfig: ProxyEntry {}
