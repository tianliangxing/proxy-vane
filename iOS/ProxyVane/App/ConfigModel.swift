import Foundation

/// The config the screens edit. Every change is saved and sent to a running tunnel.
@MainActor
final class ConfigModel: ObservableObject {
    @Published private(set) var config = AppConfig(defaultAction: .block)
    @Published private(set) var loadFailed = false
    @Published var saveFailed = false

    private let tunnel: TunnelManager

    init(tunnel: TunnelManager) {
        self.tunnel = tunnel
        reload()
    }

    func reload() {
        let defaults = UserDefaults.standard
        do {
            config = try ConfigStore.shared.load(initialize: !defaults.bool(forKey: "hasStoredConfig"))
            defaults.set(true, forKey: "hasStoredConfig")
            loadFailed = false
        } catch {
            loadFailed = true
        }
    }

    // MARK: rules

    func save(_ rule: ProxyRule) -> Bool {
        update { Self.upsert(rule, in: &$0.rules) }
    }

    func deleteRules(at offsets: IndexSet) {
        update { $0.rules.remove(atOffsets: offsets) }
    }

    func moveRules(from source: IndexSet, to destination: Int) {
        update { $0.rules.move(fromOffsets: source, toOffset: destination) }
    }

    func setDefaultAction(_ action: RuleAction) {
        update { $0.defaultAction = action }
    }

    func setProxyFallbackPolicy(_ policy: ProxyFallbackPolicy) {
        update { $0.proxyFallbackPolicy = policy }
    }

    // MARK: proxies

    func save(_ proxy: ProxyConfig) -> Bool {
        update { Self.upsert(proxy, in: &$0.proxies) }
    }

    func deleteProxies(at offsets: IndexSet) {
        update { $0.removeProxies(at: offsets) }
    }

    func moveProxies(from source: IndexSet, to destination: Int) {
        update { $0.proxies.move(fromOffsets: source, toOffset: destination) }
    }

    func proxyName(for id: UUID?) -> String {
        let proxy = id == nil ? config.proxies.first : config.proxies.first { $0.id == id }
        return proxy?.displayName ?? "no proxy"
    }

    // MARK: saving

    @discardableResult
    private func update(_ change: (inout AppConfig) -> Void) -> Bool {
        guard !loadFailed else { return false }
        var candidate = config
        change(&candidate)
        do {
            try ConfigStore.shared.save(candidate)
        } catch {
            saveFailed = true
            return false
        }
        config = candidate
        saveFailed = false
        tunnel.configDidChange()
        return true
    }

    private static func upsert<T: Identifiable>(_ item: T, in items: inout [T]) {
        if let index = items.firstIndex(where: { $0.id == item.id }) {
            items[index] = item
        } else {
            items.append(item)
        }
    }
}
