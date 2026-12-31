import Foundation
import WebKit
import AppKit
import UniformTypeIdentifiers
import NetworkExtension

@MainActor
final class WebBridgeHandler: NSObject, WKScriptMessageHandler {
    private let viewModel: ProxyVaneViewModel
    weak var webView: WKWebView?

    init(viewModel: ProxyVaneViewModel) {
        self.viewModel = viewModel
        super.init()
        bindViewModelEvents()
    }

    private func bindViewModelEvents() {
        viewModel.onConnectionsAppended = { [weak self] items in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                let mapped = items.map { self.mapConnection($0) }
                self.pushEvent("connections_batch", payload: mapped)
            }
        }
        viewModel.onActivityAppended = { [weak self] items in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                for item in items {
                    self.pushEvent("activity", payload: self.mapActivity(item))
                }
            }
        }
        viewModel.onExternalStateChanged = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                self.pushEvent("state_patch", payload: self.profileStateDict())
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any],
              let id = body["id"] as? Int,
              let method = body["method"] as? String else {
            return
        }
        let params = body["params"] as? [String: Any] ?? [:]

        Task { @MainActor [weak self] in
            guard let self = self else { return }
            do {
                let result = try await self.handle(method: method, params: params)
                self.sendResponse(id: id, result: result, error: nil)
            } catch {
                self.sendResponse(id: id, result: nil, error: error.localizedDescription)
            }
        }
    }

    private func revision(_ params: [String: Any]) throws -> Int {
        guard let value = params["expectedRevision"] as? Int else { throw saveError("Missing routing revision") }
        return value
    }

    private func engineStateDict() -> [String: Any] {
        let status: String
        let connected: Bool
        let error: String?
        if let session = viewModel.tunnelSession {
            switch session.status {
            case .connected:
                connected = true
                error = viewModel.routingError
                status = error != nil ? "failed" : (viewModel.routing.pending ? "starting" : (viewModel.isPaused ? "stopped" : "running"))
            case .connecting, .reasserting:
                connected = true
                status = "starting"
                error = nil
            case .disconnecting:
                connected = false
                status = "stopped"
                error = nil
            case .disconnected, .invalid:
                connected = false
                status = "disconnected"
                error = "Network extension is disconnected"
            @unknown default:
                connected = false
                status = "disconnected"
                error = "Unknown network extension status"
            }
        } else {
            connected = false
            status = viewModel.isProxyActive ? "starting" : "disconnected"
            error = viewModel.isProxyActive ? nil : "Network extension session is not connected"
        }
        return [
            "engineStatus": status,
            "engineConnected": connected,
            "routingRevision": viewModel.routing.revision,
            "routingPending": viewModel.routing.pending,
            "engineEnabled": status == "running",
            "engineError": error ?? NSNull()
        ]
    }

    private func saveError(_ message: String) -> NSError {
        NSError(domain: "ProxyVane.Routing", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private func checkProfileOrigin(_ params: [String: Any]) throws {
        if let expected = params["expectedProfile"] as? String, expected != viewModel.activeProfile {
            throw saveError("Active profile changed from '\(expected)' to '\(viewModel.activeProfile)'. Reopen the current profile before editing.")
        }
    }

    private func checkProfileRevision(_ params: [String: Any]) throws {
        if let expRev = params["expectedRevision"] as? Int, expRev != viewModel.routing.revision {
            throw saveError("Configuration changed. Reopen the current profile before editing.")
        }
    }

    private func handle(method: String, params: [String: Any]) async throws -> Any {
        if viewModel.routing.busy && ["save_rules", "save_proxies", "switch_profile", "rename_profile", "create_profile",
                             "import_profile", "delete_profile", "set_engine_enabled"].contains(method) {
            throw saveError("Another routing update is in progress")
        }
        switch method {
        case "get_initial_state":
            return initialStateDict()

        case "refresh_engine_status":
            if params["reconnect"] as? Bool == true, viewModel.tunnelSession?.status == .connected {
                try await viewModel.syncRouting()
            }
            return profileStateDict()

        case "set_engine_enabled":
            let enabled = params["enabled"] as? Bool ?? true
            try await viewModel.setPaused(!enabled)
            return engineStateDict()

        case "update_setting":
            guard let key = params["key"] as? String else {
                throw saveError("Setting key must be a string")
            }
            return try applySetting(key: key, value: params["value"], params: params)

        case "switch_profile":
            guard let name = params["name"] as? String, !name.isEmpty else {
                throw saveError("Profile name cannot be empty")
            }
            guard viewModel.profiles.contains(name) else {
                throw saveError("Profile '\(name)' does not exist")
            }
            try await viewModel.switchProfile(to: name)
            return profileStateDict()

        case "create_profile":
            guard let name = params["name"] as? String, !name.trimmingCharacters(in: .whitespaces).isEmpty else {
                throw saveError("Profile name cannot be empty")
            }
            let trimmed = name.trimmingCharacters(in: .whitespaces)
            guard !viewModel.profiles.contains(trimmed) else {
                throw saveError("Profile '\(trimmed)' already exists")
            }
            if let dupFrom = params["duplicateFrom"] as? String, !dupFrom.isEmpty {
                try await viewModel.duplicateProfile(from: dupFrom, to: trimmed)
            } else {
                try await viewModel.createProfile(trimmed)
            }
            return profileStateDict()

        case "rename_profile":
            guard let oldName = params["oldName"] as? String,
                  let newName = params["newName"] as? String,
                  !newName.trimmingCharacters(in: .whitespaces).isEmpty else {
                throw saveError("Invalid profile rename parameters")
            }
            viewModel.renameProfile(oldName, to: newName)
            return ["activeProfile": viewModel.activeProfile, "profiles": viewModel.profiles]

        case "delete_profile":
            guard let name = params["name"] as? String, viewModel.profiles.contains(name) else {
                throw saveError("Profile does not exist")
            }
            guard viewModel.profiles.count > 1 else {
                throw saveError("Cannot delete the last remaining profile")
            }
            try await viewModel.deleteProfile(name)
            return profileStateDict()

        case "import_profile":
            guard let jsonString = params["jsonString"] as? String,
                  let data = jsonString.data(using: .utf8),
                  try await viewModel.importProfile(from: data) else {
                throw saveError("Invalid profile JSON")
            }
            return profileStateDict()

        case "save_rules":
            try checkProfileOrigin(params)
            guard let raw = params["rules"] as? [[String: Any]],
                  raw.allSatisfy({ $0["action"] is String && $0["protocol"] is String }) else {
                throw saveError("Invalid rule list")
            }
            let rules = raw.map { mapRuleFromWeb($0).toDict() }
            try await viewModel.saveRules(rules, expectedRevision: revision(params))
            return engineStateDict()

        case "save_proxies":
            try checkProfileOrigin(params)
            guard let raw = params["proxies"] as? [[String: Any]] else { throw saveError("Invalid proxy list") }
            let configs = try raw.map { item -> ProxyVaneViewModel.ProxyConfig in
                guard let proxy = mapProxyFromWeb(item) else { throw saveError("Invalid proxy entry") }
                return proxy
            }
            try await viewModel.replaceProxyConfigs(configs, defaultId: params["defaultProxyId"] as? String,
                                                    expectedRevision: revision(params))
            return engineStateDict()

        case "save_log_filters":
            try checkProfileOrigin(params)
            try checkProfileRevision(params)
            guard let rawFilters = params["filters"] as? [[String: Any]] else {
                throw saveError("Invalid log filter list")
            }
            let filters: [LogFilter]
            do {
                filters = try LogFilter.decodeStrict(from: rawFilters)
            } catch {
                throw saveError(error.localizedDescription)
            }
            viewModel.setLogFilters(filters)
            return ["ok": true]

        case "test_proxy":
            guard let proxyDict = params["proxy"] as? [String: Any],
                  let config = mapProxyFromWeb(proxyDict) else {
                return ProxyTestResult(
                    status: "error",
                    latencyMs: nil,
                    udpSupported: false,
                    udpStatus: "failed",
                    exitIp: nil,
                    exitRegion: nil,
                    checkedAt: "",
                    steps: []
                ).toDict()
            }
            let targetHost = (params["targetHost"] as? String) ?? "www.google.com"
            let targetPort = (params["targetPort"] as? Int) ?? 80
            let checkExitIp = (params["checkExitIp"] as? Bool) ?? viewModel.exitIpCheckEnabled
            let exitIpEndpoint = (params["exitIpEndpoint"] as? String) ?? viewModel.exitIpEndpoint
            let startProfile = viewModel.activeProfile
            let startRev = viewModel.routing.revision
            let result = await ProxyTester.test(
                config: config,
                targetHost: targetHost,
                targetPort: targetPort,
                checkExitIp: checkExitIp,
                exitIpEndpoint: exitIpEndpoint
            )
            let dict = result.toDict()
            _ = viewModel.recordHealth(dict, for: config, expectedProfile: startProfile, expectedRev: startRev)
            return dict

        case "list_running_apps":
            return listRunningApps()

        case "pick_app_file":
            return pickAppFile() ?? NSNull()

        case "clear_connections":
            viewModel.clearConnections()
            return ["ok": true]

        case "clear_activity":
            viewModel.clearActivityLogs()
            return ["ok": true]

        case "check_updates":
            let service = UpdateService()
            let info = await service.checkForUpdates()
            let status: String
            if info.isUnsupported {
                status = "unsupported"
            } else if info.error != nil {
                status = "error"
            } else if info.isUpdateAvailable {
                status = "available"
            } else {
                status = "upToDate"
            }
            return [
                "status": status,
                "isUpdateAvailable": info.isUpdateAvailable,
                "latestVersion": info.latestVersion,
                "downloadUrl": (info.downloadUrl as Any?) ?? NSNull(),
                "error": (info.error as Any?) ?? NSNull()
            ] as [String: Any]

        case "set_window_theme":
            let theme = (params["theme"] as? String) ?? "light"
            let resolved = AppDelegate.applyWindowTheme(theme)
            return ["ok": true, "resolved": resolved]

        case "set_app_locale":
            let raw = (params["locale"] as? String) ?? "zh-CN"
            let normalized = raw.lowercased().hasPrefix("zh") ? "zh-CN" : "en"
            UserDefaults.standard.set(normalized, forKey: "uiLocale")
            AppDelegate.applyWindowTitle(for: normalized)
            AppDelegate.shared?.refreshPopoverContent()
            return ["ok": true, "locale": normalized]

        default:
            return ["ok": false, "error": "Unknown method: \(method)"]
        }
    }

    // MARK: - Settings

    private func requireBool(_ value: Any?, key: String) throws -> Bool {
        guard let num = value as? NSNumber, CFGetTypeID(num) == CFBooleanGetTypeID() else {
            throw saveError("Setting '\(key)' must be a boolean")
        }
        return num.boolValue
    }

    private func applySetting(key: String, value: Any?, params: [String: Any]) throws -> [String: Any] {
        switch key {
        case "dnsEnabled":
            try checkProfileOrigin(params)
            try checkProfileRevision(params)
            let enabled = try requireBool(value, key: key)
            if viewModel.isDNSEnabled != enabled { viewModel.toggleDNS() }
            return ["ok": true]
        case "trafficLogging":
            try checkProfileOrigin(params)
            try checkProfileRevision(params)
            let enabled = try requireBool(value, key: key)
            if viewModel.isTrafficLoggingEnabled != enabled { viewModel.toggleTrafficLogging() }
            return ["ok": true]
        case "autoClearLogs":
            try checkProfileOrigin(params)
            try checkProfileRevision(params)
            let enabled = try requireBool(value, key: key)
            if viewModel.isLogAutoClear != enabled { viewModel.toggleLogAutoClear() }
            return ["ok": true]
        case "exitIpCheckEnabled":
            viewModel.exitIpCheckEnabled = try requireBool(value, key: key)
            return ["ok": true]
        case "exitIpEndpoint":
            guard let endpoint = value as? String else {
                throw saveError("Setting 'exitIpEndpoint' must be a string")
            }
            viewModel.exitIpEndpoint = endpoint
            return ["ok": true]
        case "runAtStartup":
            let enabled = try requireBool(value, key: key)
            do {
                let state = try LoginItem.setEnabled(enabled)
                return [
                    "ok": true,
                    "status": state.rawValue,
                    "requiresApproval": enabled && state == .requiresApproval,
                    "runAtStartup": state == .enabled
                ]
            } catch {
                throw saveError("Failed to update Launch at Login: \(error.localizedDescription)")
            }
        case "closeToTray":
            let enabled = try requireBool(value, key: key)
            UserDefaults.standard.set(enabled, forKey: "closeToMenuBar")
            return ["ok": true]
        default:
            throw saveError("Unknown setting key '\(key)'")
        }
    }

    // MARK: - State Serialization

    private func initialStateDict() -> [String: Any] {
        var state = profileStateDict()
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
        state["version"] = version
        state["platform"] = "macOS"
        state["exitIpCheckEnabled"] = viewModel.exitIpCheckEnabled
        state["exitIpEndpoint"] = viewModel.exitIpEndpoint
        state["runAtStartup"] = LoginItem.isEnabled
        state["runAtStartupPendingApproval"] = (LoginItem.systemState == .requiresApproval)
        state["closeToTray"] = UserDefaults.standard.bool(forKey: "closeToMenuBar")
        state["connections"] = viewModel.connections.map { mapConnection($0) }
        state["activityLogs"] = viewModel.activityLogs.map { mapActivity($0) }
        return state
    }

    private func profileStateDict() -> [String: Any] {
        let ruleDicts = UserDefaults.standard.array(forKey: "proxyRules") as? [[String: Any]] ?? []
        let rules = ruleDicts.map { mapRuleToWeb(ProxyRule(dict: $0)) }
        let proxies = viewModel.proxyConfigs.map { mapProxyToWeb($0) }
        let filters = viewModel.logFilters.compactMap { f -> [String: Any]? in
            guard let data = try? JSONEncoder().encode(f) else { return nil }
            return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        }
        var dict: [String: Any] = [
            "activeProfile": viewModel.activeProfile,
            "profiles": viewModel.profiles,
            "proxies": proxies,
            "defaultProxyId": viewModel.defaultProxyId ?? NSNull(),
            "rules": rules,
            "dnsEnabled": viewModel.isDNSEnabled,
            "trafficLogging": viewModel.isTrafficLoggingEnabled,
            "autoClearLogs": viewModel.isLogAutoClear,
            "logFilters": filters
        ]
        for (k, v) in engineStateDict() {
            dict[k] = v
        }
        return dict
    }

    // MARK: - Model Mapping

    private func mapConnection(_ c: ProxyVaneViewModel.ConnectionLog) -> [String: Any] {
        let upper = c.proxy.uppercased()
        let routeKind: String
        if upper.contains("BLOCK") {
            routeKind = "block"
        } else if upper.hasPrefix("DIRECT") {
            routeKind = "direct"
        } else {
            routeKind = "proxy"
        }
        return [
            "id": c.id,
            "timestamp": c.timestamp,
            "protocol": c.connectionProtocol,
            "process": c.process,
            "destination": c.destination,
            "port": c.port,
            "routeKind": routeKind,
            "routeLabel": c.proxy,
            "matchedRuleId": NSNull(),
            "matchedRuleName": NSNull()
        ]
    }

    private func mapActivity(_ a: ProxyVaneViewModel.ActivityLog) -> [String: Any] {
        [
            "id": a.id,
            "timestamp": a.timestamp,
            "level": a.level,
            "message": a.message
        ]
    }

    private func mapRuleToWeb(_ r: ProxyRule) -> [String: Any] {
        [
            "id": r.localId,
            "name": r.name,
            "processNames": r.processNames,
            "targetHosts": r.targetHosts,
            "targetPorts": r.targetPorts,
            "protocol": r.ruleProtocol,
            "action": r.action,
            "enabled": r.enabled,
            "includeLocalhost": r.includeLocalhost
        ]
    }

    private func mapRuleFromWeb(_ d: [String: Any]) -> ProxyRule {
        ProxyRule(
            localId: (d["id"] as? String) ?? (d["localId"] as? String) ?? UUID().uuidString,
            name: d["name"] as? String ?? "",
            processNames: d["processNames"] as? String ?? "*",
            targetHosts: d["targetHosts"] as? String ?? "*",
            targetPorts: d["targetPorts"] as? String ?? "*",
            ruleProtocol: d["protocol"] as? String ?? "TCP",
            action: d["action"] as? String ?? "DIRECT",
            enabled: d["enabled"] as? Bool ?? true,
            includeLocalhost: d["includeLocalhost"] as? Bool ?? false
        )
    }

    private func mapProxyToWeb(_ p: ProxyVaneViewModel.ProxyConfig) -> [String: Any] {
        [
            "id": p.id,
            "name": p.name,
            "type": p.type,
            "host": p.host,
            "port": p.port,
            "username": p.username ?? "",
            "password": p.password ?? "",
            "sendDomain": p.sendDomain,
            "chain": p.chain ?? NSNull(),
            "health": viewModel.health(for: p) ?? NSNull()
        ]
    }

    private func mapProxyFromWeb(_ d: [String: Any]) -> ProxyVaneViewModel.ProxyConfig? {
        guard let id = d["id"] as? String,
              let type = d["type"] as? String else { return nil }
        let user = (d["username"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let pass = d["password"] as? String
        return ProxyVaneViewModel.ProxyConfig(
            id: id,
            name: (d["name"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            type: type,
            host: (d["host"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            port: (d["port"] as? Int) ?? Int(d["port"] as? String ?? "0") ?? 0,
            username: (user?.isEmpty == false) ? user : nil,
            password: (pass?.isEmpty == false) ? pass : nil,
            sendDomain: d["sendDomain"] as? Bool ?? true,
            chain: d["chain"] as? [String]
        )
    }

    // MARK: - App Discovery

    private func listRunningApps() -> [[String: Any]] {
        var seen = Set<String>()
        var result: [[String: Any]] = []
        let apps = NSWorkspace.shared.runningApplications.sorted {
            ($0.localizedName ?? "") < ($1.localizedName ?? "")
        }
        for app in apps {
            guard app.activationPolicy == .regular || app.activationPolicy == .accessory else { continue }
            guard let name = app.localizedName, !name.isEmpty else { continue }
            let proc = app.bundleIdentifier ?? name
            guard seen.insert(proc).inserted else { continue }
            result.append([
                "name": name,
                "process": proc,
                "pid": Int(app.processIdentifier)
            ])
        }
        return result
    }

    private func pickAppFile() -> [String: Any]? {
        let panel = NSOpenPanel()
        panel.title = "Choose Application"
        panel.message = "Pick an app bundle; helper programs inside it will be covered automatically."
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        let patterns = AppRulePattern.patterns(for: url)
        return [
            "name": AppRulePattern.displayName(of: url),
            "patterns": patterns,
            "process": patterns.first ?? AppRulePattern.displayName(of: url)
        ]
    }

    // MARK: - JS Messaging

    private func sendResponse(id: Int, result: Any?, error: String?) {
        var payload: [String: Any] = ["type": "response", "id": id]
        if let error = error {
            payload["error"] = error
        } else {
            payload["result"] = result ?? NSNull()
        }
        if !dispatchMessage(payload) {
            let fallback: [String: Any] = [
                "type": "response",
                "id": id,
                "error": "Native bridge failed to serialize response"
            ]
            _ = dispatchMessage(fallback)
        }
    }

    private func pushEvent(_ event: String, payload: Any) {
        _ = dispatchMessage([
            "type": "event",
            "event": event,
            "payload": payload
        ])
    }

    @discardableResult
    private func dispatchMessage(_ object: [String: Any]) -> Bool {
        guard let webView = webView,
              JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object),
              let json = String(data: data, encoding: .utf8) else {
            return false
        }
        webView.evaluateJavaScript("window.__PROXYVANE_ON_MESSAGE__ && window.__PROXYVANE_ON_MESSAGE__(\(json));") { _, evalError in
            if let evalError = evalError {
                NSLog("ProxyVane WebBridge evaluateJavaScript failed: %@", evalError.localizedDescription)
            }
        }
        return true
    }
}
