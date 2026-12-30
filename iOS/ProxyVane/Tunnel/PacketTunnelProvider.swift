import Network
import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum LifecycleState {
        case stopped
        case starting
        case running
        case stopping
        case failed
    }

    private let server = LocalSocks5Server()
    private let log = TunnelLogger(category: "tunnel")
    // Single serial owner for all tunnel lifecycle state transitions, session epochs, and runtime handles.
    private let lifecycleQueue = DispatchQueue(label: "io.github.shuangxingtian.proxyvane.tunnel.lifecycle")
    private let pathQueue = DispatchQueue(label: "io.github.shuangxingtian.proxyvane.pathmonitor")
    private var lifecycleState: LifecycleState = .stopped
    private var sessionId: UInt64 = 0
    private var pathMonitor: NWPathMonitor?
    private var hasInitialPath = false
    private var lastPathKey: String?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        lifecycleQueue.async { [weak self] in
            guard let self else {
                completionHandler(TunnelError.stoppedDuringStartup)
                return
            }
            if self.lifecycleState != .stopped {
                self.cleanupRuntimeLocked()
            }
            self.sessionId &+= 1
            let currentSession = self.sessionId
            self.lifecycleState = .starting

            // the physical network's DNS servers are only visible before the tunnel changes the resolver
            self.server.updateDnsUpstreams(SystemResolvers.current())
            self.log.info("starting")
            do { try self.reloadConfig() } catch {
                self.lifecycleState = .failed
                completionHandler(error)
                return
            }
            DNSMapStore.shared.clear()

            self.setTunnelNetworkSettings(Self.networkSettings()) { [weak self] error in
                guard let self else {
                    completionHandler(TunnelError.stoppedDuringStartup)
                    return
                }
                self.lifecycleQueue.async { [weak self] in
                    guard let self else {
                        completionHandler(TunnelError.stoppedDuringStartup)
                        return
                    }
                    guard self.sessionId == currentSession && self.lifecycleState == .starting else {
                        completionHandler(TunnelError.stoppedDuringStartup)
                        return
                    }
                    if let error {
                        self.log.error("network settings failed: \(error.localizedDescription)")
                        self.lifecycleState = .failed
                        completionHandler(error)
                        return
                    }
                    self.startStackLocked(session: currentSession, completionHandler: completionHandler)
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lifecycleQueue.async { [weak self] in
            guard let self else {
                completionHandler()
                return
            }
            self.log.info("stopping: \(String(describing: reason))")
            self.lifecycleState = .stopping
            self.sessionId &+= 1
            self.cleanupRuntimeLocked()
            self.lifecycleState = .stopped
            completionHandler()
        }
    }

    private func stopPathMonitorLocked() {
        pathMonitor?.cancel()
        pathMonitor = nil
        pathQueue.async {
            self.hasInitialPath = false
            self.lastPathKey = nil
        }
    }

    private func cleanupRuntimeLocked() {
        stopPathMonitorLocked()
        HevTunnel.stop()
        server.stop()
        DNSMapStore.shared.clear()
    }

    private func handleUnexpectedHevExit(code: Int32, session: UInt64) {
        lifecycleQueue.async { [weak self] in
            guard let self else { return }
            guard self.sessionId == session && (self.lifecycleState == .starting || self.lifecycleState == .running) else {
                return
            }
            self.lifecycleState = .failed
            self.sessionId &+= 1
            self.log.error("hev exited unexpectedly with code \(code); cancelling tunnel")
            self.stopPathMonitorLocked()
            self.server.stop()
            DNSMapStore.shared.clear()
            self.cancelTunnelWithError(TunnelError.packetStackExited(code))
        }
    }

    private func startPathMonitorLocked(session: UInt64) {
        stopPathMonitorLocked()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, path.status == .satisfied else { return }
            let ifaces = path.availableInterfaces.map(\.name).sorted().joined(separator: ",")
            let key = "\(ifaces)|\(path.isExpensive)|\(path.isConstrained)"
            // Skip the initial satisfied callback so startup does not overwrite pre-tunnel physical DNS
            // with the tunnel's own resolver settings.
            if !self.hasInitialPath {
                self.hasInitialPath = true
                self.lastPathKey = key
                return
            }
            guard key != self.lastPathKey else { return }
            self.lastPathKey = key
            let servers = SystemResolvers.current()
            self.lifecycleQueue.async {
                guard self.sessionId == session && (self.lifecycleState == .starting || self.lifecycleState == .running) else {
                    return
                }
                self.server.onNetworkChanged(dnsServers: servers)
            }
        }
        monitor.start(queue: pathQueue)
        pathMonitor = monitor
    }

    /// The app sends a message after it saves new rules.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        do {
            try reloadConfig()
            completionHandler?(Data([1]))
        } catch {
            log.error("Configuration reload failed. Keeping previous routes.")
            completionHandler?(Data([0]))
        }
    }

    private func reloadConfig() throws {
        let config = try ConfigStore.shared.load()
        server.update(config)
    }

    private func startStackLocked(session: UInt64, completionHandler: @escaping (Error?) -> Void) {
        guard let tunFd = HevTunnel.tunnelFileDescriptor() else {
            log.error("no utun file descriptor found")
            lifecycleState = .failed
            completionHandler(TunnelError.noTunnelDevice)
            return
        }
        startPathMonitorLocked(session: session)
        server.start { [weak self] result in
            guard let self else {
                completionHandler(TunnelError.stoppedDuringStartup)
                return
            }
            self.lifecycleQueue.async { [weak self] in
                guard let self else {
                    completionHandler(TunnelError.stoppedDuringStartup)
                    return
                }
                let stillActive = (self.sessionId == session && self.lifecycleState == .starting)
                switch result {
                case .success(let port):
                    guard stillActive else {
                        // Only tear down the router if no newer session has taken ownership.
                        if self.lifecycleState != .starting && self.lifecycleState != .running {
                            self.stopPathMonitorLocked()
                            self.server.stop()
                        }
                        completionHandler(TunnelError.stoppedDuringStartup)
                        return
                    }
                    self.lifecycleState = .running
                    HevTunnel.start(tunFd: tunFd, socksPort: port, mtu: TunnelNetwork.mtu) { [weak weakSelf = self] code in
                        weakSelf?.handleUnexpectedHevExit(code: code, session: session)
                    }
                    completionHandler(nil)
                case .failure(let error):
                    guard stillActive else {
                        completionHandler(TunnelError.stoppedDuringStartup)
                        return
                    }
                    self.log.error("router failed to start: \(error.localizedDescription)")
                    self.stopPathMonitorLocked()
                    self.lifecycleState = .failed
                    completionHandler(error)
                }
            }
        }
    }

    private static func networkSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        let ipv4 = NEIPv4Settings(addresses: [TunnelNetwork.address], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(addresses: [TunnelNetwork.addressV6], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6

        let dns = NEDNSSettings(servers: [TunnelNetwork.dnsServer])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        settings.mtu = NSNumber(value: TunnelNetwork.mtu)
        return settings
    }
}

private enum TunnelError: LocalizedError {
    case noTunnelDevice
    case stoppedDuringStartup
    case packetStackExited(Int32)

    var errorDescription: String? {
        switch self {
        case .noTunnelDevice:
            return "The tunnel interface could not be found."
        case .stoppedDuringStartup:
            return "The tunnel was stopped while starting."
        case .packetStackExited(let code):
            return "The packet tunnel stack exited unexpectedly (code \(code))."
        }
    }
}
