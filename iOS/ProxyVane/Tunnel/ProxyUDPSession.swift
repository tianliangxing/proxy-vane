import Foundation
import Network

/// Bounded accounting for UDP datagrams waiting for a SOCKS5 UDP ASSOCIATE handshake.
final class PendingUDPBudget {
    let maxGlobalBytes: Int
    private(set) var usedBytes = 0

    init(maxGlobalBytes: Int = 512 * 1024) {
        self.maxGlobalBytes = maxGlobalBytes
    }

    func reserve(_ bytes: Int) -> Bool {
        guard bytes >= 0, usedBytes + bytes <= maxGlobalBytes else { return false }
        usedBytes += bytes
        return true
    }

    func release(_ bytes: Int) {
        usedBytes = max(0, usedBytes - max(0, bytes))
    }
}

/// A UDP flow that leaves through a SOCKS5 proxy: a TCP control connection asks the proxy for a UDP relay,
/// then datagrams to any destination go through that relay.
final class ProxyUDPSession: UDPUpstream {
    static let maxPendingPackets = 64
    static let maxPendingBytes = 64 * 1024
    static let handshakeTimeout: TimeInterval = 10

    var lastUsed = Date()

    private let proxy: ProxyConfig
    private let queue: DispatchQueue
    private let budget: PendingUDPBudget
    private let onReply: (Socks5.Datagram) -> Void
    private let onClose: () -> Void
    private let onDrop: (String) -> Void
    private var control: NWConnection?
    private var relay: NWConnection?
    private var handshakeTimer: DispatchSourceTimer?
    private var pending: [Data] = []
    private var pendingBytes = 0
    private var closed = false

    init(proxy: ProxyConfig, queue: DispatchQueue, budget: PendingUDPBudget,
         onReply: @escaping (Socks5.Datagram) -> Void,
         onClose: @escaping () -> Void,
         onDrop: @escaping (String) -> Void = { _ in }) {
        self.proxy = proxy
        self.queue = queue
        self.budget = budget
        self.onReply = onReply
        self.onClose = onClose
        self.onDrop = onDrop
        associate()
    }

    func send(host: String, port: Int, payload: Data) {
        guard !closed, let packet = Socks5.frame(host: host, port: port, payload: payload) else { return }
        if let relay {
            relay.send(content: packet, completion: .contentProcessed { _ in })
            return
        }
        guard pending.count < Self.maxPendingPackets,
              pendingBytes + packet.count <= Self.maxPendingBytes,
              budget.reserve(packet.count) else {
            onDrop("UDP pending handshake queue limit exceeded; dropping datagram (never falling back to direct)")
            return
        }
        pending.append(packet)
        pendingBytes += packet.count
    }

    func cancel() {
        closed = true
        handshakeTimer?.cancel()
        handshakeTimer = nil
        clearPending()
        control?.cancel()
        relay?.cancel()
        control = nil
        relay = nil
    }

    private func clearPending() {
        if pendingBytes > 0 {
            budget.release(pendingBytes)
            pendingBytes = 0
        }
        pending.removeAll()
    }

    private func associate() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.handshakeTimeout)
        timer.setEventHandler { [weak self] in
            guard let self, !self.closed, self.relay == nil else { return }
            self.onDrop("SOCKS5 UDP ASSOCIATE handshake timed out; closing session (never falling back to direct)")
            self.close()
        }
        timer.resume()
        handshakeTimer = timer

        let control = NWConnection(to: proxy.endpoint, using: .tcp)
        self.control = control
        control.open(on: queue) { [weak self] ready in
            guard let self, !self.closed else { return }
            guard ready else { return self.close() }
            Socks5.negotiate(control, proxy: self.proxy) { result in
                guard !self.closed else { return }
                guard case .success = result else { return self.close() }
                Socks5.request(control, command: .udpAssociate, host: "0.0.0.0", port: 0) { result in
                    guard !self.closed else { return }
                    guard case .success(let bound) = result else { return self.close() }
                    self.handshakeTimer?.cancel()
                    self.handshakeTimer = nil
                    self.openRelay(host: bound.host, port: bound.port)
                    self.watchControl()
                }
            }
        }
    }

    private func openRelay(host: String, port: Int) {
        guard !closed else { return }
        // some proxies answer with 0.0.0.0, meaning "the address you reached me on"
        let target = (host == "0.0.0.0" || host.isEmpty) ? proxy.host : host
        let relay = NWConnection(to: .hostPort(target, port), using: .udp)
        self.relay = relay
        relay.start(queue: queue)
        let queued = pending
        clearPending()
        queued.forEach { relay.send(content: $0, completion: .contentProcessed { _ in }) }
        receiveReplies(on: relay)
    }

    /// The association ends when the control connection closes.
    private func watchControl() {
        control?.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] _, _, isComplete, error in
            guard let self, !self.closed else { return }
            if isComplete || error != nil {
                self.close()
            } else {
                self.watchControl()
            }
        }
    }

    private func receiveReplies(on relay: NWConnection) {
        relay.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.closed else { return }
            if let data, let datagram = Socks5.parseDatagram([UInt8](data)) { self.onReply(datagram) }
            if error == nil { self.receiveReplies(on: relay) }
        }
    }

    private func close() {
        guard !closed else { return }
        cancel()
        onClose()
    }
}
