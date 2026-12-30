import Foundation
import HevSocks5Tunnel

/// Wrapper around hev-socks5-tunnel, the packet stack. It reads the tun device and sends every flow as a
/// SOCKS5 request to the local router.
enum HevTunnel {
    // values of SYSPROTO_CONTROL and UTUN_OPT_IFNAME, which the iOS SDK does not expose
    private static let controlProtocol: Int32 = 2
    private static let utunInterfaceNameOption: Int32 = 2

    /// The server address is the IPv6 loopback and the misc values are the low memory settings from hev's README for
    /// iOS. hev blocks until `stop` is called, so it gets its own thread.
    static func start(tunFd: Int32, socksPort: UInt16, mtu: Int, onExit: @escaping (Int32) -> Void) {
        let config = """
        tunnel:
          mtu: \(mtu)
        socks5:
          address: '::1'
          port: \(socksPort)
          udp: 'udp'
        misc:
          task-stack-size: 24576
          tcp-buffer-size: 4096
          max-session-count: 1200
        """
        let bytes = Array(config.utf8)
        Thread.detachNewThread {
            let result = bytes.withUnsafeBufferPointer { buffer in
                hev_socks5_tunnel_main_from_str(buffer.baseAddress, UInt32(buffer.count), tunFd)
            }
            onExit(result)
        }
    }

    static func stop() {
        hev_socks5_tunnel_quit()
    }

    /// The system does not hand over the tun file descriptor, so scan control sockets belonging to utun interfaces.
    /// Every candidate (including a single candidate) must match `TunnelNetwork.address`; zero or ambiguous matches fail closed.
    static func tunnelFileDescriptor() -> Int32? {
        var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var candidates: [(fd: Int32, ifname: String)] = []
        for fd in Int32(0)...1024 {
            name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
            var length = socklen_t(name.count)
            if getsockopt(fd, controlProtocol, utunInterfaceNameOption, &name, &length) == 0 {
                let ifname = String(cString: name)
                if ifname.hasPrefix("utun") {
                    candidates.append((fd, ifname))
                }
            }
        }
        let matchingIfaces = interfaces(withIPv4: TunnelNetwork.address)
        return UtunSelector.selectTunnelFileDescriptor(candidates: candidates, matchingInterfaces: matchingIfaces)
    }

    private static func interfaces(withIPv4 target: String) -> Set<String> {
        var result: Set<String> = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        while let current = ptr {
            if let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                var sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil,
                   String(cString: buf) == target {
                    result.insert(String(cString: current.pointee.ifa_name))
                }
            }
            ptr = current.pointee.ifa_next
        }
        return result
    }
}
