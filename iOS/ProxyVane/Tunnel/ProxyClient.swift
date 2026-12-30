import Foundation
import Network

/// Opens a TCP connection to a host through a SOCKS5 or HTTP CONNECT proxy.
/// Only connect + handshake are bounded by `handshakeTimeout`; established TCP relays have no idle timeout.
enum ProxyClient {
    static let handshakeTimeout: TimeInterval = 10
    static let maxHeaderBytes = 16 * 1024

    static func formatAuthority(host: String, port: Int) -> String {
        let h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if h.contains(":") && !(h.hasPrefix("[") && h.hasSuffix("]")) {
            return "[\(h)]:\(port)"
        }
        return "\(h):\(port)"
    }

    static func buildConnectRequest(host: String, port: Int, username: String = "", password: String = "") -> String {
        let authority = formatAuthority(host: host, port: port)
        var request = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if !username.isEmpty || !password.isEmpty {
            let token = Data("\(username):\(password)".utf8).base64EncodedString()
            request += "Proxy-Authorization: Basic \(token)\r\n"
        }
        request += "\r\n"
        return request
    }

    static func isSuccessStatusLine(_ headers: [UInt8]) -> Bool {
        let text = String(decoding: headers, as: UTF8.self)
        guard let line = text.components(separatedBy: "\r\n").first else { return false }
        let parts = line.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."),
              let code = Int(parts[1]), (200...299).contains(code) else { return false }
        return true
    }

    static func connect(to host: String, port: Int, via proxy: ProxyConfig, queue: DispatchQueue,
                        completion: @escaping (Result<NWConnection, Error>) -> Void) {
        let connection = NWConnection(to: proxy.endpoint, using: .tcp)
        var finished = false
        let timer = DispatchSource.makeTimerSource(queue: queue)
        let finish: (Result<NWConnection, Error>) -> Void = { result in
            guard !finished else { return }
            finished = true
            timer.cancel()
            if case .failure = result {
                connection.cancel()
            }
            completion(result)
        }
        timer.schedule(deadline: .now() + handshakeTimeout)
        timer.setEventHandler { finish(.failure(Socks5.Failure.handshake)) }
        timer.resume()

        connection.open(on: queue) { ready in
            guard !finished else { return }
            guard ready else { return finish(.failure(Socks5.Failure.handshake)) }
            switch proxy.kind {
            case .socks5:
                socks5(connection, host: host, port: port, proxy: proxy, completion: finish)
            case .http:
                httpConnect(connection, host: host, port: port, proxy: proxy, completion: finish)
            }
        }
    }

    private static func socks5(_ connection: NWConnection, host: String, port: Int, proxy: ProxyConfig,
                               completion: @escaping (Result<NWConnection, Error>) -> Void) {
        Socks5.negotiate(connection, proxy: proxy) { result in
            if case .failure(let error) = result { return completion(.failure(error)) }
            Socks5.request(connection, command: .connect, host: host, port: port) { result in
                switch result {
                case .success: completion(.success(connection))
                case .failure(let error): completion(.failure(error))
                }
            }
        }
    }

    private static func httpConnect(_ connection: NWConnection, host: String, port: Int, proxy: ProxyConfig,
                                    completion: @escaping (Result<NWConnection, Error>) -> Void) {
        let request = buildConnectRequest(
            host: host,
            port: port,
            username: proxy.hasCredentials ? proxy.username : "",
            password: proxy.hasCredentials ? proxy.password : ""
        )
        connection.write(Array(request.utf8)) {
            readHeaders(connection, received: []) { headers in
                guard let headers, isSuccessStatusLine(headers) else {
                    return completion(.failure(Socks5.Failure.rejected(0)))
                }
                completion(.success(connection))
            }
        }
    }

    /// Reads one byte at a time up to the blank line (bounded at 16 KiB), so no tunnelled data is consumed by accident.
    /// Correctly reassembles fragmented responses across arbitrary TCP segment boundaries.
    private static func readHeaders(_ connection: NWConnection, received: [UInt8], then: @escaping ([UInt8]?) -> Void) {
        connection.read(1) { byte in
            guard let byte else { return then(nil) }
            var data = received
            data.append(contentsOf: byte)
            if data.suffix(4) == [13, 10, 13, 10] {
                then(data)
            } else if data.count >= maxHeaderBytes {
                then(nil)
            } else {
                readHeaders(connection, received: data, then: then)
            }
        }
    }
}
