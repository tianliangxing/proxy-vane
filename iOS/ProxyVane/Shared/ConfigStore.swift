import Foundation

/// Keeps the config in the app group container so the app and the tunnel extension read the same file.
final class ConfigStore {
    static let appGroup = "group.io.github.shuangxingtian.proxyvane"
    static let shared = ConfigStore()

    private let fileURL: URL?
    private let lock = NSLock()

    init(fileURL: URL? = FileManager.default
        .containerURL(forSecurityApplicationGroupIdentifier: ConfigStore.appGroup)?
        .appendingPathComponent("config.json")) {
        self.fileURL = fileURL
    }

    /// Only a first launch of the app can create a file. The extension must
    /// never replace its current routing with defaults on a failed reload.
    func load(initialize: Bool = false) throws -> AppConfig {
        lock.lock()
        defer { lock.unlock() }
        guard let fileURL else { throw CocoaError(.fileReadNoPermission) }
        do {
            let data = try Data(contentsOf: fileURL)
            return try JSONDecoder().decode(AppConfig.self, from: data)
        } catch CocoaError.fileReadNoSuchFile where initialize {
            let first = AppConfig()
            try write(first, to: fileURL)
            return first
        }
    }

    func save(_ config: AppConfig) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let fileURL else { throw CocoaError(.fileWriteNoPermission) }
        try write(config, to: fileURL)
    }

    private func write(_ config: AppConfig, to fileURL: URL) throws {
        let data = try JSONEncoder().encode(config)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }
}
