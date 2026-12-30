import Foundation

/// One writer for startup, the menu and the WebView. Commit local state only
/// after the extension accepts both lists, or mark an offline save as pending.
@MainActor
final class RoutingCommit {
    private(set) var busy = false
    private(set) var revision = 0
    private(set) var pending = true

    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    func apply(session: ProviderMessageTransport?, rules: [[String: Any]],
               configs: [[String: Any]], defaultAction: String,
               expectedRevision: Int? = nil, commit: () throws -> Void) async throws {
        guard !busy else { throw Failure(message: "Another routing update is in progress") }
        if let expectedRevision, expectedRevision != revision {
            throw Failure(message: "Configuration changed. Reopen the current profile before editing.")
        }
        busy = true
        defer { busy = false }
        if let session {
            let result: (Bool, String?) = await withCheckedContinuation { continuation in
                RuleManager.applyRules(session: session, rules: rules, defaultAction: defaultAction,
                                       configs: configs) { accepted, _, message in
                    continuation.resume(returning: (accepted, message))
                }
            }
            guard result.0 else {
                throw Failure(message: result.1 ?? "The extension rejected the routing update")
            }
        }
        try commit()
        pending = session == nil
        revision += 1
    }
}
