import Foundation

/// Pure helper that selects the single utun file descriptor matching the expected tunnel interface set.
/// Rejects zero candidates, non-matching single candidates, and ambiguous multiple matches.
enum UtunSelector {
    static func selectTunnelFileDescriptor(
        candidates: [(fd: Int32, ifname: String)],
        matchingInterfaces: Set<String>
    ) -> Int32? {
        guard !candidates.isEmpty, !matchingInterfaces.isEmpty else { return nil }
        let matched = candidates.filter { matchingInterfaces.contains($0.ifname) }
        guard matched.count == 1 else { return nil }
        return matched[0].fd
    }
}
