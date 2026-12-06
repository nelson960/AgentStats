import Foundation

/// Stateful per-agent network socket tracker backed by native Darwin `libproc` samples.
/// Tracks observation durations, active vs. closed state, and destination classification.
public final class SocketTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var entriesByAgent: [AgentKind: [String: ObservedNetworkConnection]] = [:]
    private let maxHistoryPerAgent: Int

    public init(maxHistoryPerAgent: Int = 80) {
        self.maxHistoryPerAgent = max(16, maxHistoryPerAgent)
    }

    public func mergeSample(
        _ sampledByAgent: [AgentKind: [ObservedNetworkConnection]],
        now: Date = Date()
    ) -> [AgentKind: [ObservedNetworkConnection]] {
        lock.lock()
        defer { lock.unlock() }

        var outputByAgent: [AgentKind: [ObservedNetworkConnection]] = [:]

        // An absent agent was not sampled. Only an explicit empty sample means its sockets disappeared.
        for (agent, currentList) in sampledByAgent {
            var existingMap = entriesByAgent[agent] ?? [:]
            var seenInSample: Set<String> = []

            for item in currentList {
                let key = item.id
                seenInSample.insert(key)
                if let prev = existingMap[key] {
                    existingMap[key] = ObservedNetworkConnection(
                        pid: item.pid,
                        processName: item.processName,
                        executablePath: item.executablePath ?? prev.executablePath,
                        protocolName: item.protocolName,
                        remoteAddress: item.remoteAddress,
                        remotePort: item.remotePort,
                        state: item.state,
                        destinationClass: item.destinationClass,
                        direction: item.direction,
                        firstObservedAt: prev.isActive ? prev.firstObservedAt : now,
                        lastObservedAt: now,
                        isActive: true,
                        hostname: item.hostname ?? prev.hostname,
                        observationKey: item.observationKey
                    )
                } else {
                    let entry = ObservedNetworkConnection(
                        pid: item.pid,
                        processName: item.processName,
                        executablePath: item.executablePath,
                        protocolName: item.protocolName,
                        remoteAddress: item.remoteAddress,
                        remotePort: item.remotePort,
                        state: item.state,
                        destinationClass: item.destinationClass,
                        direction: item.direction,
                        firstObservedAt: now,
                        lastObservedAt: now,
                        isActive: true,
                        hostname: item.hostname,
                        observationKey: item.observationKey
                    )
                    existingMap[key] = entry

                }
            }

            // Mark missing sockets inactive (keep bounded recent observations)
            for (key, prev) in existingMap where !seenInSample.contains(key) && prev.isActive {
                existingMap[key] = ObservedNetworkConnection(
                    pid: prev.pid,
                    processName: prev.processName,
                    executablePath: prev.executablePath,
                    protocolName: prev.protocolName,
                    remoteAddress: prev.remoteAddress,
                    remotePort: prev.remotePort,
                    state: prev.state,
                    destinationClass: prev.destinationClass,
                    direction: prev.direction,
                    firstObservedAt: prev.firstObservedAt,
                    lastObservedAt: prev.lastObservedAt,
                    isActive: false,
                    hostname: prev.hostname,
                    observationKey: prev.observationKey
                )
            }

            // Prune inactive entries older than 30m or beyond capacity
            let cutoff = now.addingTimeInterval(-1800)
            var pruned = existingMap.values.filter { $0.isActive || $0.lastObservedAt >= cutoff }
            pruned.sort { lhs, rhs in
                if lhs.isActive != rhs.isActive { return lhs.isActive && !rhs.isActive }
                return lhs.lastObservedAt > rhs.lastObservedAt
            }
            let activeCount = pruned.prefix(while: \.isActive).count
            if pruned.count > activeCount + maxHistoryPerAgent {
                pruned = Array(pruned.prefix(activeCount + maxHistoryPerAgent))
            }

            entriesByAgent[agent] = Dictionary(uniqueKeysWithValues: pruned.map { ($0.id, $0) })
            outputByAgent[agent] = pruned
        }
        return outputByAgent
    }
}
