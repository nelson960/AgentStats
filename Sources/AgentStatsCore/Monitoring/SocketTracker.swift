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
        return mergeSampleLocked(sampledByAgent, markMissingInactive: true, now: now)
    }

    /// Merges Network Extension flow observations into tracked per-agent connections:
    /// - Enriches active `libproc` connections on matching PID / endpoint with `remoteHostname`.
    /// - Records short-lived NE flows that opened and closed between `libproc` polling ticks.
    public func mergeNetworkFlows(
        _ flowsByAgent: [AgentKind: [NEFlowObservation]],
        existingSnapshots: [AgentKind: AgentProcessSnapshot],
        now: Date = Date()
    ) -> [AgentKind: [ObservedNetworkConnection]] {
        lock.lock()
        defer { lock.unlock() }

        var output: [AgentKind: [ObservedNetworkConnection]] = [:]

        for (agent, flows) in flowsByAgent where !flows.isEmpty {
            var existingMap = entriesByAgent[agent] ?? [:]
            let knownProcs = existingSnapshots[agent]?.allObservedProcesses ?? []
            if existingMap.isEmpty, let seedSockets = existingSnapshots[agent]?.networkConnections {
                for conn in seedSockets {
                    let key = conn.observationKey ?? "sock|\(conn.pid)|\(conn.protocolName)|\(conn.remoteAddress):\(conn.remotePort)"
                    existingMap[key] = conn
                }
            }
            let procNameByPID = Dictionary(uniqueKeysWithValues: knownProcs.map { ($0.pid, ($0.name, $0.executablePath)) })

            for flow in flows where flow.authorizationRuleID == nil {
                let parsed = Self.parseEndpoint(flow.remoteEndpoint)
                let address = parsed.address ?? flow.remoteHostname ?? "unknown"
                let port = parsed.port
                let protoName: String = {
                    switch flow.socketProtocol {
                    case IPPROTO_TCP: return "TCP"
                    case IPPROTO_UDP: return "UDP"
                    default: return "IP(\(flow.socketProtocol))"
                    }
                }()
                let dir: ConnectionDirection = flow.direction == "inbound" ? .inbound : .outbound
                let destClass: DestinationClass = {
                    if let ipAddr = parsed.address {
                        let cls = SocketClassifier.classifyIP(ipAddr)
                        if cls != .unknown { return cls }
                    }
                    if let host = flow.remoteHostname?.lowercased() {
                        if host == "localhost" || host.hasSuffix(".local") { return .loopback }
                        return .publicInternet
                    }
                    return .unknown
                }()

                let flowDate = Date(timeIntervalSince1970: Double(flow.timestampMs) / 1000.0)

                // Enrich matching active libproc entries strictly on matching PID + normalized address + port (no port-only mis-binding).
                var matchedExisting = false
                for (key, conn) in existingMap where conn.isActive && conn.pid == flow.sourcePID {
                    let normConnAddr = Self.normalizeIPAddress(conn.remoteAddress)
                    let addrMatch = parsed.address != nil && normConnAddr == parsed.address && (port == 0 || conn.remotePort == port)
                    if addrMatch {
                        matchedExisting = true
                        let updatedHost = (conn.hostname == nil ? flow.remoteHostname : conn.hostname)
                        let updatedBytes = flow.totalBytes ?? conn.bytesCount
                        if updatedHost != conn.hostname || updatedBytes != conn.bytesCount || conn.direction != dir {
                            existingMap[key] = ObservedNetworkConnection(
                                pid: conn.pid,
                                processName: conn.processName,
                                executablePath: conn.executablePath,
                                protocolName: conn.protocolName,
                                remoteAddress: conn.remoteAddress,
                                remotePort: conn.remotePort,
                                state: conn.state,
                                destinationClass: conn.destinationClass,
                                direction: dir,
                                firstObservedAt: min(conn.firstObservedAt, flowDate),
                                lastObservedAt: max(conn.lastObservedAt, flowDate),
                                isActive: true,
                                hostname: updatedHost,
                                observationKey: conn.observationKey,
                                bytesCount: updatedBytes
                            )
                        }
                    }
                }
                if matchedExisting { continue }

                // Record short-lived / NE-only flow with deterministic dedup key.
                let procMeta = procNameByPID[flow.sourcePID]
                let obsKey = "ne|\(flow.sourcePID)|\(flow.sourcePIDVersion)|\(protoName)|\(flow.remoteHostname ?? address):\(port)"
                let prev = existingMap[obsKey]
                let mergedBytes: UInt64? = {
                    switch (prev?.bytesCount, flow.totalBytes) {
                    case (let a?, let b?): return max(a, b)
                    case (let a?, nil): return a
                    case (nil, let b?): return b
                    case (nil, nil): return nil
                    }
                }()
                existingMap[obsKey] = ObservedNetworkConnection(
                    pid: flow.sourcePID,
                    processName: procMeta?.0 ?? "PID \(flow.sourcePID)",
                    executablePath: procMeta?.1,
                    protocolName: protoName,
                    remoteAddress: address,
                    remotePort: port,
                    state: "OBSERVED (NE)",
                    destinationClass: destClass,
                    direction: dir,
                    firstObservedAt: prev.map { min($0.firstObservedAt, flowDate) } ?? flowDate,
                    lastObservedAt: max(prev?.lastObservedAt ?? flowDate, flowDate),
                    isActive: false,
                    hostname: flow.remoteHostname ?? prev?.hostname,
                    observationKey: obsKey,
                    bytesCount: mergedBytes
                )
            }

            let pruned = pruneLocked(existingMap: existingMap, now: now)
            entriesByAgent[agent] = Dictionary(uniqueKeysWithValues: pruned.map { ($0.id, $0) })
            output[agent] = pruned
        }

        return output
    }

    private func mergeSampleLocked(
        _ sampledByAgent: [AgentKind: [ObservedNetworkConnection]],
        markMissingInactive: Bool,
        now: Date
    ) -> [AgentKind: [ObservedNetworkConnection]] {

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
                        direction: item.direction == .unknown && prev.isActive ? prev.direction : item.direction,
                        firstObservedAt: prev.isActive ? prev.firstObservedAt : now,
                        lastObservedAt: now,
                        isActive: true,
                        hostname: item.hostname ?? prev.hostname,
                        observationKey: item.observationKey,
                        bytesCount: prev.bytesCount
                    )
                } else {
                    // Inherit NE hostname strictly on exact normalized remote IP + port + PID.
                    let normAddr = Self.normalizeIPAddress(item.remoteAddress)
                    let inherited = existingMap.values.first(where: {
                        $0.pid == item.pid &&
                        $0.remotePort == item.remotePort &&
                        Self.normalizeIPAddress($0.remoteAddress) == normAddr &&
                        ($0.hostname != nil || $0.bytesCount != nil)
                    })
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
                        hostname: inherited?.hostname,
                        observationKey: item.observationKey,
                        bytesCount: item.bytesCount ?? inherited?.bytesCount
                    )
                    existingMap[key] = entry
                }
            }

            // Mark missing sockets inactive (keep bounded recent observations)
            if markMissingInactive {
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
            }

            let pruned = pruneLocked(existingMap: existingMap, now: now)
            entriesByAgent[agent] = Dictionary(uniqueKeysWithValues: pruned.map { ($0.id, $0) })
            outputByAgent[agent] = pruned
        }
        return outputByAgent
    }

    private func pruneLocked(
        existingMap: [String: ObservedNetworkConnection],
        now: Date
    ) -> [ObservedNetworkConnection] {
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
        return pruned
    }

    public static func normalizeIPAddress(_ raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.hasPrefix("::ffff:") {
            return String(lower.dropFirst(7))
        }
        return lower
    }

    public static func parseEndpoint(_ endpoint: String?) -> (address: String?, port: UInt16) {
        guard let raw = endpoint?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return (nil, 0)
        }
        if raw.hasPrefix("["), let closeIdx = raw.firstIndex(of: "]") {
            let addr = normalizeIPAddress(String(raw[raw.index(after: raw.startIndex)..<closeIdx]))
            let after = raw[raw.index(after: closeIdx)...]
            if after.hasPrefix(":"), let port = UInt16(after.dropFirst()) {
                return (addr, port)
            }
            return (addr, 0)
        }
        if let colonIdx = raw.lastIndex(of: ":") {
            let prefix = String(raw[..<colonIdx])
            let portStr = String(raw[raw.index(after: colonIdx)...])
            if (!prefix.contains(":") || prefix.lowercased().hasPrefix("::ffff:")), let port = UInt16(portStr) {
                return (normalizeIPAddress(prefix), port)
            }
        }
        return (normalizeIPAddress(raw), 0)
    }
}
