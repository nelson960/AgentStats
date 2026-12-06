import Foundation

public struct CorrelatorOutput: Sendable {
    public let incidentsToPersist: [SecurityIncident]
    public let shouldNotifyUser: Bool

    public init(incidentsToPersist: [SecurityIncident] = [], shouldNotifyUser: Bool = false) {
        self.incidentsToPersist = incidentsToPersist
        self.shouldNotifyUser = shouldNotifyUser
    }
}

/// Sliding-window behavioral correlator and duplicate-alert rate limiter.
/// Associates related events (e.g., secret access -> outbound socket, repeated blocks, mass file edits)
/// and collapses bursts in the same session for the same rule and resource into `occurrenceCount`.
public final class ActivityCorrelator: @unchecked Sendable {
    public let correlationWindowSeconds: TimeInterval
    public let rateLimitWindowSeconds: TimeInterval

    private struct DedupKey: Hashable {
        let agent: AgentKind
        let sessionID: String?
        let policyVersion: Int
        let ruleID: String
        let resourceKey: String
        let actionState: IncidentActionState
        let exceptionOperation: RuleOperation?
    }

    private struct SessionSignals {
        var lastTouched = Date.distantPast
        var lastSensitiveRead: (timestamp: Date, resource: String, eventID: UUID?, processID: Int32?)?
        var lastDownloadCommand: (timestamp: Date, resource: String, eventID: UUID?)?
        var recentBlocks: [(timestamp: Date, eventID: UUID?)] = []
        var recentWriteCount: [(timestamp: Date, count: Int, eventID: UUID?)] = []
    }

    private let lock = NSLock()
    private var activeIncidentsByKey: [DedupKey: SecurityIncident] = [:]
    private var sessionSignals: [String: SessionSignals] = [:]
    private var seenPublicEndpoints: [String: Date] = [:]
    private var nextPrune = Date.distantPast

    public init(
        correlationWindowSeconds: TimeInterval = 120,
        rateLimitWindowSeconds: TimeInterval = 60
    ) {
        self.correlationWindowSeconds = correlationWindowSeconds
        self.rateLimitWindowSeconds = rateLimitWindowSeconds
    }

    /// Evaluates a normalized tool event against the current policy, records sliding-window signals,
    /// and returns rate-limited direct + correlated incidents ready for SQLite & notification dispatch.
    public func processToolEvent(
        _ event: ToolEvent,
        policy: GuardPolicySnapshot,
        isPreBlocked: Bool = false,
        preMatchedRuleID: String? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> CorrelatorOutput {
        guard !policy.isMonitoringPaused || isPreBlocked || event.hookIncident != nil else {
            return CorrelatorOutput()
        }

        let rawCommand: String? = event.category == .shell
            ? (event.formattedCommand?.rawRedactedCommand ?? event.argumentsSummary ?? event.summary)
            : nil
        let targetPaths = extractTargetPaths(from: event)
        let mcpServer = event.category == .mcp
            ? event.toolName.split(separator: ":").first.map(String.init)
            : nil
        let context = SecurityEvaluationContext(
            agent: event.agent,
            sessionID: event.sessionID,
            hookEvent: isPreBlocked ? "PreToolUse" : "ObservedTool",
            operation: ruleOperation(for: event),
            toolName: event.toolName,
            workspacePath: event.workingDirectory,
            targetPaths: targetPaths,
            rawCommand: rawCommand,
            formattedCommand: event.formattedCommand,
            mcpServer: mcpServer,
            mcpTool: event.toolName,
            networkDestination: event.reportedHostname ?? (event.category == .web ? event.summary : nil),
            eventID: event.id,
            timestamp: event.completedAt ?? event.timestamp,
            homeDirectory: homeDirectory
        )

        var rawIncidents: [SecurityIncident] = []
        if var incident = event.hookIncident {
            incident.evidenceEventIDs = [event.id]
            rawIncidents.append(incident)
        } else if isPreBlocked, let ruleID = preMatchedRuleID {
            let rule = policy.rule(withID: ruleID)
            rawIncidents.append(SecurityIncident(
                ruleID: ruleID,
                policyVersion: policy.policyVersion,
                agent: event.agent,
                sessionID: event.sessionID,
                severity: rule?.severity ?? .critical,
                category: rule?.category ?? .agentConfiguration,
                evidenceQuality: .hookPayload,
                outcome: .denied,
                actionState: ruleID == "emergency-block-new-tools" ? .blockedByEmergencyStop : .blockedByRule,
                operationLabel: event.category.rawValue.capitalized,
                sourceLabel: "Pre-tool hook",
                title: rule?.name ?? "Blocked operation",
                summary: event.errorMessage ?? event.summary,
                resourceKey: targetPaths.first ?? rawCommand ?? event.toolName,
                workspacePath: event.workingDirectory,
                firstSeenAt: event.timestamp,
                lastSeenAt: event.timestamp,
                status: .unresolved,
                evidenceEventIDs: [event.id]
            ))
        } else if let evaluatedIncident = SecurityRuleEngine.evaluate(context: context, policy: policy).incident {
            rawIncidents.append(evaluatedIncident)
        }

        // Update sliding window signals & inspect multi-step sequences.
        let correlated = evaluateCorrelations(
            event: event,
            policy: policy,
            directIncident: rawIncidents.first,
            isBlocked: isPreBlocked
        )
        rawIncidents.append(contentsOf: correlated)

        return ingestIncidents(rawIncidents, policy: policy, now: event.completedAt ?? event.timestamp)
    }

    /// Evaluates newly observed public socket telemetry and correlates against recent secret reads.
    public func processNewPublicSocket(
        _ connection: ObservedNetworkConnection,
        agent: AgentKind,
        policy: GuardPolicySnapshot,
        processStarts: [Int32: Date] = [:],
        now: Date = Date()
    ) -> CorrelatorOutput {
        guard !policy.isMonitoringPaused, connection.isActive,
              connection.direction == .outbound, connection.destinationClass == .publicInternet else {
            return CorrelatorOutput()
        }

        let endpointKey = "\(agent.rawValue)|\(connection.destination)"
        let isNewEndpoint = lock.withLock {
            pruneState()
            let seen = seenPublicEndpoints[endpointKey] != nil
            if !seen && seenPublicEndpoints.count >= 4096 {
                let oldest = seenPublicEndpoints.sorted { $0.value < $1.value }.prefix(512)
                for (key, _) in oldest { seenPublicEndpoints.removeValue(forKey: key) }
            }
            seenPublicEndpoints[endpointKey] = Date()
            return !seen
        }
        let context = SecurityEvaluationContext(
            agent: agent,
            sessionID: nil,
            hookEvent: "SocketMonitor",
            operation: .network,
            toolName: "Socket",
            networkDestination: connection.remoteAddress,
            networkPort: Int(connection.remotePort),
            destinationClass: connection.destinationClass,
            isNewPublicEndpoint: isNewEndpoint,
            eventID: nil,
            timestamp: now
        )

        let (_, evaluatedIncident) = SecurityRuleEngine.evaluate(context: context, policy: policy)
        var rawIncidents: [SecurityIncident] = []
        if let direct = evaluatedIncident {
            rawIncidents.append(direct)
        }

        if !policy.trustedDestinations.contains(where: { $0.matches(address: connection.remoteAddress, port: Int(connection.remotePort)) }) {
            let matchedSecret = lock.withLock {
                let cutoff = connection.firstObservedAt.addingTimeInterval(-correlationWindowSeconds)
                let reads = sessionSignals.compactMap { key, signals in
                    key.hasPrefix("\(agent.rawValue)|") ? signals.lastSensitiveRead : nil
                }.filter { $0.timestamp >= cutoff && $0.timestamp <= connection.firstObservedAt }
                let attributable = reads.filter { read in
                    guard let pid = read.processID, let started = processStarts[pid] else { return false }
                    return started <= read.timestamp
                }
                return attributable.max { $0.timestamp < $1.timestamp }
                    ?? (reads.count == 1 && reads.first?.processID == nil ? reads.first : nil)
            }

            if let match = matchedSecret {
                let endpoint = "\(connection.remoteAddress):\(connection.remotePort)"
                let inc = SecurityIncident(
                    ruleID: "corroborated-secret-exfiltration-risk",
                    policyVersion: policy.policyVersion,
                    agent: agent,
                    sessionID: nil,
                    severity: .critical,
                    category: .network,
                    evidenceQuality: match.processID == nil ? .inferred : .corroborated,
                    outcome: .suspected,
                    actionState: policy.mode == .monitor ? .monitored : .warned,
                    operationLabel: "Sensitive read -> public socket",
                    sourceLabel: "Activity correlator",
                    title: "Suspected credential exposure sequence",
                    summary: "A reported credential read attributed to \(agent.displayName) preceded an observed connection to \(endpoint)",
                    resourceKey: "\(match.resource) -> \(endpoint)",
                    firstSeenAt: now,
                    lastSeenAt: now,
                    status: policy.mode == .monitor ? .acknowledged : .unresolved,
                    evidenceEventIDs: match.eventID.map { [$0] } ?? []
                )
                rawIncidents.append(inc)
            }
        }

        return ingestIncidents(rawIncidents, policy: policy, now: now)
    }

    public func reset() {
        lock.withLock {
            activeIncidentsByKey.removeAll()
            sessionSignals.removeAll()
            seenPublicEndpoints.removeAll()
        }
    }

    private func evaluateCorrelations(
        event: ToolEvent,
        policy: GuardPolicySnapshot,
        directIncident: SecurityIncident?,
        isBlocked: Bool
    ) -> [SecurityIncident] {
        let now = event.completedAt ?? event.timestamp
        let sessionKey = "\(event.agent.rawValue)|\(event.sessionID)"
        let cutoff = now.addingTimeInterval(-correlationWindowSeconds)

        var emitted: [SecurityIncident] = []

        lock.withLock {
            pruneState()
            if sessionSignals[sessionKey] == nil && sessionSignals.count >= 2048 {
                let oldest = sessionSignals.sorted { $0.value.lastTouched < $1.value.lastTouched }.prefix(256)
                for (key, _) in oldest { sessionSignals.removeValue(forKey: key) }
            }
            var signals = sessionSignals[sessionKey] ?? SessionSignals()
            signals.lastTouched = Date()
            signals.recentBlocks.removeAll { $0.timestamp < cutoff }
            signals.recentWriteCount.removeAll { $0.timestamp < cutoff }

            let reportedSuccess = event.status == .completed && !isBlocked
            let command = event.formattedCommand?.rawRedactedCommand ?? event.argumentsSummary ?? event.summary
            if reportedSuccess, let direct = directIncident,
               ["env-secrets", "ssh-credentials", "cloud-credentials", "keychain-browser-data"].contains(direct.ruleID),
               ruleOperation(for: event) == .read || (event.category == .shell &&
                    CommandRiskAnalyzer.analyze(rawCommand: command, formattedCommand: event.formattedCommand).inferredFileOperation == .read)
            {
                let fallbackTarget = event.fileOperations?.first?.path ?? event.argumentsSummary ?? event.toolName
                signals.lastSensitiveRead = (now, direct.resourceKey ?? fallbackTarget, event.id, event.processID)
            }

            if reportedSuccess && event.category == .shell {
                let rawCmd = command.lowercased()
                let isDownload = rawCmd.contains("curl ") || rawCmd.contains("wget ")
                if isDownload {
                    signals.lastDownloadCommand = (now, rawCmd, event.id)
                } else if let prev = signals.lastDownloadCommand,
                          prev.timestamp >= cutoff,
                          (rawCmd.contains("chmod +x") || rawCmd.contains("sh ") || rawCmd.contains("bash ") || rawCmd.contains("zsh ") || rawCmd.contains("./"))
                {
                    let ids = [prev.eventID, event.id].compactMap { $0 }
                    emitted.append(SecurityIncident(
                        ruleID: "correlated-download-then-execute",
                        policyVersion: policy.policyVersion,
                        agent: event.agent,
                        sessionID: event.sessionID,
                        severity: .warning,
                        category: .network,
                        evidenceQuality: .inferred,
                        outcome: .suspected,
                        actionState: policy.mode == .monitor ? .monitored : .warned,
                        operationLabel: "Download -> execution",
                        sourceLabel: "Activity correlator",
                        title: "Possible download and execution sequence",
                        summary: "Reported download and execution commands appeared within \(Int(now.timeIntervalSince(prev.timestamp)))s",
                        resourceKey: event.formattedCommand?.rawRedactedCommand ?? event.summary,
                        workspacePath: event.workingDirectory,
                        firstSeenAt: now,
                        lastSeenAt: now,
                        status: policy.mode == .monitor ? .acknowledged : .unresolved,
                        evidenceEventIDs: ids
                    ))
                }
            }

            if isBlocked && !signals.recentBlocks.contains(where: { $0.eventID == event.id }) {
                if signals.recentBlocks.count >= 256 { signals.recentBlocks.removeFirst(32) }
                signals.recentBlocks.append((now, event.id))
                if signals.recentBlocks.count >= 3 {
                    emitted.append(SecurityIncident(
                        ruleID: "repeated-policy-blocks",
                        policyVersion: policy.policyVersion,
                        agent: event.agent,
                        sessionID: event.sessionID,
                        severity: .warning,
                        category: .security,
                        evidenceQuality: .corroborated,
                        outcome: .confirmed,
                        actionState: .warned,
                        operationLabel: "Repeated blocked attempts",
                        sourceLabel: "Activity correlator",
                        title: "Repeated blocked operations",
                        summary: "\(event.agent.displayName) triggered \(signals.recentBlocks.count) blocked attempts in \(Int(correlationWindowSeconds))s",
                        resourceKey: event.sessionID,
                        workspacePath: event.workingDirectory,
                        firstSeenAt: now,
                        lastSeenAt: now,
                        status: .unresolved,
                        evidenceEventIDs: signals.recentBlocks.compactMap(\.eventID)
                    ))
                }
            }

            let opCount = max(event.fileOperations?.count ?? 0, event.category == .file ? 1 : 0)
            let isWriteOrDelete = event.category == .file && (
                event.toolName.lowercased().contains("write")
                || event.toolName.lowercased().contains("edit")
                || event.toolName.lowercased().contains("patch")
                || event.toolName.lowercased().contains("delete")
            )
            if reportedSuccess && isWriteOrDelete && opCount > 0 && !signals.recentWriteCount.contains(where: { $0.eventID == event.id }) {
                if signals.recentWriteCount.count >= 256 { signals.recentWriteCount.removeFirst(32) }
                signals.recentWriteCount.append((now, opCount, event.id))
                let totalWrites = signals.recentWriteCount.reduce(0) { $0 + $1.count }
                if totalWrites >= 20 {
                    emitted.append(SecurityIncident(
                        ruleID: "mass-file-modification-burst",
                        policyVersion: policy.policyVersion,
                        agent: event.agent,
                        sessionID: event.sessionID,
                        severity: .warning,
                        category: .filesystem,
                        evidenceQuality: .hookPayload,
                        outcome: .observed,
                        actionState: policy.mode == .monitor ? .monitored : .warned,
                        operationLabel: "Bulk file changes",
                        sourceLabel: "Activity correlator",
                        title: "High-rate file modification burst",
                        summary: "\(totalWrites) file modifications reported in \(Int(correlationWindowSeconds))s",
                        resourceKey: event.workingDirectory ?? event.sessionID,
                        workspacePath: event.workingDirectory,
                        firstSeenAt: now,
                        lastSeenAt: now,
                        status: policy.mode == .monitor ? .acknowledged : .unresolved,
                        evidenceEventIDs: signals.recentWriteCount.compactMap(\.eventID)
                    ))
                }
            }

            sessionSignals[sessionKey] = signals
        }

        return emitted
    }

    private func ingestIncidents(
        _ rawIncidents: [SecurityIncident],
        policy: GuardPolicySnapshot,
        now: Date
    ) -> CorrelatorOutput {
        guard !rawIncidents.isEmpty else { return CorrelatorOutput() }

        var toPersist: [SecurityIncident] = []
        var notify = false

        lock.withLock {
            pruneState()
            for incident in rawIncidents {
                let key = DedupKey(
                    agent: incident.agent,
                    sessionID: incident.sessionID,
                    policyVersion: incident.policyVersion,
                    ruleID: incident.ruleID,
                    resourceKey: incident.resourceKey ?? "",
                    actionState: incident.actionState,
                    exceptionOperation: incident.exceptionOperation
                )
                if var existing = activeIncidentsByKey[key],
                   abs(now.timeIntervalSince(existing.lastSeenAt)) <= rateLimitWindowSeconds
                {
                    let newEvidence = incident.evidenceEventIDs.filter { !existing.evidenceEventIDs.contains($0) }
                    if incident.evidenceEventIDs.isEmpty || !newEvidence.isEmpty {
                        existing.occurrenceCount += 1
                    }
                    existing.lastSeenAt = max(existing.lastSeenAt, incident.lastSeenAt)
                    existing.actionState = incident.actionState
                    existing.outcome = incident.outcome
                    if incident.severity > existing.severity {
                        existing.severity = incident.severity
                    }
                    existing.evidenceEventIDs.append(contentsOf: newEvidence)
                    if existing.evidenceEventIDs.count > 512 {
                        existing.evidenceEventIDs.removeFirst(existing.evidenceEventIDs.count - 512)
                    }
                    activeIncidentsByKey[key] = existing
                    toPersist.append(existing)
                } else {
                    if activeIncidentsByKey.count >= 2048 {
                        let oldest = activeIncidentsByKey.sorted { $0.value.lastSeenAt < $1.value.lastSeenAt }.prefix(256)
                        for (key, _) in oldest { activeIncidentsByKey.removeValue(forKey: key) }
                    }
                    activeIncidentsByKey[key] = incident
                    toPersist.append(incident)
                    if incident.actionState != .allowedByException &&
                        policy.mode != .monitor && !policy.areNotificationsMuted && incident.severity >= .warning {
                        notify = true
                    }
                }
            }
        }

        return CorrelatorOutput(incidentsToPersist: toPersist, shouldNotifyUser: notify)
    }

    private func pruneState() {
        let now = Date()
        guard now >= nextPrune else { return }
        nextPrune = now.addingTimeInterval(15)
        sessionSignals = sessionSignals.filter { now.timeIntervalSince($0.value.lastTouched) <= correlationWindowSeconds }
        activeIncidentsByKey = activeIncidentsByKey.filter { now.timeIntervalSince($0.value.lastSeenAt) <= rateLimitWindowSeconds }
        seenPublicEndpoints = seenPublicEndpoints.filter { now.timeIntervalSince($0.value) <= 86_400 }
    }

    private func ruleOperation(for event: ToolEvent) -> RuleOperation {
        switch event.category {
        case .file:
            let lower = event.toolName.lowercased()
            if lower.contains("delete") || lower.contains("remove") || lower.contains("rm") {
                return .delete
            } else if lower.contains("edit") || lower.contains("write") || lower.contains("patch") || lower.contains("create") || lower.contains("replace") {
                return .write
            }
            return .read
        case .shell:
            return .execute
        case .web, .browser:
            return .network
        case .mcp:
            return .mcp
        case .subagent, .other:
            return .process
        }
    }

    private func extractTargetPaths(from event: ToolEvent) -> [String] {
        var paths: [String] = []
        for op in event.fileOperations ?? [] where !op.path.isEmpty {
            if !paths.contains(op.path) {
                paths.append(op.path)
            }
        }
        if paths.isEmpty && event.category == .file {
            if let arg = event.argumentsSummary, !arg.isEmpty {
                paths.append(arg)
            } else if !event.summary.isEmpty && (event.summary.hasPrefix("/") || event.summary.hasPrefix("~/") || event.summary.contains(".")) {
                paths.append(event.summary)
            }
        }
        return paths
    }
}
