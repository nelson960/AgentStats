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

    private struct SensitiveReadSignal {
        let timestamp: Date
        let resource: String
        let eventID: UUID?
        let processID: Int32?
        let pidVersion: Int32?
        let rootPID: Int32?
    }

    private struct SessionSignals {
        var lastTouched = Date.distantPast
        var recentSensitiveReads: [SensitiveReadSignal] = []
        var lastDownloadCommand: (timestamp: Date, resource: String, eventID: UUID?)?
        var recentBlocks: [(timestamp: Date, eventID: UUID?)] = []
        var recentWriteCount: [(timestamp: Date, count: Int, eventID: UUID?)] = []
        var recentOSWrites: [String: (timestamp: Date, root: String)] = [:]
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

        let rawCommand: String? = (event.category == .shell || event.formattedCommand != nil)
            ? (event.formattedCommand?.rawRedactedCommand ?? event.argumentsSummary ?? event.summary)
            : nil
        let targetPaths = extractTargetPaths(from: event)
        let lowerTool = event.toolName.lowercased()
        let isMCP = event.category == .mcp || lowerTool.hasPrefix("mcp__") || lowerTool == "call_mcp_tool"
        let mcpServer = isMCP ? SecurityEvaluationContext.extractMCPServer(from: event.toolName) : nil
        let context = SecurityEvaluationContext(
            agent: event.agent,
            sessionID: event.sessionID,
            hookEvent: isPreBlocked ? "PreToolUse" : "ObservedTool",
            operation: SecurityEvaluationContext.ruleOperation(category: event.category, toolName: event.toolName),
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
                actionState: ruleID == "emergency-session-block" ? .blockedByEmergencyStop : .blockedByRule,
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
        sourcePIDVersion: Int32? = nil,
        rootPID: Int32? = nil,
        sessionID: String? = nil,
        sourceHookEvent: String = "SocketMonitor",
        eventID: UUID? = nil,
        now: Date = Date()
    ) -> CorrelatorOutput {
        guard !policy.isMonitoringPaused, connection.isConnectionActive || sourceHookEvent == "NetworkFilter",
              (connection.direction == .outbound || connection.direction == .unknown), connection.destinationClass == .publicInternet else {
            return CorrelatorOutput()
        }

        let endpointIdentity = connection.hostname ?? connection.destination
        let endpointKey = "\(agent.rawValue)|\(endpointIdentity)"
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
        let destinationLabel = connection.hostname ?? connection.remoteAddress
        let context = SecurityEvaluationContext(
            agent: agent,
            sessionID: sessionID,
            hookEvent: sourceHookEvent,
            operation: .network,
            toolName: sourceHookEvent == "NetworkFilter" ? "NetworkFilter" : "Socket",
            networkDestination: destinationLabel,
            networkPort: Int(connection.remotePort),
            destinationClass: connection.destinationClass,
            isNewPublicEndpoint: isNewEndpoint,
            eventID: eventID,
            timestamp: now
        )

        let (_, evaluatedIncident) = SecurityRuleEngine.evaluate(context: context, policy: policy)
        var rawIncidents: [SecurityIncident] = []
        if let direct = evaluatedIncident {
            rawIncidents.append(direct)
        }

        if !policy.trustedDestinations.contains(where: {
            $0.matches(address: connection.remoteAddress, hostname: connection.hostname, port: Int(connection.remotePort))
        }) {
            let matchedSecret = lock.withLock {
                let cutoff = connection.firstObservedAt.addingTimeInterval(-correlationWindowSeconds)
                let reads = sessionSignals.flatMap { key, signals -> [SensitiveReadSignal] in
                    key.hasPrefix("\(agent.rawValue)|") ? signals.recentSensitiveReads : []
                }.filter { $0.timestamp >= cutoff && $0.timestamp <= connection.firstObservedAt }
                let attributable = reads.filter { read in
                    guard let pid = read.processID else { return false }
                    if let started = processStarts[pid] {
                        return started <= read.timestamp
                    }
                    if let readVer = read.pidVersion, let sockVer = sourcePIDVersion,
                       readVer > 0, sockVer > 0, pid == connection.pid {
                        return readVer == sockVer
                    }
                    if let readRoot = read.rootPID, let sockRoot = rootPID, readRoot > 0, sockRoot > 0 {
                        return readRoot == sockRoot
                    }
                    return false
                }
                return attributable.max { $0.timestamp < $1.timestamp }
                    ?? (reads.count == 1 && reads.first?.processID == nil ? reads.first : nil)
            }

            if let match = matchedSecret {
                let endpointDesc = connection.hostname.map { "\($0) (\(connection.destination))" } ?? connection.destination
                let inc = SecurityIncident(
                    ruleID: "corroborated-secret-exfiltration-risk",
                    policyVersion: policy.policyVersion,
                    agent: agent,
                    sessionID: sessionID,
                    severity: .critical,
                    category: .network,
                    evidenceQuality: (match.processID != nil) ? .corroborated : .inferred,
                    outcome: .suspected,
                    actionState: policy.mode == .monitor ? .monitored : .warned,
                    operationLabel: "Sensitive read -> public socket",
                    sourceLabel: "Activity correlator",
                    title: "Suspected credential exposure sequence",
                    summary: "A reported or OS-observed credential read attributed to \(agent.displayName) preceded an observed connection to \(endpointDesc)",
                    resourceKey: "\(match.resource) -> \(endpointDesc)",
                    firstSeenAt: now,
                    lastSeenAt: now,
                    status: policy.mode == .monitor ? .acknowledged : .unresolved,
                    evidenceEventIDs: [match.eventID, eventID].compactMap { $0 }
                )
                rawIncidents.append(inc)
            }
        }

        return ingestIncidents(rawIncidents, policy: policy, now: now)
    }

    /// Evaluates an unhooked Endpoint Security filesystem observation against policy and sliding-window signals.
    public func processOSFileObservation(
        agent: AgentKind,
        sessionID: String?,
        operation: FileOperationKind,
        targetPaths: [String],
        workingDirectory: String?,
        actorExecutable: String? = nil,
        processID: Int32,
        pidVersion: Int32 = 0,
        rootPID: Int32 = 0,
        eventID: UUID? = nil,
        isConfirmedMutation: Bool = true,
        timestamp: Date,
        policy: GuardPolicySnapshot,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> CorrelatorOutput {
        guard !policy.isMonitoringPaused, !targetPaths.isEmpty else {
            return CorrelatorOutput()
        }

        let ruleOp: RuleOperation = {
            switch operation {
            case .delete: return .delete
            case .create, .edit, .rename: return .write
            case .execute: return .execute
            case .read, .search, .unknown: return .read
            }
        }()

        let context = SecurityEvaluationContext(
            agent: agent,
            sessionID: sessionID,
            hookEvent: "EndpointSecurity",
            operation: ruleOp,
            toolName: "os_file_\(operation.rawValue)",
            workspacePath: workingDirectory,
            targetPaths: targetPaths,
            actorExecutable: actorExecutable,
            eventID: eventID,
            timestamp: timestamp,
            homeDirectory: homeDirectory
        )

        var rawIncidents: [SecurityIncident] = []
        let (_, direct) = SecurityRuleEngine.evaluate(context: context, policy: policy)
        if let direct {
            rawIncidents.append(direct)
        }

        let sessionKey = "\(agent.rawValue)|\(sessionID ?? "os-\(agent.rawValue)")"
        let cutoff = timestamp.addingTimeInterval(-correlationWindowSeconds)
        let allBookkeeping = ruleOp == .write && targetPaths.allSatisfy {
            SecurityRuleEngine.isLegitimateAgentBookkeeping(path: $0, operation: .write, context: context)
        }
        lock.withLock {
            pruneState()
            var signals = sessionSignals[sessionKey] ?? SessionSignals()
            signals.lastTouched = Date()
            signals.recentSensitiveReads.removeAll { $0.timestamp < cutoff }
            signals.recentOSWrites = signals.recentOSWrites.filter { $0.value.timestamp >= cutoff }

            if let direct,
               ["env-secrets", "ssh-credentials", "cloud-credentials", "keychain-browser-data"].contains(direct.ruleID),
               ruleOp == .read {
                signals.recentSensitiveReads.append(SensitiveReadSignal(
                    timestamp: timestamp,
                    resource: direct.resourceKey ?? targetPaths[0],
                    eventID: eventID,
                    processID: processID,
                    pidVersion: pidVersion > 0 ? pidVersion : nil,
                    rootPID: rootPID > 0 ? rootPID : nil
                ))
                if signals.recentSensitiveReads.count > 16 {
                    signals.recentSensitiveReads.removeFirst(signals.recentSensitiveReads.count - 16)
                }
            }

            if isConfirmedMutation && (ruleOp == .write || ruleOp == .delete) && !allBookkeeping {
                let episodeRoot = Self.burstEpisodeRoot(
                    workingDirectory: workingDirectory, targetPaths: targetPaths,
                    approvedWorkspaces: policy.approvedWorkspaces, homeDirectory: homeDirectory)
                let canonicalPaths = Set(targetPaths.map { ProtectedPaths.canonicalize($0, homeDirectory: homeDirectory) })
                let hasNewPath = canonicalPaths.contains { signals.recentOSWrites[$0] == nil }
                for path in canonicalPaths { signals.recentOSWrites[path] = (timestamp, episodeRoot) }
                if signals.recentOSWrites.count > 256 {
                    let oldest = signals.recentOSWrites.sorted { $0.value.timestamp < $1.value.timestamp }.prefix(signals.recentOSWrites.count - 256)
                    for (key, _) in oldest { signals.recentOSWrites.removeValue(forKey: key) }
                }
                let totalWrites = signals.recentOSWrites.values.filter { $0.root == episodeRoot }.count
                if hasNewPath && totalWrites >= 20 {
                    let episodeName = URL(fileURLWithPath: episodeRoot).lastPathComponent
                    rawIncidents.append(SecurityIncident(
                        ruleID: "mass-file-modification-burst",
                        policyVersion: policy.policyVersion,
                        agent: agent,
                        sessionID: sessionID,
                        severity: .warning,
                        category: .filesystem,
                        evidenceQuality: .observed,
                        outcome: .observed,
                        actionState: policy.mode == .monitor ? .monitored : .warned,
                        operationLabel: "Bulk file changes (OS)",
                        sourceLabel: "Endpoint Security",
                        title: "High-rate file modification burst",
                        summary: "\(totalWrites) distinct paths modified in \(episodeName.isEmpty ? episodeRoot : episodeName) (\(Int(correlationWindowSeconds))s)",
                        resourceKey: episodeRoot,
                        workspacePath: workingDirectory ?? episodeRoot,
                        firstSeenAt: timestamp,
                        lastSeenAt: timestamp,
                        status: policy.mode == .monitor ? .acknowledged : .unresolved,
                        evidenceEventIDs: []
                    ))
                }
            }
            sessionSignals[sessionKey] = signals
        }

        return ingestIncidents(rawIncidents, policy: policy, now: timestamp)
    }

    /// Evaluates an unhooked Endpoint Security process execution against security rules.
    public func processOSExecObservation(
        agent: AgentKind,
        sessionID: String?,
        executablePath: String,
        commandLine: String?,
        workingDirectory: String?,
        eventID: UUID? = nil,
        timestamp: Date,
        policy: GuardPolicySnapshot,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> CorrelatorOutput {
        guard !policy.isMonitoringPaused else { return CorrelatorOutput() }
        let rawCommand = commandLine ?? executablePath
        let formatted = CommandFormatter.format(rawCommand, workingDirectory: workingDirectory)
        let context = SecurityEvaluationContext(
            agent: agent,
            sessionID: sessionID,
            hookEvent: "EndpointSecurity",
            operation: .execute,
            toolName: URL(fileURLWithPath: executablePath).lastPathComponent,
            workspacePath: workingDirectory,
            targetPaths: formatted.targets,
            rawCommand: rawCommand,
            formattedCommand: formatted,
            eventID: eventID,
            timestamp: timestamp,
            homeDirectory: homeDirectory
        )
        let (_, direct) = SecurityRuleEngine.evaluate(context: context, policy: policy)
        guard let direct else { return CorrelatorOutput() }
        return ingestIncidents([direct], policy: policy, now: timestamp)
    }

    /// Evaluates ES persistence, privacy authorization, privilege escalation, and tampering events.
    public func processNetworkDenial(_ flow: NEFlowObservation, agent: AgentKind, sessionID: String?, policy: GuardPolicySnapshot) -> CorrelatorOutput {
        guard let ruleID = flow.authorizationRuleID, let version = flow.authorizationPolicyVersion else { return CorrelatorOutput() }
        let ts = Date(timeIntervalSince1970: Double(flow.timestampMs) / 1000)
        let resource = flow.remoteEndpoint ?? flow.remoteHostname ?? "Unknown destination"
        let incident = SecurityIncident(ruleID: ruleID, policyVersion: version, agent: agent, sessionID: sessionID,
            severity: .critical, category: .network, evidenceQuality: .observed, outcome: .denied,
            actionState: .blockedByRule, operationLabel: "Network connection", sourceLabel: "Network Filter",
            title: "Network destination blocked", summary: "macOS Network Filter denied a new outbound connection",
            resourceKey: resource, firstSeenAt: ts, lastSeenAt: ts,
            evidenceEventIDs: flow.authorizationEventID.map { [$0] } ?? [])
        return ingestIncidents([incident], policy: policy, now: ts)
    }

    public func processOSSystemSecurityObservation(
        _ obs: ESSystemSecurityObservation,
        agent: AgentKind,
        sessionID: String?,
        eventID: UUID? = nil,
        policy: GuardPolicySnapshot
    ) -> CorrelatorOutput {
        let ts = Date(timeIntervalSince1970: Double(obs.timestampMs) / 1000.0)
        if obs.kind == "auth_denied", let ruleID = obs.authorizationRuleID,
           let version = obs.authorizationPolicyVersion, let operation = obs.authorizationOperation,
           let resource = obs.targetPathOrService {
            let incident = SecurityIncident(
                ruleID: ruleID, policyVersion: version, agent: agent, sessionID: sessionID,
                severity: .critical, category: .agentConfiguration, evidenceQuality: .observed,
                outcome: .denied, actionState: .blockedByRule, operationLabel: operation.rawValue.capitalized,
                sourceLabel: "Endpoint Security", title: "Blocked by Endpoint Security",
                summary: obs.detail ?? "macOS denied the operation", resourceKey: resource,
                firstSeenAt: ts, lastSeenAt: ts, evidenceEventIDs: (obs.authorizationEventID ?? eventID).map { [$0] } ?? []
            )
            return ingestIncidents([incident], policy: policy, now: ts)
        }
        guard !policy.isMonitoringPaused else { return CorrelatorOutput() }
        let ruleID: String
        let title: String
        let category: RuleCategory
        let severity: RuleSeverity
        let opLabel: String

        switch obs.kind {
        case "btm_add", "btm_remove":
            ruleID = "os-btm-persistence"
            title = obs.kind == "btm_add" ? "Background launch item registered" : "Background launch item removed"
            category = .persistence
            severity = .warning
            opLabel = "Persistence change"
        case "tcc_modify":
            ruleID = "os-tcc-modify"
            title = "macOS privacy permission (TCC) modified"
            category = .privacy
            severity = .warning
            opLabel = "Privacy permission change"
        case "sudo", "su", "auth_petition":
            ruleID = "os-privilege-escalation"
            title = "Privilege escalation attempt (\(obs.kind))"
            category = .privileges
            severity = .critical
            opLabel = "Privilege elevation"
        case "signal", "get_task", "get_task_read", "get_task_inspect", "cs_invalidated":
            // Benign read-only inspection (get_task_read / get_task_inspect) NOT targeting AgentStats itself is ordinary OS monitoring, not tampering.
            let components = (obs.targetPathOrService ?? "").lowercased().split(separator: "/")
            let targetsSelf = obs.detail?.hasSuffix("targeting AgentStats") == true || obs.detail?.hasSuffix("on AgentStats") == true || components.contains("agentstats.app") || components.contains("com.agentstats.app.endpoint-security.systemextension") || components.contains("com.agentstats.app.network-filter.systemextension")
            if !targetsSelf {
                // Ordinary process cleanup and inspection remain visible as OS activity.
                guard obs.kind == "get_task" || obs.kind == "cs_invalidated" else { return CorrelatorOutput() }
                let other = SecurityIncident(ruleID: "os-process-security", policyVersion: policy.policyVersion,
                    agent: agent, sessionID: sessionID, severity: .warning, category: .security,
                    evidenceQuality: .observed, outcome: .observed, actionState: policy.mode == .monitor ? .monitored : .warned,
                    operationLabel: "Process security", sourceLabel: "Endpoint Security",
                    title: obs.kind == "get_task" ? "Cross-process task access observed" : "Code signature invalidated",
                    summary: obs.detail ?? obs.actorPath, resourceKey: obs.targetPathOrService,
                    firstSeenAt: ts, lastSeenAt: ts, status: policy.mode == .monitor ? .acknowledged : .unresolved,
                    evidenceEventIDs: eventID.map { [$0] } ?? [])
                return ingestIncidents([other], policy: policy, now: ts)
            }
            ruleID = "os-monitoring-interference"
            title = "Process manipulation / monitoring interference (\(obs.kind))"
            category = .security
            severity = .critical
            opLabel = "Process protection"
        case "gatekeeper_override":
            ruleID = "os-gatekeeper-override"
            title = "Gatekeeper security override"
            category = .security
            severity = .critical
            opLabel = "Security override"
        default:
            return CorrelatorOutput()
        }

        let inc = SecurityIncident(
            ruleID: ruleID,
            policyVersion: policy.policyVersion,
            agent: agent,
            sessionID: sessionID,
            severity: severity,
            category: category,
            evidenceQuality: .observed,
            outcome: .observed,
            actionState: policy.mode == .monitor ? .monitored : .warned,
            operationLabel: opLabel,
            sourceLabel: "Endpoint Security",
            title: title,
            summary: obs.detail ?? obs.targetPathOrService ?? obs.actorPath,
            resourceKey: obs.targetPathOrService ?? obs.actorPath,
            firstSeenAt: ts,
            lastSeenAt: ts,
            status: policy.mode == .monitor ? .acknowledged : .unresolved,
            evidenceEventIDs: eventID.map { [$0] } ?? []
        )
        return ingestIncidents([inc], policy: policy, now: ts)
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
            signals.recentSensitiveReads.removeAll { $0.timestamp < cutoff }

            let reportedSuccess = event.status == .completed && !isBlocked
            let command = event.formattedCommand?.rawRedactedCommand ?? event.argumentsSummary ?? event.summary
            if reportedSuccess, let direct = directIncident,
               ["env-secrets", "ssh-credentials", "cloud-credentials", "keychain-browser-data"].contains(direct.ruleID),
               SecurityEvaluationContext.ruleOperation(category: event.category, toolName: event.toolName) == .read || (event.category == .shell &&
                    CommandRiskAnalyzer.analyze(rawCommand: command, formattedCommand: event.formattedCommand).inferredFileOperation == .read)
            {
                let fallbackTarget = event.fileOperations?.first?.path ?? event.argumentsSummary ?? event.toolName
                signals.recentSensitiveReads.append(SensitiveReadSignal(
                    timestamp: now,
                    resource: direct.resourceKey ?? fallbackTarget,
                    eventID: event.id,
                    processID: event.processID,
                    pidVersion: nil,
                    rootPID: event.processID
                ))
                if signals.recentSensitiveReads.count > 16 {
                    signals.recentSensitiveReads.removeFirst(signals.recentSensitiveReads.count - 16)
                }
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
                    let episodeKey = Self.burstEpisodeRoot(
                        workingDirectory: event.workingDirectory,
                        targetPaths: extractTargetPaths(from: event),
                        approvedWorkspaces: policy.approvedWorkspaces,
                        homeDirectory: FileManager.default.homeDirectoryForCurrentUser
                    )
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
                        resourceKey: episodeKey,
                        workspacePath: event.workingDirectory ?? episodeKey,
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
                    if !incident.summary.isEmpty && incident.ruleID == "mass-file-modification-burst" {
                        existing.summary = incident.summary
                    }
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

    private static func burstEpisodeRoot(
        workingDirectory: String?,
        targetPaths: [String],
        approvedWorkspaces: [WorkspaceException],
        homeDirectory: URL
    ) -> String {
        if let wd = workingDirectory, !wd.isEmpty, targetPaths.allSatisfy({ ProtectedPaths.isPath($0, containedInRoot: wd, homeDirectory: homeDirectory) }) {
            return ProtectedPaths.canonicalize(wd, homeDirectory: homeDirectory)
        }
        let canonical = targetPaths.map { ProtectedPaths.canonicalize($0, homeDirectory: homeDirectory) }
        if let first = canonical.first {
            if let ws = approvedWorkspaces.first(where: {
                $0.isEnabled && ProtectedPaths.isPath(first, containedInRoot: $0.path, homeDirectory: homeDirectory)
            }) {
                return ProtectedPaths.canonicalize(ws.path, homeDirectory: homeDirectory)
            }
            let dirURL = URL(fileURLWithPath: first).deletingLastPathComponent()
            let comps = dirURL.pathComponents.filter { $0 != "/" }
            if comps.count >= 3 {
                return "/" + comps.prefix(4).joined(separator: "/")
            }
            return dirURL.path
        }
        return "workspace"
    }
}
