import Foundation
import CryptoKit

public struct OSObservationMetrics: Equatable, Sendable {
    public var esProcessesIngested: Int = 0
    public var shortLivedProcessesDetected: Int = 0
    public var esFilesIngested: Int = 0
    public var esFilesCorroborated: Int = 0
    public var esFilesUnhookedRecorded: Int = 0
    public var esShellsCorroborated: Int = 0
    public var esSecurityEventsObserved: Int = 0
    public var neFlowsIngested: Int = 0
    public var neFlowsWithHostname: Int = 0
    public var neShortLivedFlowsDetected: Int = 0
    public var audioObservationsRecorded: Int = 0

    public init() {}

    public mutating func accumulate(_ other: OSObservationMetrics) {
        esProcessesIngested += other.esProcessesIngested
        shortLivedProcessesDetected += other.shortLivedProcessesDetected
        esFilesIngested += other.esFilesIngested
        esFilesCorroborated += other.esFilesCorroborated
        esFilesUnhookedRecorded += other.esFilesUnhookedRecorded
        esShellsCorroborated += other.esShellsCorroborated
        esSecurityEventsObserved += other.esSecurityEventsObserved
        neFlowsIngested += other.neFlowsIngested
        neFlowsWithHostname += other.neFlowsWithHostname
        neShortLivedFlowsDetected += other.neShortLivedFlowsDetected
        audioObservationsRecorded += other.audioObservationsRecorded
    }
}

public struct OSCorrelationOutput: Sendable {
    public let historyItems: [ActivityHistoryItem]
    public let incidents: [SecurityIncident]
    public let shouldNotify: Bool
    public let observedSessionIDsByAgent: [AgentKind: Set<String>]
    public let corroboratedToolCallKeys: [String]
    public let metrics: OSObservationMetrics

    public init(
        historyItems: [ActivityHistoryItem] = [],
        incidents: [SecurityIncident] = [],
        shouldNotify: Bool = false,
        observedSessionIDsByAgent: [AgentKind: Set<String>] = [:],
        corroboratedToolCallKeys: [String] = [],
        metrics: OSObservationMetrics = OSObservationMetrics()
    ) {
        self.historyItems = historyItems
        self.incidents = incidents
        self.shouldNotify = shouldNotify
        self.observedSessionIDsByAgent = observedSessionIDsByAgent
        self.corroboratedToolCallKeys = corroboratedToolCallKeys
        self.metrics = metrics
    }
}

/// Correlates Endpoint Security (`ESObservationBatch`), Network Extension (`NEFlowBatch`), and
/// Core Audio (`OSAudioObservation`) evidence against active sessions, tool calls, and `ActivityCorrelator`.
/// Separates deduplication, correlation, and provenance confidence without inflating `totalCallsToday`.
public final class OSObservationCorrelator: @unchecked Sendable {
    private struct ProcKey: Hashable {
        let pid: Int32
        let pidVersion: Int32
    }

    private struct ExecMetadata {
        let agent: AgentKind
        let rootPID: Int32
        let executablePath: String
        let commandLine: String?
        let workingDirectory: String?
        let startedAtMs: Int64
    }

    private struct FileDebounceState {
        var lastTimestampMs: Int64
        var count: Int
    }

    private let lock = NSLock()
    private var execByProcKey: [ProcKey: ExecMetadata] = [:]
    private var rootPIDByChildKey: [ProcKey: Int32] = [:]
    private var recentFileDebounce: [String: FileDebounceState] = [:]
    private var recentFlowBuckets: [String: Int64] = [:]
    private var totalMetrics = OSObservationMetrics()

    private static let maxExecCache = 2048
    private static let maxBucketCache = 2048

    public init() {}

    private static func observationID(_ key: String) -> UUID {
        var bytes = Array(SHA256.hash(data: Data(key.utf8)).prefix(16))
        bytes[6] = (bytes[6] & 0x0f) | 0x80
        bytes[8] = (bytes[8] & 0x3f) | 0x80
        return UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
    }

    public func cumulativeMetrics() -> OSObservationMetrics {
        lock.withLock { totalMetrics }
    }

    public func reset() {
        lock.withLock {
            execByProcKey.removeAll()
            rootPIDByChildKey.removeAll()
            recentFileDebounce.removeAll()
            recentFlowBuckets.removeAll()
            totalMetrics = OSObservationMetrics()
        }
    }

    public func process(
        esBatch: ESObservationBatch?,
        neBatch: NEFlowBatch?,
        audioObservations: [OSAudioObservation] = [],
        snapshot: EventStoreSnapshot,
        processSnapshots: [AgentKind: AgentProcessSnapshot],
        disabledAgents: Set<AgentKind>,
        policy: GuardPolicySnapshot,
        correlator: ActivityCorrelator,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        now: Date = Date()
    ) -> OSCorrelationOutput {
        var historyItems: [ActivityHistoryItem] = []
        var incidents: [SecurityIncident] = []
        var shouldNotify = false
        var observedSessions: [AgentKind: Set<String>] = [:]
        var corroboratedKeys: [String] = []
        var corroboratedKeySet: Set<String> = []
        var batchMetrics = OSObservationMetrics()

        func recordCorroboratedTool(_ event: ToolEvent) {
            let key: String = {
                if let callID = event.toolCallID, !callID.isEmpty {
                    return ActivityHistoryItem.toolKey(agent: event.agent, sessionID: event.sessionID, callID: callID)
                }
                return "tool|\(event.id.uuidString)"
            }()
            if corroboratedKeySet.insert(key).inserted {
                corroboratedKeys.append(key)
            }
        }

        let recentEvents = snapshot.activeCalls + snapshot.recentEvents
        let agentByPID: [Int32: AgentKind] = {
            var map: [Int32: AgentKind] = [:]
            for (agent, snap) in processSnapshots {
                for p in snap.allObservedProcesses {
                    map[p.pid] = agent
                }
            }
            return map
        }()

        // 1. Endpoint Security Process Lineage & Short-Lived Executions
        if let esBatch, !esBatch.processEvents.isEmpty {
            for obs in esBatch.processEvents {
                guard let agentRaw = obs.agent,
                      let agent = AgentKind(rawValue: agentRaw),
                      !disabledAgents.contains(agent) else { continue }
                batchMetrics.esProcessesIngested += 1

                let key = ProcKey(pid: obs.pid, pidVersion: obs.pidVersion)
                if obs.rootPID > 0 {
                    lock.withLock {
                        if rootPIDByChildKey.count >= Self.maxExecCache {
                            rootPIDByChildKey.removeAll(keepingCapacity: true)
                        }
                        rootPIDByChildKey[key] = obs.rootPID
                    }
                }

                let execName = URL(fileURLWithPath: obs.executablePath).lastPathComponent
                let cachedCmd = lock.withLock { execByProcKey[key]?.commandLine }
                let resolvedCmd = obs.commandLine ?? cachedCmd

                if ProcessMonitor.isRuntimeHelperProcess(name: execName, executablePath: obs.executablePath, commandLine: resolvedCmd) {
                    continue
                }

                if obs.eventKind == "exec" {
                    lock.withLock {
                        if execByProcKey.count >= Self.maxExecCache {
                            let oldest = execByProcKey.sorted { $0.value.startedAtMs < $1.value.startedAtMs }.prefix(256)
                            for (k, _) in oldest { execByProcKey.removeValue(forKey: k) }
                        }
                        execByProcKey[key] = ExecMetadata(
                            agent: agent,
                            rootPID: obs.rootPID,
                            executablePath: obs.executablePath,
                            commandLine: obs.commandLine,
                            workingDirectory: obs.workingDirectory,
                            startedAtMs: obs.startedAtMs ?? obs.timestampMs
                        )
                    }
                    continue
                }

                guard obs.eventKind == "exit" else { continue }
                let meta = lock.withLock { execByProcKey.removeValue(forKey: key) }

                // Skip root host launches (e.g. Electron app window); record child commands & sub-workers.
                guard obs.pid != obs.rootPID, obs.rootPID > 0 else { continue }

                let startedAtMs = obs.startedAtMs ?? meta?.startedAtMs ?? obs.timestampMs
                let durationSec = max(0, Double(obs.timestampMs - startedAtMs) / 1000.0)
                if durationSec < 1.2 {
                    batchMetrics.shortLivedProcessesDetected += 1
                }

                let workingDir = meta?.workingDirectory
                let cmdLine = meta?.commandLine.map {
                    SecretRedactor.redact(SecretRedactor.sanitizeSensitiveCommand($0), maxLength: 280)
                }
                let timestamp = Date(timeIntervalSince1970: Double(startedAtMs) / 1000.0)
                let completedAt = Date(timeIntervalSince1970: Double(obs.timestampMs) / 1000.0)

                // Separate correlation from suppression:
                // Only skip emitting a separate row when this exec is the EXACT wrapping hook shell (`-c <cmd>`) itself;
                // never swallow subcommands (`curl`, `git`, `python3`) spawned inside a compound shell command!
                let shellMatch = findExactHookShellMatch(
                    agent: agent,
                    pid: obs.pid,
                    parentPID: obs.parentPID,
                    executablePath: obs.executablePath,
                    commandLine: cmdLine,
                    at: timestamp,
                    recentEvents: recentEvents
                )
                if let exactMatchedTool = shellMatch.exactOuterWrapperMatch {
                    batchMetrics.esShellsCorroborated += 1
                    recordCorroboratedTool(exactMatchedTool)
                    continue
                }

                let attribution = resolveSessionAttribution(
                    agent: agent,
                    rootPID: obs.rootPID,
                    pathOrCwd: workingDir ?? obs.executablePath,
                    recentEvents: recentEvents,
                    snapshot: snapshot,
                    homeDirectory: homeDirectory
                )
                if let sid = attribution.sessionID {
                    observedSessions[agent, default: []].insert(sid)
                }

                let formatted = CommandFormatter.format(
                    cmdLine ?? obs.executablePath,
                    workingDirectory: workingDir
                )
                let agentConf: AttributionConfidence = obs.parentPIDVersion > 0 ? .exactLineage : .seededTree
                let eventKey = "es-proc|\(agent.rawValue)|\(obs.pid)|\(obs.pidVersion)"
                let eventID = Self.observationID(eventKey)
                let item = ActivityHistoryItem(
                    id: eventID.uuidString,
                    idempotencyKey: eventKey,
                    recordKind: .processObservation,
                    timestamp: timestamp,
                    completedAt: completedAt,
                    duration: durationSec,
                    agent: agent,
                    sessionID: attribution.sessionID ?? "os-\(agent.rawValue)",
                    workingDirectory: workingDir,
                    category: .shell,
                    toolName: execName.isEmpty ? "process" : execName,
                    title: formatted.displaySummary,
                    summary: cmdLine ?? SecretRedactor.shortenPath(obs.executablePath),
                    argumentsSummary: cmdLine,
                    status: obs.exitCode.map { $0 == 0 ? .completed : .failed } ?? .unknown,
                    source: .processObservation,
                    severity: .normal,
                    executable: obs.executablePath,
                    exitCode: obs.exitCode.map(Int.init),
                    processID: obs.pid,
                    verificationState: .osObserved,
                    agentConfidence: agentConf,
                    sessionConfidence: attribution.confidence,
                    parentToolCallID: shellMatch.enclosingToolCall?.toolCallID
                )
                historyItems.append(item)
                if let parentTool = shellMatch.enclosingToolCall {
                    recordCorroboratedTool(parentTool)
                }

                let secOut = correlator.processOSExecObservation(
                    agent: agent,
                    sessionID: attribution.sessionID,
                    executablePath: obs.executablePath,
                    commandLine: cmdLine,
                    workingDirectory: workingDir,
                    eventID: eventID,
                    timestamp: timestamp,
                    policy: policy,
                    homeDirectory: homeDirectory
                )
                if !secOut.incidentsToPersist.isEmpty {
                    incidents.append(contentsOf: secOut.incidentsToPersist)
                    shouldNotify = shouldNotify || secOut.shouldNotifyUser
                }
            }
        }

        // 2. Endpoint Security Filesystem & Permission Observations
        if let esBatch, !esBatch.fileEvents.isEmpty {
            struct RoutineBatchGroupKey: Hashable {
                let agent: AgentKind
                let sessionID: String
                let pid: Int32
                let operation: FileOperationKind
                let operationName: String
                let parentDir: String
                let incidentID: String?
            }
            var routineByKey: [RoutineBatchGroupKey: [(item: ActivityHistoryItem, obsCount: Int)]] = [:]
            var routineKeyOrder: [RoutineBatchGroupKey] = []

            for obs in esBatch.fileEvents {
                guard let agentRaw = obs.agent,
                      let agent = AgentKind(rawValue: agentRaw),
                      !disabledAgents.contains(agent) else { continue }
                batchMetrics.esFilesIngested += 1

                let (opKind, ruleOpOverride, displayPrefix) = mapFileOperation(obs.operation)
                let targetPath = obs.destinationPath ?? obs.path
                let canonicalTarget = ProtectedPaths.canonicalize(targetPath, homeDirectory: homeDirectory)
                let canonicalSource = ProtectedPaths.canonicalize(obs.path, homeDirectory: homeDirectory)
                let ts = Date(timeIntervalSince1970: Double(obs.timestampMs) / 1000.0)

                // Check cross-source match against recent hook/log file tool calls (for mutations/reads).
                if ruleOpOverride == nil,
                   let matchedTool = findMatchingToolFileOperation(
                       agent: agent,
                       operation: opKind,
                       canonicalPaths: [canonicalTarget, canonicalSource],
                       at: ts,
                       recentEvents: recentEvents,
                       homeDirectory: homeDirectory
                   ) {
                    batchMetrics.esFilesCorroborated += 1
                    recordCorroboratedTool(matchedTool)
                    continue
                }

                let attribution = resolveSessionAttribution(
                    agent: agent,
                    rootPID: obs.rootPID,
                    pathOrCwd: canonicalTarget,
                    recentEvents: recentEvents,
                    snapshot: snapshot,
                    homeDirectory: homeDirectory
                )
                if let sid = attribution.sessionID {
                    observedSessions[agent, default: []].insert(sid)
                }

                let workspaceRoot = attribution.sessionID.flatMap { sid in
                    (snapshot.sessionsByAgent[agent] ?? []).first(where: { $0.sessionID == sid })?.workspacePath
                }
                let actorExecutable = lock.withLock {
                    execByProcKey[ProcKey(pid: obs.pid, pidVersion: obs.pidVersion)]?.executablePath
                }
                let pathsForEval = canonicalSource == canonicalTarget
                    ? [canonicalTarget]
                    : [canonicalSource, canonicalTarget]

                let eventKey = "es-file|\(agent.rawValue)|\(obs.pid)|\(obs.pidVersion)|\(obs.seq)|\(obs.operation)|\(canonicalTarget)|ts|\(obs.timestampMs)"
                let eventID = Self.observationID(eventKey)
                // Always evaluate security rules BEFORE routine observation compaction.
                let secOut = correlator.processOSFileObservation(
                    agent: agent,
                    sessionID: attribution.sessionID,
                    operation: opKind,
                    targetPaths: pathsForEval,
                    workingDirectory: workspaceRoot,
                    actorExecutable: actorExecutable,
                    processID: obs.pid,
                    pidVersion: obs.pidVersion,
                    rootPID: obs.rootPID,
                    eventID: eventID,
                    isConfirmedMutation: obs.operation != "open_write" && obs.operation != "mmap_write",
                    timestamp: ts,
                    policy: policy,
                    homeDirectory: homeDirectory
                )
                if !secOut.incidentsToPersist.isEmpty {
                    incidents.append(contentsOf: secOut.incidentsToPersist)
                    shouldNotify = shouldNotify || secOut.shouldNotifyUser
                }

                let outsideWorkspace = workspaceRoot.map {
                    !ProtectedPaths.isPath(canonicalTarget, containedInRoot: $0, homeDirectory: homeDirectory)
                } ?? false
                let directIncident = secOut.incidentsToPersist.first { $0.ruleID != "mass-file-modification-burst" }
                let isRoutine = !obs.isSensitivePath && !outsideWorkspace && directIncident == nil

                if isRoutine {
                    // Post-security 5-second per-(agent, pid, pidVersion, operation, canonicalTarget) coalescing
                    let debounceKey = "\(agent.rawValue)|\(obs.pid)|\(obs.pidVersion)|\(obs.operation)|\(canonicalTarget)"
                    let shouldSkipDuplicate: Bool = lock.withLock {
                        if let existing = recentFileDebounce[debounceKey],
                           abs(obs.timestampMs - existing.lastTimestampMs) < 5_000 {
                            recentFileDebounce[debounceKey] = FileDebounceState(
                                lastTimestampMs: max(existing.lastTimestampMs, obs.timestampMs),
                                count: existing.count + 1
                            )
                            return true
                        }
                        if recentFileDebounce.count >= Self.maxBucketCache {
                            let cutoff = obs.timestampMs - 30_000
                            recentFileDebounce = recentFileDebounce.filter { $0.value.lastTimestampMs >= cutoff }
                        }
                        recentFileDebounce[debounceKey] = FileDebounceState(lastTimestampMs: obs.timestampMs, count: 1)
                        return false
                    }
                    if shouldSkipDuplicate { continue }
                }

                batchMetrics.esFilesUnhookedRecorded += 1

                let fileRec = FileOperationRecord(
                    path: canonicalTarget,
                    rawPath: targetPath,
                    operation: opKind,
                    isOutsideWorkspace: outsideWorkspace
                )
                let fileName = URL(fileURLWithPath: canonicalTarget).lastPathComponent
                let summaryDetail = [obs.detail, SecretRedactor.shortenPath(canonicalTarget)]
                    .compactMap { $0 }
                    .joined(separator: " · ")

                let item = ActivityHistoryItem(
                    id: eventID.uuidString,
                    idempotencyKey: eventKey,
                    recordKind: .processObservation,
                    timestamp: ts,
                    completedAt: ts,
                    agent: agent,
                    sessionID: attribution.sessionID ?? "os-\(agent.rawValue)",
                    workingDirectory: workspaceRoot,
                    category: .file,
                    toolName: "os_file_\(obs.operation)",
                    title: "\(displayPrefix ?? opKind.displayVerb) \(fileName.isEmpty ? canonicalTarget : fileName)",
                    summary: summaryDetail,
                    status: .completed,
                    source: .processObservation,
                    severity: secOut.incidentsToPersist.map { SecuritySeverity(rawValue: $0.severity.rank) ?? .normal }.max() ?? (obs.isSensitivePath ? .warning : .normal),
                    incidentID: directIncident?.incidentID ?? secOut.incidentsToPersist.first?.incidentID,
                    fileOperations: [fileRec],
                    executable: actorExecutable,
                    processID: obs.pid,
                    verificationState: .osObserved,
                    agentConfidence: .exactLineage,
                    sessionConfidence: attribution.confidence,
                    supportingObservationCount: 1
                )

                if isRoutine {
                    let parentDir = URL(fileURLWithPath: canonicalTarget).deletingLastPathComponent().path
                    let groupKey = RoutineBatchGroupKey(
                        agent: agent,
                        sessionID: item.sessionID,
                        pid: obs.pid,
                        operation: opKind,
                        operationName: obs.operation,
                        parentDir: parentDir,
                        incidentID: item.incidentID
                    )
                    if routineByKey[groupKey] == nil { routineKeyOrder.append(groupKey) }
                    routineByKey[groupKey, default: []].append((item, 1))
                } else {
                    historyItems.append(item)
                }
            }

            // Compact repetitive routine batch operations (>= 4 in the same directory) while preserving counts & sample paths.
            for groupKey in routineKeyOrder {
                guard let entries = routineByKey[groupKey], !entries.isEmpty else { continue }
                if entries.count < 4 {
                    historyItems.append(contentsOf: entries.map(\.item))
                } else if let first = entries.first?.item {
                    let totalCount = entries.reduce(0) { $0 + $1.obsCount }
                    let dirName = URL(fileURLWithPath: groupKey.parentDir).lastPathComponent
                    let sampleOps = Array(entries.prefix(4).flatMap(\.item.fileOperations))
                    let compacted = ActivityHistoryItem(
                        id: first.id,
                        idempotencyKey: first.idempotencyKey,
                        recordKind: .processObservation,
                        timestamp: entries.first?.item.timestamp ?? first.timestamp,
                        completedAt: entries.last?.item.timestamp ?? first.completedAt,
                        agent: first.agent,
                        sessionID: first.sessionID,
                        workingDirectory: first.workingDirectory,
                        category: .file,
                        toolName: first.toolName,
                        title: "\(mapFileOperation(groupKey.operationName).label ?? groupKey.operation.displayVerb) \(totalCount) files in \(dirName.isEmpty ? groupKey.parentDir : dirName)",
                        summary: "\(SecretRedactor.shortenPath(groupKey.parentDir)) (\(totalCount) operations)",
                        status: .completed,
                        source: .processObservation,
                        severity: first.severity,
                        incidentID: first.incidentID,
                        fileOperations: sampleOps,
                        executable: first.executable,
                        processID: first.processID,
                        verificationState: .osObserved,
                        agentConfidence: first.agentConfidence,
                        sessionConfidence: first.sessionConfidence,
                        supportingObservationCount: totalCount
                    )
                    historyItems.append(compacted)
                }
            }
        }

        // 3. Endpoint Security Persistence, Privacy (TCC), Privilege & Tampering Observations
        if let esBatch, !esBatch.securityEvents.isEmpty {
            for secEvent in esBatch.securityEvents {
                let agent: AgentKind
                if let raw = secEvent.agent, let resolved = AgentKind(rawValue: raw) {
                    guard secEvent.kind == "auth_denied" || !disabledAgents.contains(resolved) else { continue }
                    agent = resolved
                } else {
                    agent = .other
                }
                batchMetrics.esSecurityEventsObserved += 1

                let ts = Date(timeIntervalSince1970: Double(secEvent.timestampMs) / 1000.0)
                let attribution = agent != .other
                    ? resolveSessionAttribution(agent: agent, rootPID: secEvent.pid, pathOrCwd: secEvent.targetPathOrService, recentEvents: recentEvents, snapshot: snapshot, homeDirectory: homeDirectory)
                    : (sessionID: nil, confidence: .ambiguousAgentPool)
                if let sid = attribution.sessionID, agent != .other {
                    observedSessions[agent, default: []].insert(sid)
                }

                let eventKey = "es-sec|\(secEvent.kind)|\(secEvent.pid)|\(secEvent.pidVersion)|\(secEvent.seq)|ts|\(secEvent.timestampMs)"
                let eventID = secEvent.authorizationEventID ?? Self.observationID(eventKey)
                let secOut = correlator.processOSSystemSecurityObservation(
                    secEvent,
                    agent: agent,
                    sessionID: attribution.sessionID,
                    eventID: eventID,
                    policy: policy
                )

                let item = ActivityHistoryItem(
                    id: eventID.uuidString,
                    idempotencyKey: eventKey,
                    recordKind: .processObservation,
                    timestamp: ts,
                    completedAt: ts,
                    agent: agent,
                    sessionID: attribution.sessionID ?? "os-\(agent.rawValue)",
                    category: .systemSecurity,
                    toolName: "os_\(secEvent.kind)",
                    title: securityTitle(for: secEvent),
                    summary: secEvent.kind == "auth_denied"
                        ? [secEvent.detail, secEvent.targetPathOrService].compactMap { $0 }.joined(separator: " · ")
                        : secEvent.detail ?? secEvent.targetPathOrService ?? SecretRedactor.shortenPath(secEvent.actorPath),
                    status: secEvent.kind == "auth_denied" ? .failed : .completed,
                    source: .processObservation,
                    severity: secEvent.kind == "auth_denied" ? .critical : (secOut.incidentsToPersist.map { SecuritySeverity(rawValue: $0.severity.rank) ?? .normal }.max() ?? .normal),
                    isBlocked: secEvent.kind == "auth_denied",
                    ruleID: secEvent.authorizationRuleID,
                    incidentID: secOut.incidentsToPersist.first?.incidentID,
                    executable: secEvent.actorPath,
                    processID: secEvent.pid,
                    verificationState: .osObserved,
                    agentConfidence: agent == .other ? .bundleAmbiguous : .exactLineage,
                    sessionConfidence: attribution.confidence
                )
                historyItems.append(item)

                if !secOut.incidentsToPersist.isEmpty {
                    incidents.append(contentsOf: secOut.incidentsToPersist)
                    shouldNotify = shouldNotify || secOut.shouldNotifyUser
                }
            }
        }

        // 4. Network Extension Flow Attribution & Short-Lived Socket Detection
        if let neBatch, !neBatch.flows.isEmpty {
            let activeLibprocKeys: Set<String> = Set(
                processSnapshots.flatMap { agent, snap in
                    snap.networkConnections.filter(\.isActive).map { conn in
                        "\(agent.rawValue)|\(conn.pid)|\(SocketTracker.normalizeIPAddress(conn.remoteAddress)):\(conn.remotePort)"
                    }
                }
            )

            for flow in neBatch.flows {
                guard let agentRaw = flow.agent,
                      let agent = AgentKind(rawValue: agentRaw),
                      flow.authorizationRuleID != nil || !disabledAgents.contains(agent) else { continue }
                batchMetrics.neFlowsIngested += 1
                if flow.remoteHostname?.isEmpty == false {
                    batchMetrics.neFlowsWithHostname += 1
                }

                let parsed = SocketTracker.parseEndpoint(flow.remoteEndpoint)
                let address = parsed.address ?? flow.remoteHostname ?? "unknown"
                let port = parsed.port
                let destClass: DestinationClass = {
                    if let ip = parsed.address {
                        let cls = SocketClassifier.classifyIP(ip)
                        if cls != .unknown { return cls }
                    }
                    if let host = flow.remoteHostname?.lowercased() {
                        if host == "localhost" || host.hasSuffix(".local") { return .loopback }
                        return .publicInternet
                    }
                    return .unknown
                }()

                let endpointDesc = address.contains(":") ? "[\(address)]:\(port)" : "\(address):\(port)"
                if flow.authorizationRuleID == nil && !activeLibprocKeys.contains("\(agent.rawValue)|\(flow.sourcePID)|\(endpointDesc)") {
                    batchMetrics.neShortLivedFlowsDetected += 1
                }

                let ts = Date(timeIntervalSince1970: Double(flow.timestampMs) / 1000.0)
                let rootPID = lock.withLock {
                    rootPIDByChildKey[ProcKey(pid: flow.sourcePID, pidVersion: flow.sourcePIDVersion)] ?? flow.appPID
                }
                let attribution = resolveSessionAttribution(
                    agent: agent,
                    rootPID: rootPID,
                    pathOrCwd: nil,
                    recentEvents: recentEvents,
                    snapshot: snapshot,
                    homeDirectory: homeDirectory
                )
                if let sid = attribution.sessionID {
                    observedSessions[agent, default: []].insert(sid)
                }

                if let ruleID = flow.authorizationRuleID, flow.authorizationPolicyVersion != nil {
                    let blocked = correlator.processNetworkDenial(flow, agent: agent, sessionID: attribution.sessionID, policy: policy)
                    incidents.append(contentsOf: blocked.incidentsToPersist)
                    shouldNotify = shouldNotify || blocked.shouldNotifyUser
                    historyItems.append(ActivityHistoryItem(
                        id: flow.authorizationEventID?.uuidString ?? "ne-denied-\(flow.sourcePID)-\(flow.sourcePIDVersion)-\(flow.seq)-\(flow.timestampMs)",
                        idempotencyKey: "ne-denied|\(flow.sourcePID)|\(flow.sourcePIDVersion)|\(flow.seq)|\(flow.timestampMs)",
                        recordKind: .socketObservation, timestamp: ts, completedAt: ts, agent: agent,
                        sessionID: attribution.sessionID ?? "os-\(agent.rawValue)", category: .web,
                        toolName: "network_blocked", title: "Network destination blocked", summary: flow.remoteEndpoint ?? flow.remoteHostname ?? "Unknown destination",
                        status: .failed, source: .processObservation, severity: .critical, isBlocked: true,
                        ruleID: ruleID, incidentID: blocked.incidentsToPersist.first?.incidentID, domain: flow.remoteHostname,
                        endpoint: endpointDesc, destinationClass: destClass, processID: flow.sourcePID,
                        verificationState: .osObserved, agentConfidence: .exactLineage, sessionConfidence: attribution.confidence))
                    continue
                }

                if destClass == .publicInternet {
                    let minuteBucket = flow.timestampMs / 60_000
                    let hostOrAddr = flow.remoteHostname ?? address
                    let dedupKey = "\(agent.rawValue)|\(flow.sourcePID)|\(flow.sourcePIDVersion)|\(flow.socketProtocol)|\(flow.direction)|\(hostOrAddr):\(port)|\(minuteBucket)"
                    let isNewFlowBucket: Bool = lock.withLock {
                        if recentFlowBuckets[dedupKey] != nil { return false }
                        if recentFlowBuckets.count >= Self.maxBucketCache {
                            let cutoff = flow.timestampMs - 120_000
                            recentFlowBuckets = recentFlowBuckets.filter { $0.value >= cutoff }
                            if recentFlowBuckets.count >= Self.maxBucketCache {
                                for (key, _) in recentFlowBuckets.sorted(by: { $0.value < $1.value }).prefix(512) {
                                    recentFlowBuckets.removeValue(forKey: key)
                                }
                            }
                        }
                        recentFlowBuckets[dedupKey] = flow.timestampMs
                        return true
                    }

                    let eventKey = "ne-flow|\(dedupKey)"
                    let eventID = Self.observationID(eventKey)
                    let hasMetricsUpdate = (flow.totalBytes != nil || flow.durationMs != nil)
                    if isNewFlowBucket || hasMetricsUpdate {
                        let protoName = flow.socketProtocol == IPPROTO_UDP ? "UDP" : "TCP"
                        let titleHost = flow.remoteHostname ?? endpointDesc
                        let item = ActivityHistoryItem(
                            id: eventID.uuidString,
                            idempotencyKey: eventKey,
                            recordKind: .socketObservation,
                            timestamp: ts,
                            completedAt: flow.durationMs.map { ts.addingTimeInterval(Double($0) / 1000.0) } ?? ts,
                            duration: flow.durationMs.map { Double($0) / 1000.0 },
                            agent: agent,
                            sessionID: attribution.sessionID ?? "os-\(agent.rawValue)",
                            category: .web,
                            toolName: "network_flow",
                            title: "\(flow.direction == "inbound" ? "Inbound" : "Outbound") \(protoName) · \(titleHost)",
                            summary: flow.remoteHostname.map { "\($0) (\(endpointDesc))" } ?? endpointDesc,
                            status: .completed,
                            source: .processObservation,
                            severity: .normal,
                            domain: flow.remoteHostname,
                            endpoint: endpointDesc,
                            destinationClass: destClass,
                            processID: flow.sourcePID,
                            verificationState: .osObserved,
                            agentConfidence: flow.sourcePIDVersion > 0 ? .exactLineage : .seededTree,
                            sessionConfidence: attribution.confidence,
                            observedByteCount: flow.totalBytes
                        )
                        historyItems.append(item)
                    }

                    if isNewFlowBucket {
                        let protoName = flow.socketProtocol == IPPROTO_UDP ? "UDP" : "TCP"
                        let conn = ObservedNetworkConnection(
                            pid: flow.sourcePID,
                            processName: "PID \(flow.sourcePID)",
                            protocolName: protoName,
                            remoteAddress: address,
                            remotePort: port,
                            state: "OBSERVED (NE)",
                            destinationClass: destClass,
                            direction: flow.direction == "inbound" ? .inbound : .outbound,
                            firstObservedAt: ts,
                            lastObservedAt: ts,
                            isActive: false,
                            hostname: flow.remoteHostname,
                            bytesCount: flow.totalBytes
                        )
                        let netOut = correlator.processNewPublicSocket(
                            conn,
                            agent: agent,
                            policy: policy,
                            processStarts: [:],
                            sourcePIDVersion: flow.sourcePIDVersion,
                            rootPID: rootPID,
                            sessionID: attribution.sessionID,
                            sourceHookEvent: "NetworkFilter",
                            eventID: eventID,
                            now: now
                        )
                        if !netOut.incidentsToPersist.isEmpty {
                            incidents.append(contentsOf: netOut.incidentsToPersist)
                            shouldNotify = shouldNotify || netOut.shouldNotifyUser
                        }
                    }
                }
            }
        }

        // 5. Core Audio Process I/O Observations (Active Input / Output Streams, No Samples)
        for audio in audioObservations {
            guard let agent = agentByPID[audio.pid], !disabledAgents.contains(agent) else { continue }
            batchMetrics.audioObservationsRecorded += 1
            let attribution = resolveSessionAttribution(
                agent: agent,
                rootPID: audio.pid,
                pathOrCwd: nil,
                recentEvents: recentEvents,
                snapshot: snapshot,
                homeDirectory: homeDirectory
            )
            if let sid = attribution.sessionID {
                observedSessions[agent, default: []].insert(sid)
            }
            let tsMs = Int64((audio.timestamp.timeIntervalSince1970 * 1000.0).rounded())
            let item = ActivityHistoryItem(
                id: "audio-\(agent.rawValue)-\(audio.pid)-\(audio.direction.rawValue)-\(tsMs)",
                idempotencyKey: "audio|\(agent.rawValue)|\(audio.pid)|\(audio.direction.rawValue)|\(tsMs)",
                recordKind: .processObservation,
                timestamp: audio.timestamp,
                completedAt: audio.timestamp,
                agent: agent,
                sessionID: attribution.sessionID ?? "os-\(agent.rawValue)",
                category: .media,
                toolName: "coreaudio_\(audio.direction.rawValue)",
                title: audio.direction.displayTitle,
                summary: audio.bundleID.map { "\(audio.direction.detailLabel) · \($0)" } ?? audio.direction.detailLabel,
                status: .completed,
                source: .processObservation,
                severity: audio.direction == .input ? .notice : .normal,
                processID: audio.pid,
                verificationState: .osObserved,
                agentConfidence: .seededTree,
                sessionConfidence: attribution.confidence
            )
            historyItems.append(item)
        }

        lock.withLock {
            totalMetrics.accumulate(batchMetrics)
        }

        // Collapse repeated in-batch updates of the same incidentID down to its latest state.
        var latestIncidentsByID: [String: SecurityIncident] = [:]
        var incidentOrder: [String] = []
        for inc in incidents {
            if latestIncidentsByID[inc.incidentID] == nil {
                incidentOrder.append(inc.incidentID)
            }
            latestIncidentsByID[inc.incidentID] = inc
        }
        let dedupedIncidents = incidentOrder.compactMap { latestIncidentsByID[$0] }

        return OSCorrelationOutput(
            historyItems: historyItems,
            incidents: dedupedIncidents,
            shouldNotify: shouldNotify,
            observedSessionIDsByAgent: observedSessions,
            corroboratedToolCallKeys: corroboratedKeys,
            metrics: batchMetrics
        )
    }

    // MARK: - Attribution & Cross-Source Verification Helpers

    private func resolveSessionAttribution(
        agent: AgentKind,
        rootPID: Int32,
        pathOrCwd: String?,
        recentEvents: [ToolEvent],
        snapshot: EventStoreSnapshot,
        homeDirectory: URL
    ) -> (sessionID: String?, confidence: AttributionConfidence) {
        let activeSessions = (snapshot.sessionsByAgent[agent] ?? []).filter {
            $0.lifecycleState.isOpen
        }
        guard !activeSessions.isEmpty else { return (nil, .ambiguousAgentPool) }
        let activeIDs = Set(activeSessions.map(\.sessionID))

        // 1. Check if hook/forwarder-captured PID uniquely anchors a single active session.
        if rootPID > 0 {
            let pidMatchedSessions = Set(
                recentEvents
                    .filter { $0.agent == agent && $0.processID == rootPID && activeIDs.contains($0.sessionID) }
                    .map(\.sessionID)
            )
            if pidMatchedSessions.count == 1, let sid = pidMatchedSessions.first {
                return (sid, .anchoredByPID)
            }
        }

        // 2. Check canonical workspace match across active sessions.
        if let pathOrCwd, !pathOrCwd.isEmpty {
            let matching = activeSessions.filter { session in
                guard let wd = session.workspacePath, !wd.isEmpty else { return false }
                return ProtectedPaths.isPath(pathOrCwd, containedInRoot: wd, homeDirectory: homeDirectory)
            }
            if matching.count == 1 {
                return (matching[0].sessionID, .anchoredByWorkspace)
            }
        }

        // 3. Only use singleActiveSession when target path is empty or unanchored — never claim conclusive certainty!
        if activeSessions.count == 1 {
            let only = activeSessions[0]
            if let pathOrCwd, !pathOrCwd.isEmpty, let wd = only.workspacePath, !wd.isEmpty {
                let inside = ProtectedPaths.isPath(pathOrCwd, containedInRoot: wd, homeDirectory: homeDirectory)
                if !inside {
                    // Explicit amendment: don't blindly attribute outside-workspace OS events to an unrelated session.
                    return (nil, .ambiguousAgentPool)
                }
            }
            return (only.sessionID, .singleActiveSession)
        }

        return (nil, .ambiguousAgentPool)
    }

    private func findExactHookShellMatch(
        agent: AgentKind,
        pid: Int32,
        parentPID: Int32,
        executablePath: String,
        commandLine: String?,
        at timestamp: Date,
        recentEvents: [ToolEvent]
    ) -> (exactOuterWrapperMatch: ToolEvent?, enclosingToolCall: ToolEvent?) {
        let execBase = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        let cmdLower = (commandLine ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let unwrappedCmd: String = {
            if ["zsh", "sh", "bash", "fish"].contains(execBase) {
                return CommandFormatter.unwrapShellWrapper(commandLine ?? "")
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
            }
            return cmdLower
        }()

        var enclosing: ToolEvent?
        for event in recentEvents where event.agent == agent && event.category == .shell {
            let start = event.timestamp
            let end = event.completedAt ?? event.timestamp
            guard timestamp >= start.addingTimeInterval(-3.0) && timestamp <= end.addingTimeInterval(5.0) else { continue }

            let hookCmd = (event.formattedCommand?.rawRedactedCommand ?? event.argumentsSummary ?? event.summary)
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            guard !hookCmd.isEmpty else { continue }

            // Exact outer shell wrapper match (e.g. `zsh -c "<exact hookCmd>"`) -> do not double-log the outer shell wrapper.
            if ["zsh", "sh", "bash", "fish"].contains(execBase), unwrappedCmd == hookCmd {
                return (event, event)
            }
            // Direct single-binary execution whose exact command equals the hook command.
            if !cmdLower.isEmpty && (cmdLower == hookCmd || CommandFormatter.format(cmdLower, workingDirectory: nil).rawRedactedCommand.lowercased() == hookCmd) {
                return (event, event)
            }
            // Supporting link: subprocess executed within the enclosing shell hook's timeframe/PID tree (do NOT suppress!).
            if enclosing == nil {
                if let hookPID = event.processID, (hookPID == parentPID || hookPID == pid) {
                    enclosing = event
                } else if !cmdLower.isEmpty && hookCmd.contains(cmdLower) {
                    enclosing = event
                }
            }
        }
        return (nil, enclosing)
    }

    private func findMatchingToolFileOperation(
        agent: AgentKind,
        operation: FileOperationKind,
        canonicalPaths: [String],
        at timestamp: Date,
        recentEvents: [ToolEvent],
        homeDirectory: URL
    ) -> ToolEvent? {
        for event in recentEvents where event.agent == agent {
            let start = event.timestamp
            let end = event.completedAt ?? event.timestamp
            guard timestamp >= start.addingTimeInterval(-5.0) && timestamp <= end.addingTimeInterval(8.0) else { continue }
            guard let ops = event.fileOperations, !ops.isEmpty else { continue }

            for fop in ops {
                let fopCanonical = ProtectedPaths.canonicalize(fop.path, relativeTo: event.workingDirectory, homeDirectory: homeDirectory)
                guard canonicalPaths.contains(fopCanonical) else { continue }
                if fop.operation == operation ||
                    (fop.operation == .create && operation == .edit) ||
                    (fop.operation == .edit && operation == .create) {
                    return event
                }
            }
        }
        return nil
    }

    private func mapFileOperation(_ op: String) -> (opKind: FileOperationKind, securityOverride: String?, label: String?) {
        switch op {
        case "create": return (.create, nil, nil)
        case "edit": return (.edit, nil, "Modified")
        case "mmap_write": return (.edit, nil, "Mapped for write")
        case "open_write": return (.edit, nil, "Opened for write")
        case "rename": return (.rename, nil, nil)
        case "delete": return (.delete, nil, nil)
        case "read": return (.read, nil, "Read")
        case "open_read": return (.read, nil, "Opened for read")
        case "chmod": return (.edit, "chmod", "Changed permissions")
        case "chown": return (.edit, "chown", "Changed owner")
        case "chflags": return (.edit, "chflags", "Changed flags")
        case "acl": return (.edit, "acl", "Changed ACL")
        case "xattr": return (.edit, "xattr", "Modified xattr")
        case "truncate": return (.edit, nil, "Truncated")
        case "exchange": return (.edit, nil, "Exchanged")
        case "clone": return (.create, nil, "Cloned")
        default: return (.unknown, nil, nil)
        }
    }

    private func securityTitle(for event: ESSystemSecurityObservation) -> String {
        switch event.kind {
        case "auth_denied": return "Blocked by Endpoint Security"
        case "btm_add": return "Registered background launch item"
        case "btm_remove": return "Removed background launch item"
        case "tcc_modify": return "Modified privacy permission (TCC)"
        case "sudo": return "Executed sudo"
        case "su": return "Executed su"
        case "auth_petition": return "Requested authorization"
        case "signal": return "Sent process signal"
        case "get_task", "get_task_read", "get_task_inspect": return "Requested task port"
        case "cs_invalidated": return "Code signature invalidated"
        case "pty_grant": return "Allocated PTY terminal"
        case "xpc_connect": return "Connected to XPC service"
        case "gatekeeper_override": return "Overrode Gatekeeper check"
        default: return "OS security event (\(event.kind))"
        }
    }
}
