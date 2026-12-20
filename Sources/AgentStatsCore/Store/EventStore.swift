import Foundation

public struct EventStoreSnapshot: Equatable, Sendable {
    public let activeCalls: [ToolEvent]
    public let recentEvents: [ToolEvent]
    public let categoryCountsToday: [ToolSummaryBucket: Int]
    public let totalCallsToday: Int
    public let last60SecondsBuckets: [Int]
    public let callsPerMinute: Int
    public let lastCompletedByAgent: [AgentKind: ToolEvent]
    public let lastActivityAtByAgent: [AgentKind: Date]
    public let lastEventSourceByAgent: [AgentKind: EventSource]
    public let lastHookEventAtByAgent: [AgentKind: Date]
    public let activeSessionIDsByAgent: [AgentKind: Set<String>]
    public let activeInvocationsByAgent: [AgentKind: Date]
    public let pendingTurnCountsByAgent: [AgentKind: Int]
    public let activeModelsByAgent: [AgentKind: [SessionModelActivity]]
    public let latestModelsByAgent: [AgentKind: SessionModelActivity]
    public let waitingForPermissionByAgent: [AgentKind: (since: Date, reason: String)]
    public let sourceStatusesBySession: [AgentKind: [String: [EventSource: SessionSourceStatus]]]
    public let sessionsByAgent: [AgentKind: [SessionRecord]]
    public let todayTokensByAgent: [AgentKind: TokenUsageRecord]
    public let lifetimeTokensByAgent: [AgentKind: TokenUsageRecord]
    public let todayDirectTokensBySession: [String: TokenUsageRecord]
    public let todayTreeTokensBySession: [String: TokenUsageRecord]
    public let invocationCountsBySession: [String: Int]
    public let turnsBySession: [String: [UserTurnRecord]]
    public let invocationsBySession: [String: [ModelInvocationRecord]]
    public let parseErrorsCount: Int
    public let droppedEventsCount: Int

    public init(
        activeCalls: [ToolEvent] = [],
        recentEvents: [ToolEvent] = [],
        categoryCountsToday: [ToolSummaryBucket: Int] = [:],
        totalCallsToday: Int = 0,
        last60SecondsBuckets: [Int] = Array(repeating: 0, count: 60),
        callsPerMinute: Int = 0,
        lastCompletedByAgent: [AgentKind: ToolEvent] = [:],
        lastActivityAtByAgent: [AgentKind: Date] = [:],
        lastEventSourceByAgent: [AgentKind: EventSource] = [:],
        lastHookEventAtByAgent: [AgentKind: Date] = [:],
        activeSessionIDsByAgent: [AgentKind: Set<String>] = [:],
        activeInvocationsByAgent: [AgentKind: Date] = [:],
        pendingTurnCountsByAgent: [AgentKind: Int] = [:],
        activeModelsByAgent: [AgentKind: [SessionModelActivity]] = [:],
        latestModelsByAgent: [AgentKind: SessionModelActivity] = [:],
        waitingForPermissionByAgent: [AgentKind: (since: Date, reason: String)] = [:],
        sourceStatusesBySession: [AgentKind: [String: [EventSource: SessionSourceStatus]]] = [:],
        sessionsByAgent: [AgentKind: [SessionRecord]] = [:],
        todayTokensByAgent: [AgentKind: TokenUsageRecord] = [:],
        lifetimeTokensByAgent: [AgentKind: TokenUsageRecord] = [:],
        todayDirectTokensBySession: [String: TokenUsageRecord] = [:],
        todayTreeTokensBySession: [String: TokenUsageRecord] = [:],
        invocationCountsBySession: [String: Int] = [:],
        turnsBySession: [String: [UserTurnRecord]] = [:],
        invocationsBySession: [String: [ModelInvocationRecord]] = [:],
        parseErrorsCount: Int = 0,
        droppedEventsCount: Int = 0
    ) {
        self.activeCalls = activeCalls
        self.recentEvents = recentEvents
        self.categoryCountsToday = categoryCountsToday
        self.totalCallsToday = totalCallsToday
        self.last60SecondsBuckets = last60SecondsBuckets
        self.callsPerMinute = callsPerMinute
        self.lastCompletedByAgent = lastCompletedByAgent
        self.lastActivityAtByAgent = lastActivityAtByAgent
        self.lastEventSourceByAgent = lastEventSourceByAgent
        self.lastHookEventAtByAgent = lastHookEventAtByAgent
        self.activeSessionIDsByAgent = activeSessionIDsByAgent
        self.activeInvocationsByAgent = activeInvocationsByAgent
        self.pendingTurnCountsByAgent = pendingTurnCountsByAgent
        self.activeModelsByAgent = activeModelsByAgent
        self.latestModelsByAgent = latestModelsByAgent
        self.waitingForPermissionByAgent = waitingForPermissionByAgent
        self.sourceStatusesBySession = sourceStatusesBySession
        self.sessionsByAgent = sessionsByAgent
        self.todayTokensByAgent = todayTokensByAgent
        self.lifetimeTokensByAgent = lifetimeTokensByAgent
        self.todayDirectTokensBySession = todayDirectTokensBySession
        self.todayTreeTokensBySession = todayTreeTokensBySession
        self.invocationCountsBySession = invocationCountsBySession
        self.turnsBySession = turnsBySession
        self.invocationsBySession = invocationsBySession
        self.parseErrorsCount = parseErrorsCount
        self.droppedEventsCount = droppedEventsCount
    }

    public static func == (lhs: EventStoreSnapshot, rhs: EventStoreSnapshot) -> Bool {
        lhs.activeCalls == rhs.activeCalls &&
            lhs.recentEvents == rhs.recentEvents &&
            lhs.categoryCountsToday == rhs.categoryCountsToday &&
            lhs.totalCallsToday == rhs.totalCallsToday &&
            lhs.last60SecondsBuckets == rhs.last60SecondsBuckets &&
            lhs.callsPerMinute == rhs.callsPerMinute &&
            lhs.lastCompletedByAgent == rhs.lastCompletedByAgent &&
            lhs.lastActivityAtByAgent == rhs.lastActivityAtByAgent &&
            lhs.lastEventSourceByAgent == rhs.lastEventSourceByAgent &&
            lhs.lastHookEventAtByAgent == rhs.lastHookEventAtByAgent &&
            lhs.activeSessionIDsByAgent == rhs.activeSessionIDsByAgent &&
            lhs.activeInvocationsByAgent == rhs.activeInvocationsByAgent &&
            lhs.pendingTurnCountsByAgent == rhs.pendingTurnCountsByAgent &&
            lhs.activeModelsByAgent == rhs.activeModelsByAgent &&
            lhs.latestModelsByAgent == rhs.latestModelsByAgent &&
            lhs.waitingForPermissionByAgent.keys == rhs.waitingForPermissionByAgent.keys &&
            lhs.sourceStatusesBySession == rhs.sourceStatusesBySession &&
            lhs.sessionsByAgent == rhs.sessionsByAgent &&
            lhs.todayTokensByAgent == rhs.todayTokensByAgent &&
            lhs.lifetimeTokensByAgent == rhs.lifetimeTokensByAgent &&
            lhs.todayDirectTokensBySession == rhs.todayDirectTokensBySession &&
            lhs.todayTreeTokensBySession == rhs.todayTreeTokensBySession &&
            lhs.invocationCountsBySession == rhs.invocationCountsBySession &&
            lhs.turnsBySession == rhs.turnsBySession &&
            lhs.invocationsBySession == rhs.invocationsBySession &&
            lhs.parseErrorsCount == rhs.parseErrorsCount &&
            lhs.droppedEventsCount == rhs.droppedEventsCount
    }
}

/// Thread-safe event engine maintaining:
/// - Independent `activeCalls` dictionary (multiple simultaneous calls per agent)
/// - Bounded 1,000-event `recentEvents` ring buffer
/// - Single-count deduplication across start/end hooks and session log fallbacks
/// - Daily category counters and 60-second rolling activity buckets
public actor EventStore {
    public let maxRecentEvents: Int
    private let staleRunningTimeout: TimeInterval
    private let staleInvocationTimeout: TimeInterval

    private struct ActiveInvocation {
        let agent: AgentKind
        let agentName: String
        let sessionID: String
        let startedAt: Date
        let turnSummary: String
        let turnID: String?
        var model: ReportedModel?
        var isModelSelection: Bool
        var modelReportedAt: Date?
        let workingDirectory: String?
        let processID: Int32?
        let source: EventSource
        var hadToolCall: Bool
        var lastProgressAt: Date
    }

    private var activeCalls: [String: ToolEvent] = [:]
    private var activeKeyStacks: [String: [String]] = [:]
    private var activeInvocations: [String: ActiveInvocation] = [:]
    private var latestModelsByAgent: [AgentKind: SessionModelActivity] = [:]
    private var selectedModels: [String: ReportedModel] = [:]
    private var waitingForPermission: [String: (agent: AgentKind, since: Date, reason: String, source: EventSource)] = [:]
    private var recentEvents: [ToolEvent] = []
    private var recentIndexByCallKey: [String: UUID] = [:]

    private var currentDayKey: String
    private var categoryCountsToday: [ToolSummaryBucket: Int] = [:]
    private var categoryCountsByAgentToday: [AgentKind: [ToolSummaryBucket: Int]] = [:]
    private var totalCallsToday: Int = 0

    private var recentTimestamps: [(agent: AgentKind, ts: Date)] = []
    private var lastCompletedByAgent: [AgentKind: ToolEvent] = [:]
    private var lastActivityAtByAgent: [AgentKind: Date] = [:]
    private var lastEventSourceByAgent: [AgentKind: EventSource] = [:]
    private var lastHookEventAtByAgent: [AgentKind: Date] = [:]
    private var activeSessionsByAgent: [AgentKind: [String: Date]] = [:]
    private static let recentSessionEvidenceWindow: TimeInterval = 120
    private var sessionSourcesByAgent: [AgentKind: [String: Set<EventSource>]] = [:]
    private var sessionRecordsByAgent: [AgentKind: [String: SessionRecord]] = [:]
    private var seenEnvelopeKeys: Set<String> = []
    private var seenEnvelopeOrder: [String] = []
    private var tokenAggregation = SessionAggregationSnapshot()
    private var parseErrorsCount: Int = 0
    private var droppedEventsCount: Int = 0
    private var clearedThrough: Date?

    public init(
        maxRecentEvents: Int = 1000,
        staleRunningTimeout: TimeInterval = 180,
        staleInvocationTimeout: TimeInterval = 600
    ) {
        self.maxRecentEvents = max(1, maxRecentEvents)
        self.staleRunningTimeout = staleRunningTimeout
        self.staleInvocationTimeout = staleInvocationTimeout
        self.currentDayKey = SpoolPaths.dayKey(for: Date())
    }

    @discardableResult
    public func ingest(_ envelope: HookEnvelope, now: Date = Date()) -> ToolEvent? {
        process(envelope, now: now).first
    }

    private func process(_ envelope: HookEnvelope, now: Date) -> [ToolEvent] {
        guard clearedThrough.map({ envelope.receivedAt > $0 }) ?? true else { return [] }
        rolloverDayIfNeeded(for: now)

        // Stage 1: record per-session source visibility BEFORE deduplication can drop repeated deliveries.
        recordSessionSourceHealth(envelope, now: now)

        guard envelope.phase != .toolFileDetails else { return [] }

        // A hook can arrive after the session log has already supplied the same call.
        if envelope.source == .harnessHook,
           envelope.receivedAt >= (lastHookEventAtByAgent[envelope.agent] ?? .distantPast) {
            lastHookEventAtByAgent[envelope.agent] = envelope.receivedAt
        }

        if envelope.phase == .modelUpdate { return updateModel(envelope, now: now) }

        // Deduplicate repeated deliveries (e.g. session log fallback + hook or file re-read)
        let dedupKey = makeDedupKey(for: envelope)
        if seenEnvelopeKeys.contains(dedupKey) {
            if envelope.phase == .toolComplete || envelope.phase == .toolFail,
               let callID = envelope.toolCallID, !callID.isEmpty, envelope.securityBlocked != true,
               let enriched = enrichCompletedCall(envelope, callKey: resolveFinishKey(for: envelope), ingestedAt: envelope.ingestedAt ?? now) {
                return [enriched]
            }
            if envelope.securityBlocked != true && envelope.hookIncident == nil { return [] }
        } else {
            recordDedupKey(dedupKey)
        }

        if envelope.receivedAt >= (lastActivityAtByAgent[envelope.agent] ?? .distantPast) {
            lastActivityAtByAgent[envelope.agent] = envelope.receivedAt
            lastEventSourceByAgent[envelope.agent] = envelope.source
        }

        var persistedEvent: ToolEvent?
        var closedCalls: [ToolEvent] = []

        switch envelope.phase {
        case .sessionStart:
            markSessionActive(envelope, now: now)
            if let model = envelope.model { recordModel(model, from: envelope, isSelection: true) }
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))

        case .sessionEnd, .stop:
            if envelope.phase == .sessionEnd {
                activeSessionsByAgent[envelope.agent]?.removeValue(forKey: envelope.sessionID)
                selectedModels.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            }
            let invKey = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            activeInvocations.removeValue(forKey: invKey)
            waitingForPermission.removeValue(forKey: invKey)
            let endStatus: ToolStatus = envelope.isInterrupt ? .cancelled : .unknown
            closedCalls = closeDanglingCalls(agent: envelope.agent, sessionID: envelope.sessionID, at: envelope.receivedAt, status: endStatus)

        case .waitingForPermission:
            markSessionActive(envelope, now: now)
            let invKey = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission[invKey] = (
                agent: envelope.agent,
                since: envelope.receivedAt,
                reason: envelope.summary.isEmpty ? "Approval requested" : envelope.summary,
                source: envelope.source
            )

        case .invocationStart:
            markSessionActive(envelope, now: now)
            let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission.removeValue(forKey: key)
            let model = envelope.model ?? (envelope.agent == .antigravity ? ReportedModel(envelope.argumentsSummary) : nil)
            if let model { recordModel(model, from: envelope) }
            if var existing = activeInvocations[key],
               envelope.turnID == nil || existing.turnID == nil || existing.turnID == envelope.turnID {
                existing.lastProgressAt = max(existing.lastProgressAt, envelope.receivedAt)
                if let model {
                    existing.model = model
                    existing.isModelSelection = false
                    existing.modelReportedAt = envelope.receivedAt
                }
                activeInvocations[key] = existing
            } else {
                activeInvocations[key] = ActiveInvocation(
                    agent: envelope.agent,
                    agentName: envelope.agentName,
                    sessionID: envelope.sessionID,
                    startedAt: envelope.receivedAt,
                    turnSummary: envelope.summary.isEmpty ? "Chat turn" : envelope.summary,
                    turnID: envelope.turnID ?? (envelope.agent == .claudeCode ? envelope.id.uuidString : nil),
                    model: model ?? selectedModels[key],
                    isModelSelection: model == nil && selectedModels[key] != nil,
                    modelReportedAt: model == nil ? nil : envelope.receivedAt,
                    workingDirectory: envelope.workingDirectory,
                    processID: envelope.processID,
                    source: envelope.source,
                    hadToolCall: false,
                    lastProgressAt: envelope.receivedAt
                )
            }
            upsertSessionRecord(from: envelope, now: now)

        case .invocationEnd:
            markSessionActive(envelope, now: now)
            let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            if let liveTurnID = activeInvocations[key]?.turnID, let turnID = envelope.turnID, liveTurnID != turnID {
                return []
            }
            if let model = envelope.model { recordModel(model, from: envelope) }
            waitingForPermission.removeValue(forKey: key)
            let eventLower = envelope.hookEvent.lowercased()
            if (envelope.agent == .codex && (eventLower == "task_complete" || eventLower == "turn_complete"))
                || eventLower == "postinvocation" {
                closedCalls = closeDanglingCalls(agent: envelope.agent, sessionID: envelope.sessionID, at: envelope.receivedAt, status: .unknown)
            }
            if let inv = activeInvocations.removeValue(forKey: key), !inv.hadToolCall {
                let event = ToolEvent(
                    id: envelope.id,
                    sessionID: inv.sessionID,
                    agent: inv.agent,
                    agentName: inv.agentName,
                    toolName: "model_invocation",
                    category: .other,
                    activeTitle: "Generating response",
                    completedTitle: "Agent interaction",
                    summary: inv.turnSummary,
                    model: envelope.model ?? (inv.isModelSelection ? nil : inv.model),
                    turnID: inv.turnID,
                    invocationID: envelope.invocationID,
                    parentSessionID: envelope.parentSessionID,
                    surface: envelope.surface,
                    timestamp: inv.startedAt,
                    completedAt: envelope.receivedAt,
                    ingestedAt: envelope.ingestedAt ?? now,
                    workingDirectory: inv.workingDirectory,
                    status: .completed,
                    duration: max(0, envelope.receivedAt.timeIntervalSince(inv.startedAt)),
                    source: envelope.source,
                    sourceDetail: "Model turn (metadata only)",
                    processID: inv.processID
                )
                appendToRecent(event, callKey: "inv|\(envelope.id.uuidString)")
                recordLastCompletion(event)
                persistedEvent = event
            }

        case .toolStart:
            markSessionActive(envelope, now: now)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(envelope)
            persistedEvent = handleToolStart(envelope, ingestedAt: envelope.ingestedAt ?? now)

        case .toolComplete:
            markSessionActive(envelope, now: now)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(envelope)
            persistedEvent = handleToolFinish(envelope, status: .completed, ingestedAt: envelope.ingestedAt ?? now)

        case .toolFail:
            markSessionActive(envelope, now: now)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(envelope)
            let finalStatus: ToolStatus = envelope.isInterrupt ? .cancelled : .failed
            persistedEvent = handleToolFinish(envelope, status: finalStatus, ingestedAt: envelope.ingestedAt ?? now)

        case .modelUpdate, .toolFileDetails:
            break
        case .unknown:
            droppedEventsCount += 1
        }

        return persistedEvent.map { [$0] + closedCalls } ?? closedCalls
    }

    public func recordParseError(count: Int = 1) {
        parseErrorsCount += max(0, count)
    }

    @discardableResult
    public func ingestBatch(_ envelopes: [HookEnvelope], now: Date = Date()) -> [ToolEvent] {
        let changed = envelopes.flatMap { process($0, now: now) }
        return changed + expireRunningCalls(now: now)
    }

    public func clearToday(through cutoff: Date? = nil) {
        if let cutoff {
            clearedThrough = max(clearedThrough ?? .distantPast, cutoff)
        }
        activeCalls.removeAll()
        activeKeyStacks.removeAll()
        activeInvocations.removeAll()
        latestModelsByAgent.removeAll()
        selectedModels.removeAll()
        waitingForPermission.removeAll()
        recentEvents.removeAll()
        recentIndexByCallKey.removeAll()
        categoryCountsToday.removeAll()
        categoryCountsByAgentToday.removeAll()
        totalCallsToday = 0
        recentTimestamps.removeAll()
        lastCompletedByAgent.removeAll()
        lastActivityAtByAgent.removeAll()
        lastEventSourceByAgent.removeAll()
        // Labeled activeHookEventAtCleanup bug-avoidance wasn't needed
        lastHookEventAtByAgent.removeAll()
        activeSessionsByAgent.removeAll()
        sessionSourcesByAgent.removeAll()
        sessionRecordsByAgent.removeAll()
        seenEnvelopeKeys.removeAll()
        seenEnvelopeOrder.removeAll()
        tokenAggregation = SessionAggregationSnapshot()
        parseErrorsCount = 0
        droppedEventsCount = 0
    }

    public func pruneHistory(before cutoff: Date) -> Bool {
        let previousRecentCount = recentEvents.count
        let previousCompletionCount = lastCompletedByAgent.count
        recentEvents.removeAll { $0.timestamp < cutoff }
        let retainedIDs = Set(recentEvents.map(\.id))
        recentIndexByCallKey = recentIndexByCallKey.filter { retainedIDs.contains($0.value) }
        lastCompletedByAgent = lastCompletedByAgent.filter { $0.value.timestamp >= cutoff }
        var changed = recentEvents.count != previousRecentCount || lastCompletedByAgent.count != previousCompletionCount
        for agent in Array(sessionRecordsByAgent.keys) {
            let expired = Set(sessionRecordsByAgent[agent]?.values.filter { $0.lastActivityAt < cutoff }.map(\.sessionID) ?? [])
            guard !expired.isEmpty else { continue }
            changed = true
            sessionRecordsByAgent[agent] = sessionRecordsByAgent[agent]?.filter { !expired.contains($0.key) }
            sessionSourcesByAgent[agent] = sessionSourcesByAgent[agent]?.filter { !expired.contains($0.key) }
            activeSessionsByAgent[agent] = activeSessionsByAgent[agent]?.filter { !expired.contains($0.key) }
        }
        return changed
    }

    public func updateTokenAggregation(_ aggregation: SessionAggregationSnapshot) {
        tokenAggregation = aggregation
    }

    public func reconcileTodayToolCounts(_ countsByAgent: [AgentKind: [ToolSummaryBucket: Int]], now: Date = Date()) {
        rolloverDayIfNeeded(for: now)
        categoryCountsByAgentToday = countsByAgent
        categoryCountsToday.removeAll()
        for counts in countsByAgent.values {
            for (bucket, count) in counts {
                categoryCountsToday[bucket, default: 0] += count
            }
        }
        totalCallsToday = categoryCountsToday.values.reduce(0, +)
    }

    /// Restores today's tool call counts, recent events, and per-agent activity timestamps
    /// from durable SQLite history when `JSONLTailer` resumes from a saved byte checkpoint.
    public func hydrateTodayFromHistory(
        _ hydration: HistoryStore.TodayToolCallHydration,
        now: Date = Date()
    ) {
        rolloverDayIfNeeded(for: now)

        reconcileTodayToolCounts(hydration.categoryCountsByAgent, now: now)

        for (agent, ts) in hydration.lastActivityAtByAgent {
            if ts >= (lastActivityAtByAgent[agent] ?? .distantPast) {
                lastActivityAtByAgent[agent] = ts
                if let source = hydration.lastEventSourceByAgent[agent] {
                    lastEventSourceByAgent[agent] = source
                }
            }
        }
        for (agent, ts) in hydration.lastHookEventAtByAgent {
            if ts >= (lastHookEventAtByAgent[agent] ?? .distantPast) {
                lastHookEventAtByAgent[agent] = ts
            }
        }

        let sixtySecondsAgo = now.addingTimeInterval(-60)
        for item in hydration.recentItems {
            let resolvedStatus: ToolStatus = (item.status == .running) ? .unknown : item.status
            let eventID = UUID(uuidString: item.id) ?? UUID()
            let callID = item.resolvedToolCallID
            let callKey: String = {
                if let callID, !callID.isEmpty {
                    return "\(item.agent.rawValue)|\(item.sessionID)|\(callID)"
                }
                if item.idempotencyKey.hasPrefix("turn|") || item.toolName == "model_invocation" {
                    return "inv|\(item.id)"
                }
                return "\(item.agent.rawValue)|\(item.sessionID)|\(item.toolName)|\(item.id)"
            }()

            if recentIndexByCallKey[callKey] == nil {
                let event = ToolEvent(
                    id: eventID,
                    sessionID: item.sessionID,
                    toolCallID: callID,
                    agent: item.agent,
                    agentName: item.agent.displayName,
                    toolName: item.toolName,
                    category: item.category,
                    activeTitle: item.title,
                    completedTitle: item.title,
                    summary: item.summary,
                    model: item.model,
                    turnID: item.turnID,
                    invocationID: item.invocationID,
                    parentSessionID: item.parentSessionID,
                    surface: item.surface,
                    argumentsSummary: item.argumentsSummary,
                    timestamp: item.timestamp,
                    completedAt: item.completedAt,
                    ingestedAt: item.completedAt ?? item.timestamp,
                    workingDirectory: item.workingDirectory,
                    status: resolvedStatus,
                    duration: item.duration,
                    exitCode: item.exitCode,
                    errorMessage: item.errorMessage,
                    source: item.source,
                    processID: item.processID,
                    fileOperations: item.fileOperations.isEmpty ? nil : item.fileOperations,
                    reportedHostname: item.domain,
                    securityBlocked: item.isBlocked,
                    securityRuleID: item.ruleID,
                    securityIncidentID: item.incidentID,
                    verificationState: item.verificationState,
                    agentConfidence: item.agentConfidence,
                    sessionConfidence: item.sessionConfidence,
                    supportingObservationCount: item.supportingObservationCount
                )
                appendToRecent(event, callKey: callKey)
                recordLastCompletion(event)
            }

            if let callID, !callID.isEmpty {
                recordDedupKey("\(item.agent.rawValue)|\(item.sessionID)|\(HookPhase.toolStart.rawValue)|\(callID)")
                if item.status == .completed || item.status == .failed || item.status == .cancelled {
                    recordDedupKey("\(item.agent.rawValue)|\(item.sessionID)|\(HookPhase.toolComplete.rawValue)|\(callID)")
                    recordDedupKey("\(item.agent.rawValue)|\(item.sessionID)|\(HookPhase.toolFail.rawValue)|\(callID)")
                }
            } else {
                recordDedupKey(item.id)
            }

            if item.toolName != "model_invocation",
               item.timestamp >= sixtySecondsAgo,
               item.timestamp <= now {
                recentTimestamps.append((item.agent, item.timestamp))
            }
        }
    }

    /// Ensures sessions discovered solely via transcript/subagent logs (without hook events)
    /// are represented in `sessionsByAgent` without incrementing tool call counters.
    public func ensureTranscriptSessions(from observations: [ParsedTokenObservation]) {
        for obs in observations {
            sessionSourcesByAgent[obs.agent, default: [:]][obs.sessionID, default: []].insert(.sessionLog)
            let existing = sessionRecordsByAgent[obs.agent]?[obs.sessionID]
            if existing == nil && (sessionRecordsByAgent[obs.agent]?.count ?? 0) >= Self.maxSessionRecordsPerAgent {
                continue
            }
            let started = min(existing?.startedAt ?? obs.startedAt, obs.startedAt)
            let lastSeen = max(existing?.lastActivityAt ?? obs.completedAt, obs.completedAt)
            sessionRecordsByAgent[obs.agent, default: [:]][obs.sessionID] = SessionRecord(
                sessionID: obs.sessionID,
                agent: obs.agent,
                rootSessionID: existing?.rootSessionID ?? obs.rootSessionID,
                parentSessionID: obs.parentSessionID ?? existing?.parentSessionID,
                isSubagent: obs.isSubagent || (existing?.isSubagent ?? false),
                forkedFromSessionID: obs.forkedFromSessionID ?? existing?.forkedFromSessionID,
                resumedFromSessionID: existing?.resumedFromSessionID,
                surface: existing?.surface != .unknown ? (existing?.surface ?? obs.surface) : obs.surface,
                workspacePath: obs.workspacePath ?? existing?.workspacePath,
                gitBranch: existing?.gitBranch,
                sandboxPolicy: existing?.sandboxPolicy,
                approvalMode: existing?.approvalMode,
                lifecycleState: existing?.lifecycleState ?? .historical,
                startedAt: started,
                endedAt: existing?.endedAt,
                lastActivityAt: lastSeen,
                sourceStatuses: buildSourceStatusMap(agent: obs.agent, seen: sessionSourcesByAgent[obs.agent]?[obs.sessionID] ?? [.sessionLog]),
                directTokens: existing?.directTokens,
                descendantTokens: existing?.descendantTokens,
                treeTotalTokens: existing?.treeTotalTokens,
                directCallCount: existing?.directCallCount ?? 0,
                descendantCallCount: existing?.descendantCallCount ?? 0
            )
        }
    }

    public func snapshot(now: Date = Date(), excludingAgents: Set<AgentKind> = []) -> EventStoreSnapshot {
        rolloverDayIfNeeded(for: now)

        let windowStart = now.addingTimeInterval(-60)
        recentTimestamps.removeAll { $0.ts < windowStart }

        var buckets = Array(repeating: 0, count: 60)
        var callsPerMinuteCount = 0
        for item in recentTimestamps where !excludingAgents.contains(item.agent) {
            callsPerMinuteCount += 1
            let age = now.timeIntervalSince(item.ts)
            if age >= 0 && age < 60 {
                let index = min(59, max(0, 59 - Int(age)))
                buckets[index] += 1
            }
        }

        let sortedActive = activeCalls.values
            .filter { !excludingAgents.contains($0.agent) }
            .sorted { $0.timestamp > $1.timestamp }
        let sessionsWithTools = Set(sortedActive.map { invocationKey(agent: $0.agent, sessionID: $0.sessionID) })
        var pendingTurns: [AgentKind: Int] = [:]
        var invocationsByAgent: [AgentKind: Date] = [:]
        var modelSessions: [AgentKind: [SessionModelActivity]] = [:]
        for (key, inv) in activeInvocations where !excludingAgents.contains(inv.agent) {
            if let model = inv.model {
                modelSessions[inv.agent, default: []].append(SessionModelActivity(sessionID: inv.sessionID,
                    model: model, workspace: inv.workingDirectory, timestamp: inv.startedAt, isSelection: inv.isModelSelection))
            }
            if !sessionsWithTools.contains(key) { pendingTurns[inv.agent, default: 0] += 1 }
            invocationsByAgent[inv.agent] = max(inv.startedAt, invocationsByAgent[inv.agent] ?? .distantPast)
        }

        var waitingByAgent: [AgentKind: (since: Date, reason: String)] = [:]
        for (key, item) in waitingForPermission where !excludingAgents.contains(item.agent) {
            if activeInvocations[key] == nil, !sessionsWithTools.contains(key) {
                pendingTurns[item.agent, default: 0] += 1
            }
            waitingByAgent[item.agent] = (since: item.since, reason: item.reason)
        }

        var sourceStatuses: [AgentKind: [String: [EventSource: SessionSourceStatus]]] = [:]
        for (agent, sessions) in sessionSourcesByAgent where !excludingAgents.contains(agent) {
            var perAgent: [String: [EventSource: SessionSourceStatus]] = [:]
            for (sessionID, seenSources) in sessions {
                perAgent[sessionID] = buildSourceStatusMap(agent: agent, seen: seenSources)
            }
            sourceStatuses[agent] = perAgent
        }

        let visibleSessionRecordsByAgent = excludingAgents.isEmpty
            ? sessionRecordsByAgent
            : sessionRecordsByAgent.filter { !excludingAgents.contains($0.key) }
        let sortedSessionsByAgent = visibleSessionRecordsByAgent.mapValues { records in
            let recordList = Array(records.values)
            var childrenByParent: [String: [SessionRecord]] = [:]
            for rec in recordList where rec.isSubagent {
                if let parent = rec.parentSessionID {
                    childrenByParent[parent, default: []].append(rec)
                }
            }
            return recordList.map { rec in
                let sources = sourceStatuses[rec.agent]?[rec.sessionID] ?? rec.sourceStatuses
                let descCalls = countSubagentCalls(rootID: rec.sessionID, childrenByParent: childrenByParent)
                let aggKey = SessionAggregator.sessionKey(agent: rec.agent, sessionID: rec.sessionID)
                return SessionRecord(
                    sessionID: rec.sessionID,
                    agent: rec.agent,
                    rootSessionID: rec.rootSessionID,
                    parentSessionID: rec.parentSessionID,
                    isSubagent: rec.isSubagent,
                    forkedFromSessionID: rec.forkedFromSessionID,
                    resumedFromSessionID: rec.resumedFromSessionID,
                    surface: rec.surface,
                    workspacePath: rec.workspacePath,
                    gitBranch: rec.gitBranch,
                    sandboxPolicy: rec.sandboxPolicy,
                    approvalMode: rec.approvalMode,
                    lifecycleState: rec.lifecycleState,
                    startedAt: rec.startedAt,
                    endedAt: rec.endedAt,
                    lastActivityAt: rec.lastActivityAt,
                    sourceStatuses: sources,
                    directTokens: tokenAggregation.directTokensBySession[aggKey] ?? rec.directTokens,
                    descendantTokens: tokenAggregation.descendantTokensBySession[aggKey] ?? rec.descendantTokens,
                    treeTotalTokens: tokenAggregation.treeTotalTokensBySession[aggKey] ?? rec.treeTotalTokens,
                    directCallCount: rec.directCallCount,
                    descendantCallCount: descCalls
                )
            }.sorted { $0.lastActivityAt > $1.lastActivityAt }
        }

        let visibleRecentEvents = excludingAgents.isEmpty
            ? recentEvents
            : recentEvents.filter { !excludingAgents.contains($0.agent) }
        let visibleCategoryCounts: [ToolSummaryBucket: Int]
        let visibleTotalCalls: Int
        if excludingAgents.isEmpty {
            visibleCategoryCounts = categoryCountsToday
            visibleTotalCalls = totalCallsToday
        } else {
            var merged: [ToolSummaryBucket: Int] = [:]
            var sum = 0
            for (agent, counts) in categoryCountsByAgentToday where !excludingAgents.contains(agent) {
                for (bucket, value) in counts {
                    merged[bucket, default: 0] += value
                    sum += value
                }
            }
            visibleCategoryCounts = merged
            visibleTotalCalls = sum
        }

        return EventStoreSnapshot(
            activeCalls: sortedActive,
            recentEvents: visibleRecentEvents,
            categoryCountsToday: visibleCategoryCounts,
            totalCallsToday: visibleTotalCalls,
            last60SecondsBuckets: buckets,
            callsPerMinute: callsPerMinuteCount,
            lastCompletedByAgent: excludingAgents.isEmpty ? lastCompletedByAgent : lastCompletedByAgent.filter { !excludingAgents.contains($0.key) },
            lastActivityAtByAgent: excludingAgents.isEmpty ? lastActivityAtByAgent : lastActivityAtByAgent.filter { !excludingAgents.contains($0.key) },
            lastEventSourceByAgent: excludingAgents.isEmpty ? lastEventSourceByAgent : lastEventSourceByAgent.filter { !excludingAgents.contains($0.key) },
            lastHookEventAtByAgent: excludingAgents.isEmpty ? lastHookEventAtByAgent : lastHookEventAtByAgent.filter { !excludingAgents.contains($0.key) },
            activeSessionIDsByAgent: (excludingAgents.isEmpty ? activeSessionsByAgent : activeSessionsByAgent.filter { !excludingAgents.contains($0.key) }).mapValues { Set($0.keys) },
            activeInvocationsByAgent: invocationsByAgent,
            pendingTurnCountsByAgent: pendingTurns,
            activeModelsByAgent: modelSessions.mapValues { sessions in
                sessions.sorted {
                    if $0.model.isAuxiliary != $1.model.isAuxiliary { return !$0.model.isAuxiliary }
                    if $0.timestamp == $1.timestamp { return $0.sessionID < $1.sessionID }
                    return $0.timestamp > $1.timestamp
                }
            },
            latestModelsByAgent: excludingAgents.isEmpty ? latestModelsByAgent : latestModelsByAgent.filter { !excludingAgents.contains($0.key) },
            waitingForPermissionByAgent: waitingByAgent,
            sourceStatusesBySession: sourceStatuses,
            sessionsByAgent: sortedSessionsByAgent,
            todayTokensByAgent: excludingAgents.isEmpty ? tokenAggregation.todayTokensByAgent : tokenAggregation.todayTokensByAgent.filter { !excludingAgents.contains($0.key) },
            lifetimeTokensByAgent: excludingAgents.isEmpty ? tokenAggregation.lifetimeTokensByAgent : tokenAggregation.lifetimeTokensByAgent.filter { !excludingAgents.contains($0.key) },
            todayDirectTokensBySession: tokenAggregation.todayDirectTokensBySession,
            todayTreeTokensBySession: tokenAggregation.todayTreeTokensBySession,
            invocationCountsBySession: tokenAggregation.invocationCountsBySession,
            turnsBySession: tokenAggregation.turnsBySession,
            invocationsBySession: tokenAggregation.invocationsBySession,
            parseErrorsCount: parseErrorsCount,
            droppedEventsCount: droppedEventsCount
        )
    }

    // MARK: - Internal Correlation

    private func recordModel(_ model: ReportedModel, from envelope: HookEnvelope, isSelection: Bool = false) {
        if isSelection, activeSessionsByAgent[envelope.agent]?[envelope.sessionID] != nil {
            selectedModels[invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)] = model
        }
        guard !model.isAuxiliary, envelope.receivedAt >= (latestModelsByAgent[envelope.agent]?.timestamp ?? .distantPast) else { return }
        latestModelsByAgent[envelope.agent] = SessionModelActivity(sessionID: envelope.sessionID,
            model: model, workspace: envelope.workingDirectory, timestamp: envelope.receivedAt,
            isSelection: isSelection)
    }

    private func updateModel(_ envelope: HookEnvelope, now: Date) -> [ToolEvent] {
        guard let model = envelope.model else { return [] }
        let isSelection = envelope.source == .harnessHook
        if isSelection { markSessionActive(envelope, now: now) }
        recordModel(model, from: envelope, isSelection: isSelection)
        let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
        let active = activeInvocations[key]
        let responseTurn = envelope.agent == .claudeCode && envelope.hookEvent == "transcript_model" &&
            active.map { $0.startedAt <= envelope.receivedAt } == true
        guard let turnID = envelope.turnID ?? (responseTurn ? active?.turnID : nil) else { return [] }
        if let turn = active, turn.turnID == turnID,
           envelope.receivedAt >= (turn.modelReportedAt ?? .distantPast) {
            activeInvocations[key]?.model = model
            activeInvocations[key]?.isModelSelection = false
            activeInvocations[key]?.modelReportedAt = envelope.receivedAt
        }
        func belongsToTurn(_ event: ToolEvent) -> Bool {
            event.agent == envelope.agent && event.sessionID == envelope.sessionID && event.turnID == turnID && event.model == nil
        }
        for (key, event) in activeCalls where belongsToTurn(event) {
            activeCalls[key]?.model = model
        }
        var updated: [ToolEvent] = []
        for index in recentEvents.indices where belongsToTurn(recentEvents[index]) {
            recentEvents[index].model = model
            updated.append(recentEvents[index])
        }
        return updated
    }

    public func markCorroborated(toolCallKeys: [String]) {
        guard !toolCallKeys.isEmpty else { return }
        let keySet = Set(toolCallKeys)
        for (callKey, var event) in activeCalls {
            let stableKey: String = {
                if let cid = event.toolCallID, !cid.isEmpty {
                    return ActivityHistoryItem.toolKey(agent: event.agent, sessionID: event.sessionID, callID: cid)
                }
                return "tool|\(event.id.uuidString)"
            }()
            if keySet.contains(stableKey) || keySet.contains(callKey) {
                event.verificationState = .corroborated
                event.supportingObservationCount += 1
                activeCalls[callKey] = event
            }
        }
        for i in recentEvents.indices {
            var event = recentEvents[i]
            let stableKey: String = {
                if let cid = event.toolCallID, !cid.isEmpty {
                    return ActivityHistoryItem.toolKey(agent: event.agent, sessionID: event.sessionID, callID: cid)
                }
                return "tool|\(event.id.uuidString)"
            }()
            if keySet.contains(stableKey) {
                event.verificationState = .corroborated
                event.supportingObservationCount += 1
                recentEvents[i] = event
                if lastCompletedByAgent[event.agent]?.id == event.id {
                    lastCompletedByAgent[event.agent] = event
                }
            }
        }
    }

    private static let maxSessionRecordsPerAgent = 512

    private func recordSessionSourceHealth(_ envelope: HookEnvelope, now: Date) {
        if sessionRecordsByAgent[envelope.agent]?[envelope.sessionID] == nil,
           let existingRecords = sessionRecordsByAgent[envelope.agent],
           existingRecords.count >= Self.maxSessionRecordsPerAgent {
            let evictCount = existingRecords.count - Self.maxSessionRecordsPerAgent + 1
            var protectedIDs: Set<String> = [envelope.sessionID]
            if let parent = envelope.parentSessionID { protectedIDs.insert(parent) }
            for call in activeCalls.values where call.agent == envelope.agent {
                protectedIDs.insert(call.sessionID)
            }
            for inv in activeInvocations.values where inv.agent == envelope.agent {
                protectedIDs.insert(inv.sessionID)
            }
            for (waitKey, item) in waitingForPermission where item.agent == envelope.agent {
                let prefix = "\(envelope.agent.rawValue)|"
                if waitKey.hasPrefix(prefix) {
                    protectedIDs.insert(String(waitKey.dropFirst(prefix.count)))
                }
            }
            for rec in existingRecords.values where protectedIDs.contains(rec.sessionID) {
                protectedIDs.insert(rec.rootSessionID)
                if let parent = rec.parentSessionID { protectedIDs.insert(parent) }
            }

            let evictable = existingRecords.values.filter { !protectedIDs.contains($0.sessionID) }
            let pool = evictable.count >= evictCount ? evictable : Array(existingRecords.values)
            let victims = pool
                .sorted {
                    if ($0.lifecycleState == .ended) != ($1.lifecycleState == .ended) {
                        return $0.lifecycleState == .ended
                    }
                    return $0.lastActivityAt < $1.lastActivityAt
                }
                .prefix(evictCount)
                .map(\.sessionID)
            for id in victims {
                sessionRecordsByAgent[envelope.agent]?.removeValue(forKey: id)
                sessionSourcesByAgent[envelope.agent]?.removeValue(forKey: id)
                activeSessionsByAgent[envelope.agent]?.removeValue(forKey: id)
                let key = invocationKey(agent: envelope.agent, sessionID: id)
                activeInvocations.removeValue(forKey: key)
                selectedModels.removeValue(forKey: key)
                waitingForPermission.removeValue(forKey: key)
            }
        }
        sessionSourcesByAgent[envelope.agent, default: [:]][envelope.sessionID, default: []].insert(envelope.source)
        upsertSessionRecord(from: envelope, now: now)
    }

    private func buildSourceStatusMap(agent: AgentKind, seen: Set<EventSource>) -> [EventSource: SessionSourceStatus] {
        [
            .harnessHook: seen.contains(.harnessHook) ? .active : .notYetSeen,
            .sessionLog: seen.contains(.sessionLog) ? .active : .notYetSeen,
            .processObservation: seen.contains(.processObservation) ? .active : .notYetSeen
        ]
    }

    public func markOSObservationSessions(_ sessionsByAgent: [AgentKind: Set<String>]) -> [SessionRecord] {
        var updated: [SessionRecord] = []
        for (agent, sessionIDs) in sessionsByAgent {
            for sid in sessionIDs {
                guard let existing = sessionRecordsByAgent[agent]?[sid] else { continue }
                sessionSourcesByAgent[agent, default: [:]][sid, default: []].insert(.processObservation)
                let seen = sessionSourcesByAgent[agent]?[sid] ?? []
                let statuses = buildSourceStatusMap(agent: agent, seen: seen)
                if existing.sourceStatuses != statuses {
                    let next = SessionRecord(
                        sessionID: existing.sessionID,
                        agent: existing.agent,
                        rootSessionID: existing.rootSessionID,
                        parentSessionID: existing.parentSessionID,
                        isSubagent: existing.isSubagent,
                        forkedFromSessionID: existing.forkedFromSessionID,
                        resumedFromSessionID: existing.resumedFromSessionID,
                        surface: existing.surface,
                        workspacePath: existing.workspacePath,
                        gitBranch: existing.gitBranch,
                        sandboxPolicy: existing.sandboxPolicy,
                        approvalMode: existing.approvalMode,
                        lifecycleState: existing.lifecycleState,
                        startedAt: existing.startedAt,
                        endedAt: existing.endedAt,
                        lastActivityAt: existing.lastActivityAt,
                        sourceStatuses: statuses,
                        directTokens: existing.directTokens,
                        descendantTokens: existing.descendantTokens,
                        treeTotalTokens: existing.treeTotalTokens,
                        directCallCount: existing.directCallCount,
                        descendantCallCount: existing.descendantCallCount
                    )
                    sessionRecordsByAgent[agent]?[sid] = next
                    updated.append(next)
                }
            }
        }
        return updated
    }

    private func countSubagentCalls(rootID: String, childrenByParent: [String: [SessionRecord]]) -> Int {
        var visited: Set<String> = [rootID]
        var queue = [rootID]
        var total = 0
        while !queue.isEmpty {
            let parentID = queue.removeFirst()
            for child in childrenByParent[parentID] ?? [] where !visited.contains(child.sessionID) {
                visited.insert(child.sessionID)
                total += child.directCallCount
                queue.append(child.sessionID)
            }
        }
        return total
    }

    private func upsertSessionRecord(from envelope: HookEnvelope, now: Date) {
        let agent = envelope.agent
        let sid = envelope.sessionID
        let existing = sessionRecordsByAgent[agent]?[sid]

        let resolvedParent = envelope.parentSessionID ?? existing?.parentSessionID
        let resolvedRoot = resolvedParent.flatMap { sessionRecordsByAgent[agent]?[$0]?.rootSessionID ?? $0 }
            ?? existing?.rootSessionID ?? sid
        let resolvedIsSub = (envelope.isSubagent ?? false) || (resolvedParent != nil) || (existing?.isSubagent ?? false)
        let resolvedSurface: SessionSurface
        if let s = envelope.surface, s != .unknown {
            resolvedSurface = s
        } else if let exS = existing?.surface, exS != .unknown {
            resolvedSurface = exS
        } else {
            resolvedSurface = resolvedIsSub ? .subagent : .unknown
        }

        let key = invocationKey(agent: agent, sessionID: sid)
        let hasOtherActive = activeCalls.values.contains { $0.agent == agent && $0.sessionID == sid }
        let hasActiveInv = activeInvocations[key] != nil
        let isWaiting = waitingForPermission[key] != nil
        let isHistoricalReplay = now.timeIntervalSince(envelope.receivedAt) > Self.recentSessionEvidenceWindow

        let lifecycle: SessionLifecycleState
        if envelope.phase == .sessionEnd {
            lifecycle = .ended
        } else if isHistoricalReplay && !hasOtherActive && !hasActiveInv && !isWaiting {
            lifecycle = existing?.lifecycleState ?? (existing?.endedAt != nil ? .ended : .historical)
        } else {
            switch envelope.phase {
            case .sessionEnd:
                lifecycle = .ended
            case .waitingForPermission:
                lifecycle = .waiting
            case .toolStart, .invocationStart:
                lifecycle = .working
            case .toolComplete, .toolFail:
                if existing?.lifecycleState == .ended {
                    lifecycle = .ended
                } else if isWaiting {
                    lifecycle = .waiting
                } else {
                    lifecycle = (hasOtherActive || hasActiveInv) ? .working : .idle
                }
            case .stop, .invocationEnd:
                if existing?.lifecycleState == .ended {
                    lifecycle = .ended
                } else if isWaiting {
                    lifecycle = .waiting
                } else {
                    lifecycle = hasOtherActive ? .working : .idle
                }
            case .sessionStart:
                lifecycle = existing?.lifecycleState == .ended ? .ended : .idle
            case .modelUpdate, .toolFileDetails, .unknown:
                if existing?.lifecycleState == .ended {
                    lifecycle = .ended
                } else if isWaiting {
                    lifecycle = .waiting
                } else if hasOtherActive || hasActiveInv {
                    lifecycle = .working
                } else {
                    lifecycle = existing?.lifecycleState ?? .historical
                }
            }
        }

        let started = min(existing?.startedAt ?? envelope.receivedAt, envelope.receivedAt)
        let lastSeen = max(existing?.lastActivityAt ?? envelope.receivedAt, envelope.receivedAt)
        let ended = envelope.phase == .sessionEnd ? max(existing?.endedAt ?? envelope.receivedAt, envelope.receivedAt) : existing?.endedAt

        sessionRecordsByAgent[agent, default: [:]][sid] = SessionRecord(
            sessionID: sid,
            agent: agent,
            rootSessionID: resolvedRoot,
            parentSessionID: resolvedParent,
            isSubagent: resolvedIsSub,
            forkedFromSessionID: envelope.forkedFromSessionID ?? existing?.forkedFromSessionID,
            resumedFromSessionID: existing?.resumedFromSessionID,
            surface: resolvedSurface,
            workspacePath: envelope.workingDirectory ?? existing?.workspacePath,
            gitBranch: existing?.gitBranch,
            sandboxPolicy: envelope.sandboxPolicy ?? existing?.sandboxPolicy,
            approvalMode: envelope.approvalMode ?? existing?.approvalMode,
            lifecycleState: lifecycle,
            startedAt: started,
            endedAt: ended,
            lastActivityAt: lastSeen,
            sourceStatuses: buildSourceStatusMap(agent: agent, seen: sessionSourcesByAgent[agent]?[sid] ?? []),
            directTokens: existing?.directTokens,
            descendantTokens: existing?.descendantTokens,
            treeTotalTokens: existing?.treeTotalTokens,
            directCallCount: existing?.directCallCount ?? 0,
            descendantCallCount: existing?.descendantCallCount ?? 0
        )
    }

    private func markSessionActive(_ envelope: HookEnvelope, now: Date) {
        guard now.timeIntervalSince(envelope.receivedAt) <= Self.recentSessionEvidenceWindow else { return }
        let agent = envelope.agent
        let session = envelope.sessionID
        if let active = activeSessionsByAgent[agent], active[session] == nil, active.count >= 4096 {
            let oldest = active.sorted { $0.value < $1.value }.prefix(512).map(\.key)
            for id in oldest {
                activeSessionsByAgent[agent]?.removeValue(forKey: id)
                sessionSourcesByAgent[agent]?.removeValue(forKey: id)
                sessionRecordsByAgent[agent]?.removeValue(forKey: id)
                let key = invocationKey(agent: agent, sessionID: id)
                activeInvocations.removeValue(forKey: key)
                selectedModels.removeValue(forKey: key)
                waitingForPermission.removeValue(forKey: key)
            }
        }
        let previous = activeSessionsByAgent[agent]?[session] ?? .distantPast
        activeSessionsByAgent[agent, default: [:]][session] = max(previous, envelope.receivedAt)
    }

    private func invocationKey(agent: AgentKind, sessionID: String) -> String {
        "\(agent.rawValue)|\(sessionID)"
    }

    private func activeInvocation(for envelope: HookEnvelope) -> ActiveInvocation? {
        let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
        guard let invocation = activeInvocations[key], envelope.receivedAt >= invocation.startedAt,
              envelope.turnID == nil || envelope.turnID == invocation.turnID else { return nil }
        return invocation
    }

    private func markInvocationUsedTool(_ envelope: HookEnvelope) {
        guard var invocation = activeInvocation(for: envelope) else { return }
        invocation.hadToolCall = true
        invocation.lastProgressAt = max(invocation.lastProgressAt, envelope.receivedAt)
        activeInvocations[invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)] = invocation
    }

    private func handleToolStart(_ envelope: HookEnvelope, ingestedAt: Date) -> ToolEvent? {
        let callKey = resolveStartKey(for: envelope)

        if var existing = activeCalls[callKey] {
            if envelope.securityBlocked != true, let incident = envelope.hookIncident,
               existing.hookIncident?.incidentID != incident.incidentID {
                fillOperationDetails(in: &existing, from: envelope)
                activeCalls[callKey] = existing
                return existing
            }
            guard envelope.securityBlocked == true else { return nil }
            activeCalls.removeValue(forKey: callKey)
            existing.securityBlocked = true
            existing.securityRuleID = envelope.securityRuleID
            existing.securityIncidentID = envelope.securityIncidentID
            existing.hookIncident = envelope.hookIncident
            existing.errorMessage = envelope.errorMessage
            existing.status = .cancelled
            existing.completedAt = envelope.receivedAt
            existing.duration = 0
            appendToRecent(existing, callKey: callKey)
            recordLastCompletion(existing)
            return existing
        }
        if let recentID = recentIndexByCallKey[callKey],
           let index = recentEvents.firstIndex(where: { $0.id == recentID }) {
            var existing = recentEvents[index]
            guard !existing.securityBlocked else { return nil }
            if existing.duration == nil, let completed = existing.completedAt, envelope.receivedAt < completed {
                existing.timestamp = envelope.receivedAt
                existing.duration = completed.timeIntervalSince(envelope.receivedAt)
            } else if envelope.hookIncident == nil || existing.hookIncident != nil {
                return nil
            }
            fillOperationDetails(in: &existing, from: envelope)
            recentEvents.remove(at: index)
            appendToRecent(existing, callKey: callKey)
            recordLastCompletion(existing)
            return existing
        }
        guard activeCalls.count < 4096 || envelope.securityBlocked == true else {
            removeFromStack(agent: envelope.agent, sessionID: envelope.sessionID, toolName: envelope.toolName ?? "", callKey: callKey)
            droppedEventsCount += 1
            return nil
        }

        let turn = activeInvocation(for: envelope)
        let event = ToolEvent(
            id: envelope.id,
            sessionID: envelope.sessionID,
            toolCallID: envelope.toolCallID,
            agent: envelope.agent,
            agentName: envelope.agentName,
            toolName: envelope.toolName ?? envelope.hookEvent,
            category: envelope.category,
            activeTitle: envelope.activeTitle.isEmpty ? "Running \(envelope.toolName ?? "tool")" : envelope.activeTitle,
            completedTitle: envelope.completedTitle.isEmpty ? "Executed \(envelope.toolName ?? "tool")" : envelope.completedTitle,
            summary: envelope.summary,
            model: envelope.model ?? (turn?.isModelSelection == false ? turn?.model : nil),
            turnID: envelope.turnID ?? turn?.turnID,
            invocationID: envelope.invocationID,
            parentSessionID: envelope.parentSessionID,
            surface: envelope.surface,
            argumentsSummary: envelope.argumentsSummary,
            timestamp: envelope.receivedAt,
            ingestedAt: ingestedAt,
            workingDirectory: envelope.workingDirectory,
            status: (envelope.securityBlocked ?? false) ? .cancelled : .running,
            errorMessage: envelope.errorMessage,
            source: envelope.source,
            sourceDetail: envelope.sourceDetail,
            processID: envelope.processID,
            fileOperations: envelope.fileOperations,
            formattedCommand: envelope.formattedCommand,
            reportedHostname: envelope.reportedHostname,
            securityBlocked: envelope.securityBlocked ?? false,
            securityRuleID: envelope.securityRuleID,
            securityIncidentID: envelope.securityIncidentID,
            hookIncident: envelope.hookIncident
        )

        incrementCounters(for: event)
        if envelope.securityBlocked == true {
            var blockedEvent = event
            blockedEvent.completedAt = envelope.receivedAt
            blockedEvent.duration = 0
            appendToRecent(blockedEvent, callKey: callKey)
            recordLastCompletion(blockedEvent)
            return blockedEvent
        }
        activeCalls[callKey] = event
        return event
    }

    private func handleToolFinish(_ envelope: HookEnvelope, status: ToolStatus, ingestedAt: Date) -> ToolEvent? {
        let exactKey = resolveFinishKey(for: envelope)
        if var existing = activeCalls.removeValue(forKey: exactKey) {
            let callKey = exactKey
            existing.status = status
            existing.completedAt = max(existing.timestamp, envelope.receivedAt)
            existing.ingestedAt = ingestedAt
            existing.duration = envelope.reportedDuration ?? (envelope.receivedAt >= existing.timestamp
                ? envelope.receivedAt.timeIntervalSince(existing.timestamp) : nil)
            existing.exitCode = envelope.exitCode ?? existing.exitCode
            existing.errorMessage = envelope.errorMessage ?? existing.errorMessage
            fillOperationDetails(in: &existing, from: envelope)
            appendToRecent(existing, callKey: callKey)
            recordLastCompletion(existing)
            return existing
        }

        let callKey = exactKey

        // If a completion already updated an entry for this callKey, update it rather than double-counting.
        if let existingID = recentIndexByCallKey[callKey],
           let idx = recentEvents.firstIndex(where: { $0.id == existingID }) {
            var updated = recentEvents[idx]
            if !updated.securityBlocked && (updated.status == .running || updated.status == .unknown || status == .failed || status == .cancelled) {
                updated.status = status
                updated.completedAt = envelope.receivedAt
                updated.ingestedAt = ingestedAt
                if updated.duration == nil, envelope.receivedAt > updated.timestamp {
                    updated.duration = envelope.receivedAt.timeIntervalSince(updated.timestamp)
                }
                updated.duration = envelope.reportedDuration ?? updated.duration
                updated.exitCode = envelope.exitCode ?? updated.exitCode
                updated.errorMessage = envelope.errorMessage ?? updated.errorMessage
                fillOperationDetails(in: &updated, from: envelope)
                recentEvents[idx] = updated
                recordLastCompletion(updated)
                return updated
            }
            return enrichCompletedCall(envelope, callKey: callKey, ingestedAt: ingestedAt)
        }

        // Completion arrived without a matching start (e.g. Codex hosted search or mid-session startup):
        // Record and count once.
        let turn = activeInvocation(for: envelope)
        let event = ToolEvent(
            id: envelope.id,
            sessionID: envelope.sessionID,
            toolCallID: envelope.toolCallID,
            agent: envelope.agent,
            agentName: envelope.agentName,
            toolName: envelope.toolName ?? envelope.hookEvent,
            category: envelope.category,
            activeTitle: envelope.activeTitle.isEmpty ? "Running \(envelope.toolName ?? "tool")" : envelope.activeTitle,
            completedTitle: envelope.completedTitle.isEmpty ? "Executed \(envelope.toolName ?? "tool")" : envelope.completedTitle,
            summary: envelope.summary,
            model: envelope.model ?? (turn?.isModelSelection == false ? turn?.model : nil),
            turnID: envelope.turnID ?? turn?.turnID,
            invocationID: envelope.invocationID,
            parentSessionID: envelope.parentSessionID,
            surface: envelope.surface,
            argumentsSummary: envelope.argumentsSummary,
            timestamp: envelope.receivedAt,
            completedAt: envelope.receivedAt,
            ingestedAt: ingestedAt,
            workingDirectory: envelope.workingDirectory,
            status: status,
            duration: envelope.reportedDuration,
            exitCode: envelope.exitCode,
            errorMessage: envelope.errorMessage,
            source: envelope.source,
            sourceDetail: envelope.sourceDetail,
            processID: envelope.processID,
            fileOperations: envelope.fileOperations,
            formattedCommand: envelope.formattedCommand,
            reportedHostname: envelope.reportedHostname,
            securityBlocked: envelope.securityBlocked ?? false,
            securityRuleID: envelope.securityRuleID,
            securityIncidentID: envelope.securityIncidentID,
            hookIncident: envelope.hookIncident
        )
        incrementCounters(for: event)
        appendToRecent(event, callKey: callKey)
        recordLastCompletion(event)
        return event
    }

    private func fillOperationDetails(in event: inout ToolEvent, from envelope: HookEnvelope) {
        if let incident = envelope.hookIncident {
            event.hookIncident = incident
            event.securityRuleID = incident.ruleID
            event.securityIncidentID = incident.incidentID
        }
        if event.summary.isEmpty || event.summary == event.toolName,
           !envelope.summary.isEmpty, envelope.summary != envelope.toolName {
            event.summary = envelope.summary
        }
        event.argumentsSummary = event.argumentsSummary ?? envelope.argumentsSummary
        if event.fileOperations?.isEmpty != false {
            event.fileOperations = envelope.fileOperations
        }
        event.formattedCommand = event.formattedCommand ?? envelope.formattedCommand
        event.reportedHostname = event.reportedHostname ?? envelope.reportedHostname
    }

    private func enrichCompletedCall(_ envelope: HookEnvelope, callKey: String, ingestedAt: Date) -> ToolEvent? {
        guard let id = recentIndexByCallKey[callKey],
              let index = recentEvents.firstIndex(where: { $0.id == id }) else { return nil }
        let previous = recentEvents[index]
        guard !previous.securityBlocked else { return nil }
        var event = previous
        fillOperationDetails(in: &event, from: envelope)
        event.duration = envelope.reportedDuration ?? previous.duration
        let reportedStatus: ToolStatus = envelope.isInterrupt ? .cancelled : (envelope.phase == .toolFail ? .failed : .completed)
        if previous.status != reportedStatus &&
            (previous.status == .unknown || previous.status == .running || reportedStatus == .failed || reportedStatus == .cancelled) {
            event.status = reportedStatus
            event.completedAt = max(event.timestamp, envelope.receivedAt)
            event.exitCode = envelope.exitCode ?? event.exitCode
            event.errorMessage = envelope.errorMessage ?? event.errorMessage
        }
        guard event != previous else { return nil }
        event.ingestedAt = ingestedAt
        recentEvents[index] = event
        if lastCompletedByAgent[event.agent]?.id == id { recordLastCompletion(event) }
        return event
    }

    func enrichPatchFiles(_ details: [HookEnvelope]) {
        for envelope in details {
            guard clearedThrough.map({ envelope.receivedAt > $0 }) ?? true,
                  envelope.agent == .codex, envelope.source == .sessionLog,
                  let callID = envelope.toolCallID, !callID.isEmpty,
                  envelope.fileOperations?.isEmpty == false,
                  let id = recentIndexByCallKey[resolveFinishKey(for: envelope)],
                  let index = recentEvents.firstIndex(where: { $0.id == id }) else { continue }
            var event = recentEvents[index]
            guard !event.securityBlocked, event.toolName == "apply_patch", event.status == .completed else { continue }
            fillOperationDetails(in: &event, from: envelope)
            recentEvents[index] = event
            if lastCompletedByAgent[event.agent]?.id == id { recordLastCompletion(event) }
        }
    }

    private func resolveStartKey(for envelope: HookEnvelope) -> String {
        if let toolCallID = envelope.toolCallID, !toolCallID.isEmpty {
            return "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(toolCallID)"
        }
        let stackKey = "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(envelope.toolName ?? "")"
        let generatedKey = "\(stackKey)|\(envelope.id.uuidString)"
        if envelope.securityBlocked != true {
            activeKeyStacks[stackKey, default: []].append(generatedKey)
        }
        return generatedKey
    }

    private func resolveFinishKey(for envelope: HookEnvelope) -> String {
        if let toolCallID = envelope.toolCallID, !toolCallID.isEmpty {
            return "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(toolCallID)"
        }
        let stackKey = "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(envelope.toolName ?? "")"
        if var stack = activeKeyStacks[stackKey], !stack.isEmpty {
            let key = stack.removeLast()
            activeKeyStacks[stackKey] = stack.isEmpty ? nil : stack
            return key
        }
        return "\(stackKey)|\(envelope.id.uuidString)"
    }

    private func removeFromStack(agent: AgentKind, sessionID: String, toolName: String, callKey: String) {
        let stackKey = "\(agent.rawValue)|\(sessionID)|\(toolName)"
        guard var stack = activeKeyStacks[stackKey] else { return }
        stack.removeAll { $0 == callKey }
        activeKeyStacks[stackKey] = stack.isEmpty ? nil : stack
    }

    private func closeDanglingCalls(agent: AgentKind, sessionID: String, at date: Date, status: ToolStatus) -> [ToolEvent] {
        let matchingKeys = activeCalls.compactMap { key, event in
            event.agent == agent && event.sessionID == sessionID && event.timestamp <= date ? key : nil
        }
        return closeCalls(matchingKeys, status: status)
    }

    @discardableResult
    public func expireRunningCalls(now: Date = Date(), disabledHooks: Set<AgentKind> = []) -> [ToolEvent] {
        func isDisabled(_ agent: AgentKind, _ source: EventSource) -> Bool {
            source == .harnessHook && disabledHooks.contains(agent)
        }
        let expiredKeys = activeCalls.compactMap { key, event in
            now.timeIntervalSince(event.timestamp) > staleRunningTimeout || isDisabled(event.agent, event.source) ? key : nil
        }
        activeInvocations = activeInvocations.filter {
            now.timeIntervalSince($0.value.lastProgressAt) <= staleInvocationTimeout && !isDisabled($0.value.agent, $0.value.source)
        }
        waitingForPermission = waitingForPermission.filter {
            now.timeIntervalSince($0.value.since) <= staleRunningTimeout && !isDisabled($0.value.agent, $0.value.source)
        }
        for agent in disabledHooks { lastHookEventAtByAgent.removeValue(forKey: agent) }
        let closed = closeCalls(expiredKeys, status: .unknown)
        demoteFinishedWorkingSessions()
        return closed
    }

    /// Reconciles session states against OS evidence and expires idle sessions whose liveness cannot be confirmed.
    @discardableResult
    public func reconcileSessionStates(
        inactiveAgents: Set<AgentKind>,
        liveClaudeSessionIDs: Set<String>?,
        startupCatchUpCutoff: Date? = nil,
        now: Date = Date()
    ) -> (sessions: [SessionRecord], closedCalls: [ToolEvent]) {
        var changed: [SessionRecord] = []
        var closedCalls: [ToolEvent] = []

        for agent in inactiveAgents {
            // Leave sessions with activity inside a short startup grace window untouched to avoid racing hook arrival.
            let staleCallKeys = activeCalls.compactMap { key, ev in
                ev.agent == agent && now.timeIntervalSince(ev.timestamp) > 20 ? key : nil
            }
            if !staleCallKeys.isEmpty {
                closedCalls += closeCalls(staleCallKeys, status: .unknown)
            }
            activeInvocations = activeInvocations.filter {
                !($0.value.agent == agent && now.timeIntervalSince($0.value.lastProgressAt) > 20)
            }
            waitingForPermission = waitingForPermission.filter {
                !($0.value.agent == agent && now.timeIntervalSince($0.value.since) > 20)
            }
        }

        for agent in sessionRecordsByAgent.keys {
            guard var records = sessionRecordsByAgent[agent] else { continue }
            var didMutateAgent = false
            for (sid, rec) in records {
                guard rec.lifecycleState.isOpen else { continue }
                let key = invocationKey(agent: agent, sessionID: sid)
                let hasLiveCall = activeCalls.values.contains { $0.agent == agent && $0.sessionID == sid }
                let hasLiveInv = activeInvocations[key] != nil
                let isWaiting = waitingForPermission[key] != nil

                guard !hasLiveCall, !hasLiveInv, !isWaiting else { continue }
                let age = now.timeIntervalSince(rec.lastActivityAt)
                let confirmedOpen = agent == .claudeCode && liveClaudeSessionIDs?.contains(sid) == true && !inactiveAgents.contains(agent)
                let processExited = inactiveAgents.contains(agent) ||
                    (agent == .claudeCode && liveClaudeSessionIDs?.contains(sid) == false)
                let staleAtStartup = startupCatchUpCutoff.map { cutoff in
                    rec.lastActivityAt < cutoff && (rec.isSubagent || rec.lastActivityAt < cutoff.addingTimeInterval(-Self.recentSessionEvidenceWindow))
                } ?? false
                let shouldDemoteToHistorical = (processExited && age > 20) ||
                    (!confirmedOpen && (age > Self.recentSessionEvidenceWindow || staleAtStartup))

                if shouldDemoteToHistorical {
                    activeSessionsByAgent[agent]?.removeValue(forKey: sid)
                    let next = copySession(rec, lifecycleState: rec.endedAt != nil ? .ended : .historical)
                    records[sid] = next
                    changed.append(next)
                    didMutateAgent = true
                } else if rec.lifecycleState.isInProgress {
                    let next = copySession(rec, lifecycleState: rec.endedAt != nil ? .ended : .idle)
                    records[sid] = next
                    changed.append(next)
                    didMutateAgent = true
                }
            }
            if didMutateAgent {
                sessionRecordsByAgent[agent] = records
            }
        }

        return (changed, closedCalls)
    }

    private func demoteFinishedWorkingSessions() {
        for agent in sessionRecordsByAgent.keys {
            guard var records = sessionRecordsByAgent[agent] else { continue }
            var mutated = false
            for (sid, rec) in records where rec.lifecycleState.isInProgress {
                let key = invocationKey(agent: agent, sessionID: sid)
                let hasLiveCall = activeCalls.values.contains { $0.agent == agent && $0.sessionID == sid }
                let hasLiveInv = activeInvocations[key] != nil
                let isWaiting = waitingForPermission[key] != nil
                if !hasLiveCall && !hasLiveInv && !isWaiting {
                    records[sid] = copySession(rec, lifecycleState: rec.endedAt != nil ? .ended : .idle)
                    mutated = true
                }
            }
            if mutated {
                sessionRecordsByAgent[agent] = records
            }
        }
    }

    private func copySession(_ rec: SessionRecord, lifecycleState: SessionLifecycleState) -> SessionRecord {
        SessionRecord(
            sessionID: rec.sessionID,
            agent: rec.agent,
            rootSessionID: rec.rootSessionID,
            parentSessionID: rec.parentSessionID,
            isSubagent: rec.isSubagent,
            forkedFromSessionID: rec.forkedFromSessionID,
            resumedFromSessionID: rec.resumedFromSessionID,
            surface: rec.surface,
            workspacePath: rec.workspacePath,
            gitBranch: rec.gitBranch,
            sandboxPolicy: rec.sandboxPolicy,
            approvalMode: rec.approvalMode,
            lifecycleState: lifecycleState,
            startedAt: rec.startedAt,
            endedAt: rec.endedAt,
            lastActivityAt: rec.lastActivityAt,
            sourceStatuses: rec.sourceStatuses,
            directTokens: rec.directTokens,
            descendantTokens: rec.descendantTokens,
            treeTotalTokens: rec.treeTotalTokens,
            directCallCount: rec.directCallCount,
            descendantCallCount: rec.descendantCallCount
        )
    }

    private func closeCalls(_ keys: [String], status: ToolStatus) -> [ToolEvent] {
        keys.compactMap { key in
            guard var event = activeCalls.removeValue(forKey: key) else { return nil }
            removeFromStack(agent: event.agent, sessionID: event.sessionID, toolName: event.toolName, callKey: key)
            event.status = status
            appendToRecent(event, callKey: key)
            return event
        }
    }

    private func recordLastCompletion(_ event: ToolEvent) {
        if let previous = lastCompletedByAgent[event.agent], previous.id != event.id,
           (previous.completedAt ?? previous.timestamp) > (event.completedAt ?? event.timestamp) { return }
        lastCompletedByAgent[event.agent] = event
    }

    private func appendToRecent(_ event: ToolEvent, callKey: String) {
        let index = recentEvents.firstIndex { $0.timestamp <= event.timestamp } ?? recentEvents.endIndex
        guard index < maxRecentEvents else { return }
        recentEvents.insert(event, at: index)
        recentIndexByCallKey[callKey] = event.id

        if recentEvents.count > maxRecentEvents {
            let overflow = recentEvents.suffix(from: maxRecentEvents)
            let evictedIDs = Set(overflow.map(\.id))
            recentEvents.removeLast(recentEvents.count - maxRecentEvents)
            recentIndexByCallKey = recentIndexByCallKey.filter { !evictedIDs.contains($0.value) }
        }
    }

    private func incrementCounters(for event: ToolEvent) {
        recentTimestamps.append((event.agent, event.timestamp))
        if recentTimestamps.count > 4096 {
            let cutoff = event.timestamp.addingTimeInterval(-60)
            recentTimestamps.removeAll { $0.ts < cutoff }
        }
        if SpoolPaths.dayKey(for: event.timestamp) == currentDayKey {
            let bucket = event.category.summaryBucket
            categoryCountsToday[bucket, default: 0] += 1
            var agentBuckets = categoryCountsByAgentToday[event.agent] ?? [:]
            agentBuckets[bucket, default: 0] += 1
            categoryCountsByAgentToday[event.agent] = agentBuckets
            totalCallsToday += 1
        }
        if let rec = sessionRecordsByAgent[event.agent]?[event.sessionID] {
            sessionRecordsByAgent[event.agent]?[event.sessionID] = SessionRecord(
                sessionID: rec.sessionID,
                agent: rec.agent,
                rootSessionID: rec.rootSessionID,
                parentSessionID: rec.parentSessionID,
                isSubagent: rec.isSubagent,
                forkedFromSessionID: rec.forkedFromSessionID,
                resumedFromSessionID: rec.resumedFromSessionID,
                surface: rec.surface,
                workspacePath: rec.workspacePath,
                gitBranch: rec.gitBranch,
                sandboxPolicy: rec.sandboxPolicy,
                approvalMode: rec.approvalMode,
                lifecycleState: rec.lifecycleState,
                startedAt: rec.startedAt,
                endedAt: rec.endedAt,
                lastActivityAt: rec.lastActivityAt,
                sourceStatuses: rec.sourceStatuses,
                directTokens: rec.directTokens,
                descendantTokens: rec.descendantTokens,
                treeTotalTokens: rec.treeTotalTokens,
                directCallCount: rec.directCallCount + 1,
                descendantCallCount: rec.descendantCallCount
            )
        }
    }

    private func rolloverDayIfNeeded(for date: Date) {
        let dayKey = SpoolPaths.dayKey(for: date)
        if dayKey != currentDayKey {
            currentDayKey = dayKey
            categoryCountsToday.removeAll()
            categoryCountsByAgentToday.removeAll()
            totalCallsToday = 0
        }
    }

    private func makeDedupKey(for envelope: HookEnvelope) -> String {
        if let callID = envelope.toolCallID, !callID.isEmpty {
            return "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(envelope.phase.rawValue)|\(callID)"
        }
        if let turnID = envelope.turnID, envelope.phase == .invocationStart || envelope.phase == .invocationEnd {
            return "turn|\(envelope.agent.rawValue)|\(envelope.sessionID)|\(envelope.phase.rawValue)|\(turnID)"
        }
        return envelope.id.uuidString
    }

    private func recordDedupKey(_ key: String) {
        seenEnvelopeKeys.insert(key)
        seenEnvelopeOrder.append(key)
        if seenEnvelopeOrder.count > 4000 {
            let removeCount = seenEnvelopeOrder.count - 4000
            for oldKey in seenEnvelopeOrder.prefix(removeCount) {
                seenEnvelopeKeys.remove(oldKey)
            }
            seenEnvelopeOrder.removeFirst(removeCount)
        }
    }
}
