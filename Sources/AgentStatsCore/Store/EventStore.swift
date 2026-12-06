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
    private var totalCallsToday: Int = 0

    private var recentTimestamps: [Date] = []
    private var lastCompletedByAgent: [AgentKind: ToolEvent] = [:]
    private var lastActivityAtByAgent: [AgentKind: Date] = [:]
    private var lastEventSourceByAgent: [AgentKind: EventSource] = [:]
    private var lastHookEventAtByAgent: [AgentKind: Date] = [:]
    private var activeSessionsByAgent: [AgentKind: [String: Date]] = [:]
    private var seenEnvelopeKeys: Set<String> = []
    private var seenEnvelopeOrder: [String] = []
    private var parseErrorsCount: Int = 0
    private var droppedEventsCount: Int = 0
    private var clearedThrough: Date?

    public init(maxRecentEvents: Int = 1000, staleRunningTimeout: TimeInterval = 180) {
        self.maxRecentEvents = max(1, maxRecentEvents)
        self.staleRunningTimeout = staleRunningTimeout
        self.currentDayKey = SpoolPaths.dayKey(for: Date())
    }

    @discardableResult
    public func ingest(_ envelope: HookEnvelope, now: Date = Date()) -> ToolEvent? {
        process(envelope, now: now).first
    }

    private func process(_ envelope: HookEnvelope, now: Date) -> [ToolEvent] {
        guard clearedThrough.map({ envelope.receivedAt > $0 }) ?? true else { return [] }
        guard envelope.phase != .toolFileDetails else { return [] }
        rolloverDayIfNeeded(for: now)

        // A hook can arrive after the session log has already supplied the same call.
        if envelope.source == .harnessHook,
           envelope.receivedAt >= (lastHookEventAtByAgent[envelope.agent] ?? .distantPast) {
            lastHookEventAtByAgent[envelope.agent] = envelope.receivedAt
        }

        if envelope.phase == .modelUpdate { return updateModel(envelope) }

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
            markSessionActive(envelope)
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
            markSessionActive(envelope)
            let invKey = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission[invKey] = (
                agent: envelope.agent,
                since: envelope.receivedAt,
                reason: envelope.summary.isEmpty ? "Approval requested" : envelope.summary,
                source: envelope.source
            )

        case .invocationStart:
            markSessionActive(envelope)
            let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission.removeValue(forKey: key)
            let model = envelope.model ?? (envelope.agent == .antigravity ? ReportedModel(envelope.argumentsSummary) : nil)
            if let model { recordModel(model, from: envelope) }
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

        case .invocationEnd:
            markSessionActive(envelope)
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
            markSessionActive(envelope)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(envelope)
            persistedEvent = handleToolStart(envelope, ingestedAt: envelope.ingestedAt ?? now)

        case .toolComplete:
            markSessionActive(envelope)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(envelope)
            persistedEvent = handleToolFinish(envelope, status: .completed, ingestedAt: envelope.ingestedAt ?? now)

        case .toolFail:
            markSessionActive(envelope)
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
        totalCallsToday = 0
        recentTimestamps.removeAll()
        lastCompletedByAgent.removeAll()
        lastActivityAtByAgent.removeAll()
        lastEventSourceByAgent.removeAll()
        lastHookEventAtByAgent.removeAll()
        activeSessionsByAgent.removeAll()
        seenEnvelopeKeys.removeAll()
        seenEnvelopeOrder.removeAll()
        parseErrorsCount = 0
        droppedEventsCount = 0
    }

    public func snapshot(now: Date = Date()) -> EventStoreSnapshot {
        rolloverDayIfNeeded(for: now)

        let windowStart = now.addingTimeInterval(-60)
        recentTimestamps.removeAll { $0 < windowStart }

        var buckets = Array(repeating: 0, count: 60)
        for ts in recentTimestamps {
            let age = now.timeIntervalSince(ts)
            if age >= 0 && age < 60 {
                let index = min(59, max(0, 59 - Int(age)))
                buckets[index] += 1
            }
        }

        let sortedActive = activeCalls.values.sorted { $0.timestamp > $1.timestamp }
        let sessionsWithTools = Set(sortedActive.map { invocationKey(agent: $0.agent, sessionID: $0.sessionID) })
        var pendingTurns: [AgentKind: Int] = [:]
        var invocationsByAgent: [AgentKind: Date] = [:]
        var modelSessions: [AgentKind: [SessionModelActivity]] = [:]
        for (key, inv) in activeInvocations {
            if let model = inv.model {
                modelSessions[inv.agent, default: []].append(SessionModelActivity(sessionID: inv.sessionID,
                    model: model, workspace: inv.workingDirectory, timestamp: inv.startedAt, isSelection: inv.isModelSelection))
            }
            if !sessionsWithTools.contains(key) { pendingTurns[inv.agent, default: 0] += 1 }
            invocationsByAgent[inv.agent] = max(inv.startedAt, invocationsByAgent[inv.agent] ?? .distantPast)
        }

        var waitingByAgent: [AgentKind: (since: Date, reason: String)] = [:]
        for (key, item) in waitingForPermission {
            if activeInvocations[key] == nil, !sessionsWithTools.contains(key) {
                pendingTurns[item.agent, default: 0] += 1
            }
            waitingByAgent[item.agent] = (since: item.since, reason: item.reason)
        }

        return EventStoreSnapshot(
            activeCalls: sortedActive,
            recentEvents: recentEvents,
            categoryCountsToday: categoryCountsToday,
            totalCallsToday: totalCallsToday,
            last60SecondsBuckets: buckets,
            callsPerMinute: recentTimestamps.count,
            lastCompletedByAgent: lastCompletedByAgent,
            lastActivityAtByAgent: lastActivityAtByAgent,
            lastEventSourceByAgent: lastEventSourceByAgent,
            lastHookEventAtByAgent: lastHookEventAtByAgent,
            activeSessionIDsByAgent: activeSessionsByAgent.mapValues { Set($0.keys) },
            activeInvocationsByAgent: invocationsByAgent,
            pendingTurnCountsByAgent: pendingTurns,
            activeModelsByAgent: modelSessions.mapValues { sessions in
                sessions.sorted {
                    if $0.model.isAuxiliary != $1.model.isAuxiliary { return !$0.model.isAuxiliary }
                    if $0.timestamp == $1.timestamp { return $0.sessionID < $1.sessionID }
                    return $0.timestamp > $1.timestamp
                }
            },
            latestModelsByAgent: latestModelsByAgent,
            waitingForPermissionByAgent: waitingByAgent,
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

    private func updateModel(_ envelope: HookEnvelope) -> [ToolEvent] {
        guard let model = envelope.model else { return [] }
        let isSelection = envelope.source == .harnessHook
        if isSelection { markSessionActive(envelope) }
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

    private func markSessionActive(_ envelope: HookEnvelope) {
        let agent = envelope.agent
        let session = envelope.sessionID
        if let active = activeSessionsByAgent[agent], active[session] == nil, active.count >= 4096 {
            let oldest = active.sorted { $0.value < $1.value }.prefix(512).map(\.key)
            for id in oldest {
                activeSessionsByAgent[agent]?.removeValue(forKey: id)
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
            now.timeIntervalSince($0.value.lastProgressAt) <= 180 && !isDisabled($0.value.agent, $0.value.source)
        }
        waitingForPermission = waitingForPermission.filter {
            now.timeIntervalSince($0.value.since) <= staleRunningTimeout && !isDisabled($0.value.agent, $0.value.source)
        }
        for agent in disabledHooks { lastHookEventAtByAgent.removeValue(forKey: agent) }
        return closeCalls(expiredKeys, status: .unknown)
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
        recentTimestamps.append(event.timestamp)
        if SpoolPaths.dayKey(for: event.timestamp) == currentDayKey {
            let bucket = event.category.summaryBucket
            categoryCountsToday[bucket, default: 0] += 1
            totalCallsToday += 1
        }
    }

    private func rolloverDayIfNeeded(for date: Date) {
        let dayKey = SpoolPaths.dayKey(for: date)
        if dayKey != currentDayKey {
            currentDayKey = dayKey
            categoryCountsToday.removeAll()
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
