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
    public let activeSessionIDsByAgent: [AgentKind: Set<String>]
    public let activeInvocationsByAgent: [AgentKind: Date]
    public let generatingModelByAgent: [AgentKind: String]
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
        activeSessionIDsByAgent: [AgentKind: Set<String>] = [:],
        activeInvocationsByAgent: [AgentKind: Date] = [:],
        generatingModelByAgent: [AgentKind: String] = [:],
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
        self.activeSessionIDsByAgent = activeSessionIDsByAgent
        self.activeInvocationsByAgent = activeInvocationsByAgent
        self.generatingModelByAgent = generatingModelByAgent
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
            lhs.activeSessionIDsByAgent == rhs.activeSessionIDsByAgent &&
            lhs.activeInvocationsByAgent == rhs.activeInvocationsByAgent &&
            lhs.generatingModelByAgent == rhs.generatingModelByAgent &&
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
        let model: String?
        let workingDirectory: String?
        let processID: Int32?
        var hadToolCall: Bool
    }

    private var activeCalls: [String: ToolEvent] = [:]
    private var activeKeyStacks: [String: [String]] = [:]
    private var activeInvocations: [String: ActiveInvocation] = [:]
    private var waitingForPermission: [String: (agent: AgentKind, since: Date, reason: String)] = [:]
    private var recentEvents: [ToolEvent] = []
    private var recentIndexByCallKey: [String: UUID] = [:]

    private var currentDayKey: String
    private var categoryCountsToday: [ToolSummaryBucket: Int] = [:]
    private var totalCallsToday: Int = 0

    private var recentTimestamps: [Date] = []
    private var lastCompletedByAgent: [AgentKind: ToolEvent] = [:]
    private var lastActivityAtByAgent: [AgentKind: Date] = [:]
    private var lastEventSourceByAgent: [AgentKind: EventSource] = [:]
    private var activeSessionIDsByAgent: [AgentKind: Set<String>] = [:]
    private var seenEnvelopeKeys: Set<String> = []
    private var seenEnvelopeOrder: [String] = []
    private var parseErrorsCount: Int = 0
    private var droppedEventsCount: Int = 0

    private let dayFormatter: DateFormatter = {
        let df = DateFormatter()
        df.calendar = Calendar(identifier: .gregorian)
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        return df
    }()

    public init(maxRecentEvents: Int = 1000, staleRunningTimeout: TimeInterval = 900) {
        self.maxRecentEvents = max(1, maxRecentEvents)
        self.staleRunningTimeout = staleRunningTimeout
        let df = DateFormatter()
        df.calendar = Calendar(identifier: .gregorian)
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        self.currentDayKey = df.string(from: Date())
    }

    public func ingest(_ envelope: HookEnvelope, now: Date = Date()) {
        rolloverDayIfNeeded(for: envelope.receivedAt)

        // Deduplicate repeated deliveries (e.g. session log fallback + hook or file re-read)
        let dedupKey = makeDedupKey(for: envelope)
        if seenEnvelopeKeys.contains(dedupKey) {
            return
        }
        recordDedupKey(dedupKey)

        lastActivityAtByAgent[envelope.agent] = max(
            lastActivityAtByAgent[envelope.agent] ?? .distantPast,
            envelope.receivedAt
        )
        lastEventSourceByAgent[envelope.agent] = envelope.source

        switch envelope.phase {
        case .sessionStart:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))

        case .sessionEnd, .stop:
            if envelope.phase == .sessionEnd {
                activeSessionIDsByAgent[envelope.agent]?.remove(envelope.sessionID)
            }
            let invKey = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            activeInvocations.removeValue(forKey: invKey)
            waitingForPermission.removeValue(forKey: invKey)
            let endStatus: ToolStatus = envelope.isInterrupt ? .cancelled : .unknown
            closeDanglingCalls(agent: envelope.agent, sessionID: envelope.sessionID, at: envelope.receivedAt, status: endStatus)

        case .waitingForPermission:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            let invKey = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission[invKey] = (
                agent: envelope.agent,
                since: envelope.receivedAt,
                reason: envelope.summary.isEmpty ? "Approval requested" : envelope.summary
            )

        case .invocationStart:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission.removeValue(forKey: key)
            activeInvocations[key] = ActiveInvocation(
                agent: envelope.agent,
                agentName: envelope.agentName,
                sessionID: envelope.sessionID,
                startedAt: envelope.receivedAt,
                turnSummary: envelope.summary.isEmpty ? "Chat turn" : envelope.summary,
                model: envelope.argumentsSummary,
                workingDirectory: envelope.workingDirectory,
                processID: envelope.processID,
                hadToolCall: false
            )

        case .invocationEnd:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            let key = invocationKey(agent: envelope.agent, sessionID: envelope.sessionID)
            waitingForPermission.removeValue(forKey: key)
            if envelope.agent == .codex && envelope.hookEvent.lowercased() == "task_complete" {
                closeDanglingCalls(agent: envelope.agent, sessionID: envelope.sessionID, at: envelope.receivedAt, status: .completed)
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
                    argumentsSummary: inv.model,
                    timestamp: inv.startedAt,
                    completedAt: envelope.receivedAt,
                    workingDirectory: inv.workingDirectory,
                    status: .completed,
                    duration: max(0, envelope.receivedAt.timeIntervalSince(inv.startedAt)),
                    source: envelope.source,
                    sourceDetail: "Model turn (metadata only)",
                    processID: inv.processID
                )
                incrementCounters(for: event)
                appendToRecent(event, callKey: "inv|\(envelope.id.uuidString)")
                lastCompletedByAgent[event.agent] = event
            }

        case .toolStart:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(agent: envelope.agent, sessionID: envelope.sessionID)
            handleToolStart(envelope)

        case .toolComplete:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(agent: envelope.agent, sessionID: envelope.sessionID)
            handleToolFinish(envelope, status: .completed)

        case .toolFail:
            activeSessionIDsByAgent[envelope.agent, default: []].insert(envelope.sessionID)
            waitingForPermission.removeValue(forKey: invocationKey(agent: envelope.agent, sessionID: envelope.sessionID))
            markInvocationUsedTool(agent: envelope.agent, sessionID: envelope.sessionID)
            let finalStatus: ToolStatus = envelope.isInterrupt ? .cancelled : .failed
            handleToolFinish(envelope, status: finalStatus)

        case .unknown:
            droppedEventsCount += 1
        }

        pruneStaleRunningCalls(referenceDate: now)
    }

    public func recordParseError(count: Int = 1) {
        parseErrorsCount += max(0, count)
    }

    public func recordDroppedEvent(count: Int = 1) {
        droppedEventsCount += max(0, count)
    }

    public func ingestBatch(_ envelopes: [HookEnvelope], now: Date = Date()) {
        for envelope in envelopes {
            ingest(envelope, now: now)
        }
    }

    public func clearToday() {
        activeCalls.removeAll()
        activeKeyStacks.removeAll()
        activeInvocations.removeAll()
        waitingForPermission.removeAll()
        recentEvents.removeAll()
        recentIndexByCallKey.removeAll()
        categoryCountsToday.removeAll()
        totalCallsToday = 0
        recentTimestamps.removeAll()
        lastCompletedByAgent.removeAll()
        lastActivityAtByAgent.removeAll()
        lastEventSourceByAgent.removeAll()
        activeSessionIDsByAgent.removeAll()
        seenEnvelopeKeys.removeAll()
        seenEnvelopeOrder.removeAll()
        parseErrorsCount = 0
        droppedEventsCount = 0
    }

    public func clearAgent(_ agent: AgentKind) {
        activeCalls = activeCalls.filter { $0.value.agent != agent }
        activeKeyStacks = activeKeyStacks.filter { !$0.key.hasPrefix("\(agent.rawValue)|") }
        activeInvocations = activeInvocations.filter { $0.value.agent != agent }
        waitingForPermission = waitingForPermission.filter { $0.value.agent != agent }
        lastCompletedByAgent.removeValue(forKey: agent)
        lastActivityAtByAgent.removeValue(forKey: agent)
        lastEventSourceByAgent.removeValue(forKey: agent)
        activeSessionIDsByAgent.removeValue(forKey: agent)
    }

    public func snapshot(now: Date = Date()) -> EventStoreSnapshot {
        rolloverDayIfNeeded(for: now)
        pruneStaleRunningCalls(referenceDate: now)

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
        var invocationsByAgent: [AgentKind: Date] = [:]
        var modelsByAgent: [AgentKind: String] = [:]
        for inv in activeInvocations.values {
            if let existing = invocationsByAgent[inv.agent] {
                if inv.startedAt > existing {
                    invocationsByAgent[inv.agent] = inv.startedAt
                    if let m = inv.model { modelsByAgent[inv.agent] = m }
                }
            } else {
                invocationsByAgent[inv.agent] = inv.startedAt
                if let m = inv.model { modelsByAgent[inv.agent] = m }
            }
        }

        var waitingByAgent: [AgentKind: (since: Date, reason: String)] = [:]
        for item in waitingForPermission.values {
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
            activeSessionIDsByAgent: activeSessionIDsByAgent,
            activeInvocationsByAgent: invocationsByAgent,
            generatingModelByAgent: modelsByAgent,
            waitingForPermissionByAgent: waitingByAgent,
            parseErrorsCount: parseErrorsCount,
            droppedEventsCount: droppedEventsCount
        )
    }

    // MARK: - Internal Correlation

    private func invocationKey(agent: AgentKind, sessionID: String) -> String {
        "\(agent.rawValue)|\(sessionID)"
    }

    private func markInvocationUsedTool(agent: AgentKind, sessionID: String) {
        let key = invocationKey(agent: agent, sessionID: sessionID)
        activeInvocations[key]?.hadToolCall = true
    }

    private func handleToolStart(_ envelope: HookEnvelope) {
        let callKey = resolveStartKey(for: envelope)

        // If this callKey already arrived (e.g., duplicate hook or log), do not double-count.
        if activeCalls[callKey] != nil || recentIndexByCallKey[callKey] != nil {
            return
        }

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
            argumentsSummary: envelope.argumentsSummary,
            timestamp: envelope.receivedAt,
            workingDirectory: envelope.workingDirectory,
            status: .running,
            source: envelope.source,
            sourceDetail: envelope.sourceDetail,
            processID: envelope.processID
        )

        activeCalls[callKey] = event
        incrementCounters(for: event)
    }

    private func handleToolFinish(_ envelope: HookEnvelope, status: ToolStatus) {
        let callKey = resolveFinishKey(for: envelope)

        if var existing = activeCalls.removeValue(forKey: callKey) {
            removeFromStack(agent: envelope.agent, sessionID: envelope.sessionID, toolName: envelope.toolName ?? "", callKey: callKey)
            existing.status = status
            existing.completedAt = envelope.receivedAt
            existing.duration = max(0, envelope.receivedAt.timeIntervalSince(existing.timestamp))
            existing.exitCode = envelope.exitCode ?? existing.exitCode
            existing.errorMessage = envelope.errorMessage ?? existing.errorMessage
            appendToRecent(existing, callKey: callKey)
            lastCompletedByAgent[existing.agent] = existing
            return
        }

        // If a completion already updated an entry for this callKey, update it rather than double-counting.
        if let existingID = recentIndexByCallKey[callKey],
           let idx = recentEvents.firstIndex(where: { $0.id == existingID }) {
            var updated = recentEvents[idx]
            if updated.status == .running || status == .failed || status == .cancelled {
                updated.status = status
                updated.completedAt = envelope.receivedAt
                updated.duration = updated.duration ?? max(0, envelope.receivedAt.timeIntervalSince(updated.timestamp))
                updated.exitCode = envelope.exitCode ?? updated.exitCode
                updated.errorMessage = envelope.errorMessage ?? updated.errorMessage
                recentEvents[idx] = updated
                lastCompletedByAgent[updated.agent] = updated
            }
            return
        }

        // Completion arrived without a matching start (e.g. Codex hosted search or mid-session startup):
        // Record and count once.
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
            argumentsSummary: envelope.argumentsSummary,
            timestamp: envelope.receivedAt,
            completedAt: envelope.receivedAt,
            workingDirectory: envelope.workingDirectory,
            status: status,
            duration: 0,
            exitCode: envelope.exitCode,
            errorMessage: envelope.errorMessage,
            source: envelope.source,
            sourceDetail: envelope.sourceDetail,
            processID: envelope.processID
        )
        incrementCounters(for: event)
        appendToRecent(event, callKey: callKey)
        lastCompletedByAgent[event.agent] = event
    }

    private func resolveStartKey(for envelope: HookEnvelope) -> String {
        if let toolCallID = envelope.toolCallID, !toolCallID.isEmpty {
            return "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(toolCallID)"
        }
        let stackKey = "\(envelope.agent.rawValue)|\(envelope.sessionID)|\(envelope.toolName ?? "")"
        let generatedKey = "\(stackKey)|\(envelope.id.uuidString)"
        activeKeyStacks[stackKey, default: []].append(generatedKey)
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

    private func closeDanglingCalls(agent: AgentKind, sessionID: String, at date: Date, status: ToolStatus) {
        let matchingKeys = activeCalls.compactMap { key, event -> String? in
            (event.agent == agent && event.sessionID == sessionID) ? key : nil
        }
        for key in matchingKeys {
            if var event = activeCalls.removeValue(forKey: key) {
                event.status = status
                event.completedAt = date
                event.duration = max(0, date.timeIntervalSince(event.timestamp))
                appendToRecent(event, callKey: key)
                lastCompletedByAgent[event.agent] = event
            }
        }
    }

    private func pruneStaleRunningCalls(referenceDate: Date) {
        let expiredKeys = activeCalls.compactMap { key, event -> String? in
            referenceDate.timeIntervalSince(event.timestamp) > staleRunningTimeout ? key : nil
        }
        for key in expiredKeys {
            if var event = activeCalls.removeValue(forKey: key) {
                event.status = .unknown
                event.completedAt = referenceDate
                event.duration = max(0, referenceDate.timeIntervalSince(event.timestamp))
                appendToRecent(event, callKey: key)
            }
        }

        // Expire stale invocations (> 3 minutes without PostInvocation/Stop)
        let expiredInvocations = activeInvocations.compactMap { key, inv -> String? in
            referenceDate.timeIntervalSince(inv.startedAt) > 180 ? key : nil
        }
        for key in expiredInvocations {
            activeInvocations.removeValue(forKey: key)
        }
    }

    private func appendToRecent(_ event: ToolEvent, callKey: String) {
        recentEvents.insert(event, at: 0)
        recentIndexByCallKey[callKey] = event.id

        if recentEvents.count > maxRecentEvents {
            let overflow = recentEvents.suffix(from: maxRecentEvents)
            let evictedIDs = Set(overflow.map(\.id))
            recentEvents.removeLast(recentEvents.count - maxRecentEvents)
            recentIndexByCallKey = recentIndexByCallKey.filter { !evictedIDs.contains($0.value) }
        }
    }

    private func incrementCounters(for event: ToolEvent) {
        let bucket = event.category.summaryBucket
        categoryCountsToday[bucket, default: 0] += 1
        totalCallsToday += 1
        recentTimestamps.append(event.timestamp)
    }

    private func rolloverDayIfNeeded(for date: Date) {
        let dayKey = dayFormatter.string(from: date)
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
