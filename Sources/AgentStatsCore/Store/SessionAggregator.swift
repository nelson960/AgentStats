import Foundation

/// Aggregated observability snapshot produced by `SessionAggregator` without mutating or
/// duplicating v0.2.0 tool-call counts.
public struct SessionAggregationSnapshot: Equatable, Sendable {
    public let todayTokensByAgent: [AgentKind: TokenUsageRecord]
    public let lifetimeTokensByAgent: [AgentKind: TokenUsageRecord]
    public let directTokensBySession: [String: TokenUsageRecord]
    public let descendantTokensBySession: [String: TokenUsageRecord]
    public let treeTotalTokensBySession: [String: TokenUsageRecord]
    public let todayDirectTokensBySession: [String: TokenUsageRecord]
    public let todayTreeTokensBySession: [String: TokenUsageRecord]
    public let invocationCountsBySession: [String: Int]
    public let turnsBySession: [String: [UserTurnRecord]]
    public let invocationsBySession: [String: [ModelInvocationRecord]]

    public init(
        todayTokensByAgent: [AgentKind: TokenUsageRecord] = [:],
        lifetimeTokensByAgent: [AgentKind: TokenUsageRecord] = [:],
        directTokensBySession: [String: TokenUsageRecord] = [:],
        descendantTokensBySession: [String: TokenUsageRecord] = [:],
        treeTotalTokensBySession: [String: TokenUsageRecord] = [:],
        todayDirectTokensBySession: [String: TokenUsageRecord] = [:],
        todayTreeTokensBySession: [String: TokenUsageRecord] = [:],
        invocationCountsBySession: [String: Int] = [:],
        turnsBySession: [String: [UserTurnRecord]] = [:],
        invocationsBySession: [String: [ModelInvocationRecord]] = [:]
    ) {
        self.todayTokensByAgent = todayTokensByAgent
        self.lifetimeTokensByAgent = lifetimeTokensByAgent
        self.directTokensBySession = directTokensBySession
        self.descendantTokensBySession = descendantTokensBySession
        self.treeTotalTokensBySession = treeTotalTokensBySession
        self.todayDirectTokensBySession = todayDirectTokensBySession
        self.todayTreeTokensBySession = todayTreeTokensBySession
        self.invocationCountsBySession = invocationCountsBySession
        self.turnsBySession = turnsBySession
        self.invocationsBySession = invocationsBySession
    }
}

/// Bounded in-memory aggregator computing daily vs lifetime token totals, UserTurn -> ModelInvocation
/// grouping, and recursive descendant subagent token rollups while preserving completeness & unknown `nil`s.
public actor SessionAggregator {
    private static let maxTrackedSessions = 128
    private static let maxInvocationsPerSession = 64

    private struct SessionBucket {
        let sessionKey: String
        let agent: AgentKind
        let sessionID: String
        var rootSessionID: String
        var parentSessionID: String?
        var isSubagent: Bool
        var forkedFromSessionID: String?
        var lastActivityAt: Date
        var invocationsByDedupKey: [String: ModelInvocationRecord] = [:]
        var invocationOrder: [String] = []
        var evictedDirectUsage: TokenUsageRecord?
        var evictedTodayUsageByDayKey: [String: TokenUsageRecord] = [:]
    }

    private var sessionsByKey: [String: SessionBucket] = [:]
    private var evictedLifetimeByAgent: [AgentKind: [TokenUsageRecord]] = [:]
    private var evictedTodayByDayKeyAndAgent: [String: [AgentKind: [TokenUsageRecord]]] = [:]
    private var authoritativeDatabaseTotals: HistoryStore.AuthoritativeTokenSummary?

    public init() {}

    public func clearAll() {
        sessionsByKey.removeAll()
        evictedLifetimeByAgent.removeAll()
        evictedTodayByDayKeyAndAgent.removeAll()
        authoritativeDatabaseTotals = nil
    }

    public func applyAuthoritativeDatabaseTotals(
        todayByAgent: [AgentKind: TokenUsageRecord],
        lifetimeByAgent: [AgentKind: TokenUsageRecord],
        directBySessionKey: [String: TokenUsageRecord],
        todayDirectBySessionKey: [String: TokenUsageRecord] = [:],
        invocationCountBySessionKey: [String: Int] = [:],
        lineage: [HistoryStore.SessionLineageLink] = []
    ) {
        authoritativeDatabaseTotals = HistoryStore.AuthoritativeTokenSummary(
            todayByAgent: todayByAgent,
            lifetimeByAgent: lifetimeByAgent,
            directBySessionKey: directBySessionKey,
            todayDirectBySessionKey: todayDirectBySessionKey,
            invocationCountBySessionKey: invocationCountBySessionKey,
            lineage: lineage
        )
    }

    public func applyAuthoritativeDatabaseTotals(_ summary: HistoryStore.AuthoritativeTokenSummary) {
        authoritativeDatabaseTotals = summary
    }

    public func hydrate(invocations: [ModelInvocationRecord], sessions: [SessionRecord]) {
        let sessionsByID = Dictionary(grouping: sessions, by: { Self.sessionKey(agent: $0.agent, sessionID: $0.sessionID) })
        for inv in invocations {
            let sKey = Self.sessionKey(agent: inv.agent, sessionID: inv.sessionID)
            if sessionsByKey[sKey] == nil && sessionsByKey.count >= Self.maxTrackedSessions {
                continue
            }
            let meta = sessionsByID[sKey]?.first
            var bucket = sessionsByKey[sKey] ?? SessionBucket(
                sessionKey: sKey,
                agent: inv.agent,
                sessionID: inv.sessionID,
                rootSessionID: meta?.rootSessionID ?? inv.sessionID,
                parentSessionID: meta?.parentSessionID,
                isSubagent: meta?.isSubagent ?? false,
                forkedFromSessionID: meta?.forkedFromSessionID,
                lastActivityAt: inv.completedAt ?? inv.startedAt
            )
            let dedupKey = "\(inv.agent.rawValue)|\(inv.sessionID)|\(inv.invocationID)"
            if bucket.invocationsByDedupKey[dedupKey] == nil {
                if bucket.invocationOrder.count >= Self.maxInvocationsPerSession {
                    let evictedKey = bucket.invocationOrder.removeFirst()
                    if let evictedInv = bucket.invocationsByDedupKey.removeValue(forKey: evictedKey) {
                        Self.recordEvictedInvocation(evictedInv, into: &bucket)
                    }
                }
                bucket.invocationOrder.append(dedupKey)
                bucket.invocationsByDedupKey[dedupKey] = inv
            }
            sessionsByKey[sKey] = bucket
        }
    }

    @discardableResult
    public func ingest(_ observations: [ParsedTokenObservation]) -> (invocations: [ModelInvocationRecord], turns: [UserTurnRecord]) {
        guard !observations.isEmpty else { return ([], []) }
        var dirtyInvocations: [ModelInvocationRecord] = []
        var dirtyTurnsByKey: [String: UserTurnRecord] = [:]

        for obs in observations {
            let sKey = Self.sessionKey(agent: obs.agent, sessionID: obs.sessionID)
            if sessionsByKey[sKey] == nil, sessionsByKey.count >= Self.maxTrackedSessions {
                evictOldestSessions(targetCount: Self.maxTrackedSessions - 1)
            }
            var bucket = sessionsByKey[sKey] ?? SessionBucket(
                sessionKey: sKey,
                agent: obs.agent,
                sessionID: obs.sessionID,
                rootSessionID: obs.rootSessionID,
                parentSessionID: obs.parentSessionID,
                isSubagent: obs.isSubagent,
                forkedFromSessionID: obs.forkedFromSessionID,
                lastActivityAt: obs.completedAt
            )
            bucket.lastActivityAt = max(bucket.lastActivityAt, obs.completedAt)
            if bucket.parentSessionID == nil, let parent = obs.parentSessionID {
                bucket.parentSessionID = parent
                bucket.isSubagent = true
            }
            if bucket.forkedFromSessionID == nil, let fork = obs.forkedFromSessionID {
                bucket.forkedFromSessionID = fork
            }

            let model = obs.modelName.flatMap {
                ReportedModel($0, provider: obs.provider, effort: obs.reasoningEffort, isAuxiliary: obs.isSubagent)
            }
            let durInt = obs.durationMs.map { Int($0.rounded()) }
            let record = ModelInvocationRecord(
                invocationID: obs.invocationID,
                sessionID: obs.sessionID,
                turnID: obs.turnID,
                agent: obs.agent,
                model: model,
                startedAt: obs.startedAt,
                completedAt: obs.completedAt,
                apiDurationMs: obs.completedAt > obs.startedAt ? Int((obs.completedAt.timeIntervalSince(obs.startedAt) * 1000.0).rounded()) : durInt,
                thinkingDurationMs: obs.agent == .claudeCode ? durInt : nil,
                tokens: obs.usage,
                attributionScope: obs.attributionScope
            )

            let dedupKey = "\(obs.agent.rawValue)|\(obs.sessionID)|\(obs.invocationID)"
            if let existing = bucket.invocationsByDedupKey[dedupKey] {
                let merged = mergeInvocation(existing: existing, incoming: record)
                bucket.invocationsByDedupKey[dedupKey] = merged
                dirtyInvocations.append(merged)
            } else {
                if bucket.invocationOrder.count >= Self.maxInvocationsPerSession {
                    let evictedKey = bucket.invocationOrder.removeFirst()
                    if let evictedInv = bucket.invocationsByDedupKey.removeValue(forKey: evictedKey) {
                        Self.recordEvictedInvocation(evictedInv, into: &bucket)
                    }
                }
                bucket.invocationOrder.append(dedupKey)
                bucket.invocationsByDedupKey[dedupKey] = record
                dirtyInvocations.append(record)
            }

            if let turnID = obs.turnID, !turnID.isEmpty {
                let turnKey = "\(sKey)|\(turnID)"
                let sameTurn = bucket.invocationsByDedupKey.values
                    .filter { $0.turnID == turnID }
                    .sorted { $0.startedAt < $1.startedAt }
                let turnStart = sameTurn.first?.startedAt ?? obs.turnStartedAt ?? obs.startedAt
                let turnEnd = sameTurn.compactMap(\.completedAt).max() ?? obs.completedAt
                let turnToolCalls = sameTurn.reduce(0) { $0 + Self.toolCount(for: $1) }
                dirtyTurnsByKey[turnKey] = UserTurnRecord(
                    turnID: turnID,
                    sessionID: obs.sessionID,
                    agent: obs.agent,
                    startedAt: turnStart,
                    completedAt: turnEnd,
                    invocationIDs: sameTurn.map(\.invocationID),
                    toolCallCount: turnToolCalls
                )
            }

            sessionsByKey[sKey] = bucket
        }

        return (dirtyInvocations, Array(dirtyTurnsByKey.values))
    }

    public func snapshot(
        sessions: [AgentKind: [SessionRecord]] = [:],
        now: Date = Date()
    ) -> SessionAggregationSnapshot {
        let todayKey = SpoolPaths.dayKey(for: now)

        // Seed full persisted lineage first so older subagents are never dropped during live updates,
        // then layer live session records and observation buckets on top.
        var childrenByParentKey: [String: [String]] = [:]
        var parentBySessionKey: [String: String] = [:]
        var isSubagentByKey: [String: Bool] = [:]
        var forkedByKey: [String: String] = [:]

        if let dbLineage = authoritativeDatabaseTotals?.lineage {
            for link in dbLineage {
                let key = Self.sessionKey(agent: link.agent, sessionID: link.sessionID)
                if let p = link.parentSessionID { parentBySessionKey[key] = Self.sessionKey(agent: link.agent, sessionID: p) }
                if link.isSubagent { isSubagentByKey[key] = true }
                if let f = link.forkedFromSessionID { forkedByKey[key] = f }
            }
        }
        for (agent, recs) in sessions {
            for rec in recs {
                let key = Self.sessionKey(agent: agent, sessionID: rec.sessionID)
                if let p = rec.parentSessionID { parentBySessionKey[key] = Self.sessionKey(agent: agent, sessionID: p) }
                if rec.isSubagent { isSubagentByKey[key] = true }
                if let f = rec.forkedFromSessionID { forkedByKey[key] = f }
            }
        }
        for (key, bucket) in sessionsByKey {
            if parentBySessionKey[key] == nil, let p = bucket.parentSessionID {
                parentBySessionKey[key] = Self.sessionKey(agent: bucket.agent, sessionID: p)
            }
            if bucket.isSubagent { isSubagentByKey[key] = true }
            if forkedByKey[key] == nil, let f = bucket.forkedFromSessionID { forkedByKey[key] = f }
        }
        for (childKey, parentKey) in parentBySessionKey where isSubagentByKey[childKey] == true && forkedByKey[childKey] == nil {
            childrenByParentKey[parentKey, default: []].append(childKey)
        }

        var directBySession: [String: TokenUsageRecord] = [:]
        var todayDirectBySession: [String: TokenUsageRecord] = [:]
        var invocationCountsBySession: [String: Int] = [:]
        var turnsBySession: [String: [UserTurnRecord]] = [:]
        var invocationsBySession: [String: [ModelInvocationRecord]] = [:]
        var todayByAgentBuckets: [AgentKind: [TokenUsageRecord]] = evictedTodayByDayKeyAndAgent[todayKey] ?? [:]
        var lifetimeByAgentBuckets: [AgentKind: [TokenUsageRecord]] = evictedLifetimeByAgent

        for (sKey, bucket) in sessionsByKey {
            let invs = bucket.invocationOrder.compactMap { bucket.invocationsByDedupKey[$0] }
            invocationsBySession[sKey] = invs
            invocationCountsBySession[sKey] = invs.count

            var usageRecords = invs.map(\.tokens)
            if let evictedDirect = bucket.evictedDirectUsage {
                usageRecords.append(evictedDirect)
            }
            if !usageRecords.isEmpty {
                let combinedDirect = TokenUsageRecord.combine(usageRecords)
                directBySession[sKey] = combinedDirect
                lifetimeByAgentBuckets[bucket.agent, default: []].append(combinedDirect)

                var todayInvs = invs.filter { SpoolPaths.dayKey(for: $0.completedAt ?? $0.startedAt) == todayKey }
                    .map(\.tokens)
                if let evictedToday = bucket.evictedTodayUsageByDayKey[todayKey] {
                    todayInvs.append(evictedToday)
                }
                if !todayInvs.isEmpty {
                    let todayCombined = TokenUsageRecord.combine(todayInvs)
                    todayDirectBySession[sKey] = todayCombined
                    todayByAgentBuckets[bucket.agent, default: []].append(todayCombined)
                }
            }

            var groupedTurns: [String: [ModelInvocationRecord]] = [:]
            for inv in invs {
                if let tid = inv.turnID, !tid.isEmpty {
                    groupedTurns[tid, default: []].append(inv)
                }
            }
            if !groupedTurns.isEmpty {
                turnsBySession[sKey] = groupedTurns.map { tid, group in
                    let sorted = group.sorted { $0.startedAt < $1.startedAt }
                    return UserTurnRecord(
                        turnID: tid,
                        sessionID: bucket.sessionID,
                        agent: bucket.agent,
                        startedAt: sorted.first?.startedAt ?? bucket.lastActivityAt,
                        completedAt: sorted.compactMap(\.completedAt).max(),
                        invocationIDs: sorted.map(\.invocationID),
                        toolCallCount: sorted.reduce(0) { $0 + Self.toolCount(for: $1) }
                    )
                }.sorted { $0.startedAt > $1.startedAt }
            }
        }

        if let dbTotals = authoritativeDatabaseTotals {
            for (sKey, dbDirect) in dbTotals.directBySessionKey {
                directBySession[sKey] = dbDirect
            }
            for (sKey, dbToday) in dbTotals.todayDirectBySessionKey {
                todayDirectBySession[sKey] = dbToday
            }
            for (sKey, dbCount) in dbTotals.invocationCountBySessionKey {
                invocationCountsBySession[sKey] = max(invocationCountsBySession[sKey] ?? 0, dbCount)
            }
        }

        let (descendantBySession, treeBySession) = Self.resolveTreeUsages(
            directMap: directBySession,
            childrenByParentKey: childrenByParentKey,
            extraParentKeys: Set(parentBySessionKey.values)
        )
        let (_, todayTreeBySession) = Self.resolveTreeUsages(
            directMap: todayDirectBySession,
            childrenByParentKey: childrenByParentKey,
            extraParentKeys: Set(parentBySessionKey.values)
        )

        let finalTodayByAgent = authoritativeDatabaseTotals?.todayByAgent
            ?? todayByAgentBuckets.mapValues(TokenUsageRecord.combine)
        let finalLifetimeByAgent = authoritativeDatabaseTotals?.lifetimeByAgent
            ?? lifetimeByAgentBuckets.mapValues(TokenUsageRecord.combine)

        return SessionAggregationSnapshot(
            todayTokensByAgent: finalTodayByAgent,
            lifetimeTokensByAgent: finalLifetimeByAgent,
            directTokensBySession: directBySession,
            descendantTokensBySession: descendantBySession,
            treeTotalTokensBySession: treeBySession,
            todayDirectTokensBySession: todayDirectBySession,
            todayTreeTokensBySession: todayTreeBySession,
            invocationCountsBySession: invocationCountsBySession,
            turnsBySession: turnsBySession,
            invocationsBySession: invocationsBySession
        )
    }

    private static func resolveTreeUsages(
        directMap: [String: TokenUsageRecord],
        childrenByParentKey: [String: [String]],
        extraParentKeys: Set<String>
    ) -> (descendant: [String: TokenUsageRecord], treeTotal: [String: TokenUsageRecord]) {
        var descendantBySession: [String: TokenUsageRecord] = [:]
        var treeBySession: [String: TokenUsageRecord] = [:]
        let allKeys = Set(directMap.keys).union(extraParentKeys)
        for rootKey in allKeys {
            var visited: Set<String> = [rootKey]
            var queue = childrenByParentKey[rootKey] ?? []
            var descUsages: [TokenUsageRecord] = []
            while !queue.isEmpty {
                let child = queue.removeFirst()
                guard !visited.contains(child) else { continue }
                visited.insert(child)
                if let du = directMap[child] {
                    descUsages.append(du)
                }
                if let grandKids = childrenByParentKey[child] {
                    queue.append(contentsOf: grandKids)
                }
            }
            if !descUsages.isEmpty {
                descendantBySession[rootKey] = TokenUsageRecord.combine(descUsages)
            }
            let direct = directMap[rootKey]
            if let direct, !descUsages.isEmpty {
                treeBySession[rootKey] = TokenUsageRecord.combine([direct] + descUsages)
            } else if let direct {
                treeBySession[rootKey] = direct
            } else if !descUsages.isEmpty {
                treeBySession[rootKey] = TokenUsageRecord.combine(descUsages)
            }
        }
        return (descendantBySession, treeBySession)
    }

    public static func sessionKey(agent: AgentKind, sessionID: String) -> String {
        "\(agent.rawValue)|\(sessionID)"
    }

    private static func toolCount(for inv: ModelInvocationRecord) -> Int {
        switch inv.attributionScope {
        case .singleTool: return max(1, inv.toolCallIDs.count)
        case .turnBatch(let count): return max(count, inv.toolCallIDs.count)
        case .conversationTurn, .unattributed: return inv.toolCallIDs.count
        }
    }

    private func mergeInvocation(existing: ModelInvocationRecord, incoming: ModelInvocationRecord) -> ModelInvocationRecord {
        let extTot = existing.tokens.knownTotalTokens ?? -1
        let incTot = incoming.tokens.knownTotalTokens ?? -1
        let bestUsage = incTot >= extTot ? incoming.tokens : existing.tokens
        let bestScope = Self.toolCount(for: incoming) >= Self.toolCount(for: existing) ? incoming.attributionScope : existing.attributionScope
        return ModelInvocationRecord(
            invocationID: existing.invocationID,
            sessionID: existing.sessionID,
            turnID: incoming.turnID ?? existing.turnID,
            agent: existing.agent,
            model: incoming.model ?? existing.model,
            startedAt: min(existing.startedAt, incoming.startedAt),
            completedAt: incoming.completedAt ?? existing.completedAt,
            apiDurationMs: incoming.apiDurationMs ?? existing.apiDurationMs,
            thinkingDurationMs: incoming.thinkingDurationMs ?? existing.thinkingDurationMs,
            toolStreamDurationMs: incoming.toolStreamDurationMs ?? existing.toolStreamDurationMs,
            tokens: bestUsage,
            attributionScope: bestScope,
            toolCallIDs: existing.toolCallIDs.isEmpty ? incoming.toolCallIDs : existing.toolCallIDs
        )
    }

    private static func recordEvictedInvocation(_ inv: ModelInvocationRecord, into bucket: inout SessionBucket) {
        if let existing = bucket.evictedDirectUsage {
            bucket.evictedDirectUsage = TokenUsageRecord.combine([existing, inv.tokens])
        } else {
            bucket.evictedDirectUsage = inv.tokens
        }
        let day = SpoolPaths.dayKey(for: inv.completedAt ?? inv.startedAt)
        if let existingDay = bucket.evictedTodayUsageByDayKey[day] {
            bucket.evictedTodayUsageByDayKey[day] = TokenUsageRecord.combine([existingDay, inv.tokens])
        } else {
            bucket.evictedTodayUsageByDayKey[day] = inv.tokens
        }
        if bucket.evictedTodayUsageByDayKey.count > 16 {
            let keep = Set(bucket.evictedTodayUsageByDayKey.keys.sorted().suffix(16))
            bucket.evictedTodayUsageByDayKey = bucket.evictedTodayUsageByDayKey.filter { keep.contains($0.key) }
        }
    }

    private func evictOldestSessions(targetCount: Int) {
        let today = SpoolPaths.dayKey(for: Date())
        evictedTodayByDayKeyAndAgent = evictedTodayByDayKeyAndAgent.filter { $0.key >= today }
        let overflow = max(0, sessionsByKey.count - targetCount)
        guard overflow > 0 else { return }
        let victims = sessionsByKey.values.sorted { $0.lastActivityAt < $1.lastActivityAt }.prefix(overflow).map(\.sessionKey)
        for key in victims {
            if let bucket = sessionsByKey.removeValue(forKey: key) {
                var allDirect = bucket.invocationOrder.compactMap { bucket.invocationsByDedupKey[$0]?.tokens }
                if let ev = bucket.evictedDirectUsage { allDirect.append(ev) }
                if !allDirect.isEmpty {
                    evictedLifetimeByAgent[bucket.agent] = [TokenUsageRecord.combine((evictedLifetimeByAgent[bucket.agent] ?? []) + allDirect)]
                }
                for (day, rec) in bucket.evictedTodayUsageByDayKey where day >= today {
                    let existing = evictedTodayByDayKeyAndAgent[day]?[bucket.agent] ?? []
                    evictedTodayByDayKeyAndAgent[day, default: [:]][bucket.agent] = [TokenUsageRecord.combine(existing + [rec])]
                }
                for inv in bucket.invocationsByDedupKey.values {
                    let day = SpoolPaths.dayKey(for: inv.completedAt ?? inv.startedAt)
                    guard day >= today else { continue }
                    let existing = evictedTodayByDayKeyAndAgent[day]?[bucket.agent] ?? []
                    evictedTodayByDayKeyAndAgent[day, default: [:]][bucket.agent] = [TokenUsageRecord.combine(existing + [inv.tokens])]
                }
            }
        }
    }
}
