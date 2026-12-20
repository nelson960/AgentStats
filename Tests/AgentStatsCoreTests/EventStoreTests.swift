import XCTest
@testable import AgentStatsCore

final class EventStoreTests: XCTestCase {
    func testSessionReconciliationReturnsClosedToolCallsForPersistence() async throws {
        let store = EventStore()
        let start = Date()
        await store.ingest(HookEnvelope(receivedAt: start, agent: .codex, hookEvent: "PreToolUse", phase: .toolStart,
            sessionID: "exited", toolCallID: "call", toolName: "Bash"), now: start)
        let update = await store.reconcileSessionStates(inactiveAgents: [.codex], liveClaudeSessionIDs: nil,
                                                        now: start.addingTimeInterval(30))
        XCTAssertEqual(update.closedCalls.count, 1)
        XCTAssertEqual(update.closedCalls.first?.status, .unknown)
        XCTAssertEqual(update.closedCalls.first?.toolCallID, "call")
        let snapshot = await store.snapshot(now: start.addingTimeInterval(30))
        XCTAssertTrue(snapshot.activeCalls.isEmpty)
    }

    func testUnconfirmedIdleSessionsExpireWhileLiveWorkAndVerifiedSessionsRemain() async throws {
        let store = EventStore()
        let start = Date()
        for (agent, session) in [(AgentKind.codex, "empty-1"), (.codex, "empty-2"),
                                 (.antigravity, "idle-ag"), (.claudeCode, "verified"), (.claudeCode, "closed")] {
            await store.ingest(HookEnvelope(receivedAt: start, agent: agent, hookEvent: "SessionStart",
                                            phase: .sessionStart, sessionID: session), now: start)
        }
        await store.ingest(HookEnvelope(receivedAt: start, agent: .codex, hookEvent: "TurnStart",
                                        phase: .invocationStart, sessionID: "working"), now: start)
        let grace = start.addingTimeInterval(60)
        _ = await store.reconcileSessionStates(inactiveAgents: [], liveClaudeSessionIDs: ["verified", "closed"], now: grace)
        let recent = await store.snapshot(now: grace)
        XCTAssertEqual(recent.sessionsByAgent[.codex]?.filter { $0.lifecycleState.isOpen }.count, 3)
        XCTAssertEqual(recent.sessionsByAgent[.codex]?.filter { $0.lifecycleState.isInProgress }.map(\.sessionID), ["working"])

        let expired = start.addingTimeInterval(121)
        let changed = await store.reconcileSessionStates(inactiveAgents: [], liveClaudeSessionIDs: ["verified"], now: expired)
        XCTAssertEqual(Set(changed.sessions.map(\.sessionID)), ["empty-1", "empty-2", "idle-ag", "closed"])
        XCTAssertTrue(changed.sessions.allSatisfy { $0.lifecycleState == .historical })
        let snapshot = await store.snapshot(now: expired)
        XCTAssertEqual(snapshot.activeSessionIDsByAgent[.codex], ["working"])
        XCTAssertEqual(snapshot.sessionsByAgent[.claudeCode]?.first { $0.sessionID == "verified" }?.lifecycleState, .idle)
        XCTAssertEqual(snapshot.sessionsByAgent[.codex]?.count, 3)
        XCTAssertEqual(snapshot.sessionsByAgent[.codex]?.first { $0.sessionID == "empty-1" }?.directTokens, nil)

        await store.ingest(HookEnvelope(receivedAt: expired, agent: .codex, hookEvent: "TurnStart",
                                        phase: .invocationStart, sessionID: "empty-1"), now: expired)
        let resumed = await store.snapshot(now: expired)
        XCTAssertEqual(resumed.sessionsByAgent[.codex]?.first { $0.sessionID == "empty-1" }?.lifecycleState, .working)
        XCTAssertEqual(resumed.activeSessionIDsByAgent[.codex], ["working", "empty-1"])
    }

    func testLateCodexBackfillKeepsNewerEventsInRecentActivity() async {
        let store = EventStore(maxRecentEvents: 3)
        let now = Date()
        let input: [(AgentKind, String, TimeInterval)] = [(.claudeCode, "recent-claude", -1),
            (.antigravity, "recent-antigravity", -2), (.codex, "older-one", -40),
            (.codex, "older-two", -50), (.codex, "older-three", -60)]
        for (agent, id, offset) in input {
            await store.ingest(HookEnvelope(receivedAt: now.addingTimeInterval(offset), agent: agent, hookEvent: "toolComplete",
                phase: .toolComplete, sessionID: id, toolCallID: id, toolName: "read_file", category: .file), now: now)
        }
        let snapshot = await store.snapshot(now: now)
        XCTAssertEqual(snapshot.recentEvents.map(\.sessionID), ["recent-claude", "recent-antigravity", "older-one"])
        XCTAssertEqual(snapshot.lastCompletedByAgent[.codex]?.sessionID, "older-one")
    }

    func testCodexCountsReportedCodeModeOperationsOnceAndKeepsReviewOutOfIdleModel() async throws {
        let adapter = CodexAdapter()
        let store = EventStore()
        let base = Date()
        var context = CodexAdapter.SessionLogContext(sessionID: "review")
        func parse(_ type: String, _ payload: [String: Any]) throws -> HookEnvelope? {
            let row = try JSONSerialization.data(withJSONObject: ["type": type, "payload": payload])
            guard case .envelope(let envelope) = adapter.parseSessionLogLineWithOutcome(String(decoding: row, as: UTF8.self), context: &context) else { return nil }
            return envelope
        }
        @discardableResult
        func ingest(_ type: String, _ payload: [String: Any]) async throws -> [ToolEvent] {
            guard let envelope = try parse(type, payload) else { return [] }
            return await store.ingestBatch([envelope], now: base)
        }
        try await ingest("session_meta", ["id": "review", "source": ["subagent": "review"]])
        try await ingest("event_msg", ["type": "task_started", "turn_id": "turn"])
        try await ingest("turn_context", ["turn_id": "turn", "model": "codex-auto-review"])
        let running = await store.snapshot(now: base)
        XCTAssertEqual(running.activeModelsByAgent[.codex]?.first?.model.name, "codex-auto-review")

        let wrapper = try await ingest("response_item", ["type": "custom_tool_call", "name": "exec", "id": "ctc_wrapper",
            "call_id": "wrapper", "input": "opaque()", "internal_chat_message_metadata_passthrough": ["turn_id": "turn"]])
        XCTAssertTrue(wrapper.isEmpty)

        let shell: [String: Any] = ["id": "exec-shell", "type": "CommandExecution", "command": ["/bin/zsh", "-lc", "git status"],
            "exit_code": 0, "status": "completed", "duration": ["secs": 2, "nanos": 500_000_000]]
        let reports: [[String: Any]] = [shell,
            ["id": "exec-file", "type": "FileChange", "status": "completed", "changes": ["Sources/App.swift": ["type": "update"]]],
            ["id": "exec-web", "type": "Extension", "kind": "web.search", "query": "SwiftUI documentation"],
            ["id": "exec-mcp", "type": "McpToolCall", "server": "fixture", "tool": "list", "status": "failed"]]
        let sparsePatch = try XCTUnwrap(adapter.normalizeHookPayload([
            "session_id": "review", "tool_use_id": "exec-file", "tool_name": "apply_patch"
        ], hookEventHint: "PostToolUse"))
        let sparseShell = try XCTUnwrap(adapter.normalizeHookPayload([
            "session_id": "review", "tool_use_id": "exec-shell", "tool_name": "Bash"
        ], hookEventHint: "PostToolUse"))
        let sparse = await store.ingestBatch([sparsePatch, sparseShell], now: base)
        let dbDirectory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dbDirectory) }
        let history = try HistoryStore(databaseURL: dbDirectory.appendingPathComponent("history.sqlite"))
        try history.upsertBatch(sparse.map { ActivityHistoryItem.fromToolEvent($0) })
        for item in reports {
            let results = try await ingest("event_msg", ["type": "item_completed", "turn_id": "turn", "item": item])
            XCTAssertEqual(results.count, 1)
            try history.upsertBatch(results.map { ActivityHistoryItem.fromToolEvent($0) })
        }
        let stored = history.query(ActivityHistoryQuery())
        XCTAssertEqual(stored.totalMatchingCount, 4)
        XCTAssertEqual(stored.items.first(where: { $0.category == .file })?.fileOperations.first?.fileName, "App.swift")
        XCTAssertEqual(stored.items.first(where: { $0.category == .shell })?.executable, "git")
        XCTAssertEqual(stored.items.first(where: { $0.category == .shell })?.duration, 2.5)
        let hook = try XCTUnwrap(adapter.normalizeHookPayload([
            "session_id": "review", "tool_use_id": "exec-shell", "tool_name": "Bash", "tool_input": ["command": "git status"]
        ], hookEventHint: "PostToolUse"))
        let duplicate = await store.ingestBatch([hook], now: base)
        XCTAssertTrue(duplicate.isEmpty)
        let output = try await ingest("response_item", ["type": "custom_tool_call_output", "call_id": "wrapper", "output": "opaque"])
        XCTAssertTrue(output.isEmpty)
        try await ingest("event_msg", ["type": "task_complete", "turn_id": "turn"])

        let idle = await store.snapshot(now: base)
        XCTAssertNil(idle.activeModelsByAgent[.codex])
        XCTAssertNil(idle.latestModelsByAgent[.codex])
        XCTAssertEqual(idle.totalCallsToday, 4)
        XCTAssertEqual(idle.categoryCountsToday, [.shell: 1, .files: 1, .web: 1, .mcp: 1])
        XCTAssertEqual(idle.recentEvents.first(where: { $0.category == .shell })?.summary, "git status")
        XCTAssertEqual(idle.recentEvents.first(where: { $0.category == .file })?.fileOperations?.first?.fileName, "App.swift")
        XCTAssertEqual(idle.recentEvents.first(where: { $0.category == .mcp })?.status, .failed)
    }

    func testLateCodexModelsStayWithTheirOwnTurnsAndHistory() async throws {
        let store = EventStore()
        let adapter = CodexAdapter()
        let base = Date()
        let date = ISO8601DateFormatter()
        date.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        var primary = CodexAdapter.SessionLogContext(sessionID: "primary")
        var review = CodexAdapter.SessionLogContext(sessionID: "review")
        func ingest(_ type: String, _ payload: [String: Any], at offset: TimeInterval,
                    context: inout CodexAdapter.SessionLogContext) async throws -> [ToolEvent] {
            let bytes = try JSONSerialization.data(withJSONObject: [
                "type": type, "timestamp": date.string(from: base.addingTimeInterval(offset)), "payload": payload
            ])
            guard case .envelope(let envelope) =
                adapter.parseSessionLogLineWithOutcome(String(decoding: bytes, as: UTF8.self), context: &context) else {
                XCTFail("Model fixture record was ignored")
                return []
            }
            return await store.ingestBatch([envelope], now: base.addingTimeInterval(offset))
        }

        _ = try await ingest("session_meta", ["id": "primary", "model_provider": "openai"], at: 0, context: &primary)
        _ = try await ingest("session_meta", ["id": "review", "source": ["subagent": "review"]],
                             at: 0, context: &review)
        _ = try await ingest("event_msg", ["type": "task_started", "turn_id": "t1"], at: 1, context: &primary)
        _ = try await ingest("response_item", ["type": "function_call", "call_id": "call", "name": "exec_command"],
                             at: 2, context: &primary)
        let before = await store.snapshot(now: base.addingTimeInterval(2))
        XCTAssertEqual(before.totalCallsToday, 1)
        XCTAssertNil(before.activeCalls.first?.model)
        _ = try await ingest("turn_context", ["turn_id": "t1", "model": "gpt-6.2-sol", "effort": "high"],
                             at: 3, context: &primary)
        _ = try await ingest("event_msg", ["type": "task_started", "turn_id": "r1"], at: 4, context: &review)
        _ = try await ingest("turn_context", ["turn_id": "r1", "model": "codex-auto-review"], at: 5, context: &review)
        let after = await store.snapshot(now: base.addingTimeInterval(5))
        XCTAssertEqual(after.totalCallsToday, before.totalCallsToday)
        XCTAssertEqual(after.activeCalls.first?.model?.provider, "openai")
        XCTAssertEqual(after.activeCalls.first?.model?.effort, "high")
        XCTAssertEqual(after.latestModelsByAgent[.codex]?.model.name, "gpt-6.2-sol")
        XCTAssertEqual(after.activeModelsByAgent[.codex]?.map(\.model.name), ["gpt-6.2-sol", "codex-auto-review"])
        XCTAssertEqual(after.pendingTurnCountsByAgent[.codex], 1)

        let completed = try await ingest("response_item", ["type": "function_call_output", "call_id": "call",
                                                           "output": "Process exited with code 0"], at: 6, context: &primary)
        _ = try await ingest("event_msg", ["type": "task_complete", "turn_id": "t1"], at: 7, context: &primary)
        _ = try await ingest("turn_context", ["turn_id": "t2", "model": "gpt-6.2-astra"], at: 8, context: &primary)
        _ = try await ingest("event_msg", ["type": "task_started", "turn_id": "t2"], at: 9, context: &primary)
        let switched = await store.snapshot(now: base.addingTimeInterval(9))
        XCTAssertEqual(switched.activeModelsByAgent[.codex]?.first?.model.name, "gpt-6.2-astra")
        XCTAssertEqual(switched.recentEvents.first(where: { $0.toolCallID == "call" })?.model?.name, "gpt-6.2-sol")

        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let history = try HistoryStore(databaseURL: directory.appendingPathComponent("history.sqlite"))
        try history.upsertBatch(completed.map { ActivityHistoryItem.fromToolEvent($0) })
        XCTAssertEqual(history.query(ActivityHistoryQuery()).items.first?.model, after.activeCalls.first?.model)
    }

    func testShuffledReplayAcrossMidnightKeepsTodayCountersAndHistory() async {
        struct ReplayRandom: RandomNumberGenerator {
            var state: UInt64 = 173
            mutating func next() -> UInt64 {
                state = state &* 6_364_136_223_846_793_005 &+ 1
                return state
            }
        }

        let store = EventStore()
        let midnight = Calendar.current.startOfDay(for: Date())
        let now = midnight.addingTimeInterval(60)
        let events = (0..<60).map { i in
            HookEnvelope(
                receivedAt: midnight.addingTimeInterval(i < 30 ? -30 : 30),
                agent: .claudeCode, hookEvent: "PostToolUse", phase: .toolComplete,
                sessionID: "replay-fixture", toolCallID: "call-\(i)", toolName: "Bash",
                category: .shell, summary: "Fixture \(i)"
            )
        }
        var random = ReplayRandom()
        let replay = (events + events).shuffled(using: &random)
        let updates = await store.ingestBatch(replay, now: now)
        let snapshot = await store.snapshot(now: now)
        XCTAssertEqual(updates.count, events.count)
        XCTAssertEqual(snapshot.recentEvents.count, events.count)
        XCTAssertEqual(snapshot.totalCallsToday, 30)
        XCTAssertEqual(snapshot.categoryCountsToday[.shell], 30)
    }

    func testSingleCountDeduplicationAcrossStartAndCompletion() async {
        let store = EventStore(maxRecentEvents: 1000)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let t1 = t0.addingTimeInterval(3.5)

        let start = HookEnvelope(
            receivedAt: t0,
            agent: .claudeCode,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "s1",
            toolCallID: "call_1",
            toolName: "Bash",
            category: .shell,
            activeTitle: "Executing shell command",
            completedTitle: "Executed command",
            summary: "git diff --stat"
        )
        let end = HookEnvelope(
            receivedAt: t1,
            agent: .claudeCode,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "s1",
            toolCallID: "call_1",
            toolName: "Bash",
            category: .shell,
            activeTitle: "Executing shell command",
            completedTitle: "Executed command",
            summary: "git diff --stat",
            exitCode: 0
        )

        await store.ingest(start, now: t0)
        var snap = await store.snapshot(now: t0)
        XCTAssertEqual(snap.activeCalls.count, 1)
        XCTAssertEqual(snap.totalCallsToday, 1)
        XCTAssertEqual(snap.categoryCountsToday[.shell], 1)

        await store.ingest(end, now: t1)
        snap = await store.snapshot(now: t1)
        XCTAssertEqual(snap.activeCalls.count, 0)
        XCTAssertEqual(snap.totalCallsToday, 1)
        XCTAssertEqual(snap.recentEvents.count, 1)
        XCTAssertEqual(snap.recentEvents[0].status, .completed)
        XCTAssertEqual(snap.recentEvents[0].duration ?? -1, 3.5, accuracy: 0.01)
    }

    func testConcurrentCallsAndRingBufferCapacity() async {
        let store = EventStore(maxRecentEvents: 10)
        let base = Date()

        // Two simultaneous active calls for Claude Code
        for idx in 1...2 {
            await store.ingest(
                HookEnvelope(
                    receivedAt: base.addingTimeInterval(Double(idx)),
                    agent: .claudeCode,
                    hookEvent: "PreToolUse",
                    phase: .toolStart,
                    sessionID: "s1",
                    toolCallID: "active_\(idx)",
                    toolName: "Bash",
                    category: .shell,
                    activeTitle: "Running",
                    completedTitle: "Ran",
                    summary: "cmd \(idx)"
                ),
                now: base.addingTimeInterval(3)
            )
        }

        // Fill 15 completed events to exceed maxRecentEvents = 10
        for idx in 1...15 {
            await store.ingest(
                HookEnvelope(
                    receivedAt: base.addingTimeInterval(Double(idx + 5)),
                    agent: .codex,
                    hookEvent: "PostToolUse",
                    phase: .toolComplete,
                    sessionID: "s2",
                    toolCallID: "done_\(idx)",
                    toolName: "Read",
                    category: .file,
                    activeTitle: "Reading",
                    completedTitle: "Read file",
                    summary: "file_\(idx).swift"
                ),
                now: base.addingTimeInterval(25)
            )
        }

        let snap = await store.snapshot(now: base.addingTimeInterval(25))
        // Active calls dictionary remains intact despite ring buffer overflow
        XCTAssertEqual(snap.activeCalls.count, 2)
        XCTAssertEqual(snap.recentEvents.count, 10)
        XCTAssertEqual(snap.totalCallsToday, 17)
    }

    func testFeedQueryFilteringSortingAndGrouping() {
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let events = [
            ToolEvent(sessionID: "s1", agent: .claudeCode, toolName: "Bash", category: .shell, activeTitle: "Running", completedTitle: "Executed command", summary: "swift test", timestamp: t0, workingDirectory: "/repo/a", status: .failed, duration: 5.0),
            ToolEvent(sessionID: "s2", agent: .codex, toolName: "apply_patch", category: .file, activeTitle: "Patching", completedTitle: "Modified file", summary: "A.swift", timestamp: t0.addingTimeInterval(10), workingDirectory: "/repo/b", status: .completed, duration: 1.0),
            ToolEvent(sessionID: "s3", agent: .antigravity, toolName: "search_web", category: .web, activeTitle: "Searching", completedTitle: "Searched the web", summary: "SwiftUI", timestamp: t0.addingTimeInterval(20), workingDirectory: "/repo/a", status: .completed, duration: 12.0)
        ]

        let failedFirst = FeedQueryEngine.query(
            events: events,
            agentFilter: .all,
            toolFilter: .all,
            statusFilter: .all,
            sortOrder: .failuresFirst,
            groupBy: .none,
            limit: .ten
        )
        XCTAssertEqual(failedFirst.sections.first?.events.first?.status, .failed)

        let groupedByAgent = FeedQueryEngine.query(
            events: events,
            agentFilter: .all,
            toolFilter: .all,
            statusFilter: .all,
            sortOrder: .newestFirst,
            groupBy: .agent,
            limit: .five
        )
        XCTAssertEqual(groupedByAgent.sections.count, 3)
        XCTAssertEqual(groupedByAgent.displayedCount, 3)
    }

    func testInvocationLifecycleTracksGeneratingAndLogsChatTurnWithoutTool() async {
        let store = EventStore()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let t1 = t0.addingTimeInterval(2.0)

        await store.ingest(
            HookEnvelope(
                receivedAt: t0,
                agent: .antigravity,
                hookEvent: "PreInvocation",
                phase: .invocationStart,
                sessionID: "conv-1",
                toolName: "model_invocation",
                category: .other,
                activeTitle: "Generating response",
                completedTitle: "Agent interaction",
                summary: "Turn #1",
                argumentsSummary: "gemini-pro"
            ),
            now: t0
        )

        var snap = await store.snapshot(now: t0)
        XCTAssertNotNil(snap.activeInvocationsByAgent[.antigravity])
        XCTAssertEqual(snap.activeModelsByAgent[.antigravity]?.first?.model.name, "gemini-pro")

        await store.ingest(
            HookEnvelope(
                receivedAt: t1,
                agent: .antigravity,
                hookEvent: "PostInvocation",
                phase: .invocationEnd,
                sessionID: "conv-1",
                toolName: "model_invocation",
                category: .other,
                activeTitle: "Generating response",
                completedTitle: "Agent interaction",
                summary: "Turn #1"
            ),
            now: t1
        )

        snap = await store.snapshot(now: t1)
        XCTAssertNil(snap.activeInvocationsByAgent[.antigravity])
        XCTAssertEqual(snap.recentEvents.count, 1)
        XCTAssertEqual(snap.recentEvents.first?.completedTitle, "Agent interaction")
        XCTAssertEqual(snap.recentEvents.first?.summary, "Turn #1")
        XCTAssertEqual(snap.totalCallsToday, 0)
        XCTAssertTrue(snap.categoryCountsToday.isEmpty)
    }

    func testInFlightCountsTurnsAndToolsOncePerSession() async {
        let store = EventStore()
        let base = Date()
        func signal(_ phase: HookPhase, session: String = "one", tool: String? = nil, seconds: Double) async {
            let date = base.addingTimeInterval(seconds)
            await store.ingest(HookEnvelope(receivedAt: date, agent: .codex, hookEvent: phase.rawValue,
                                            phase: phase, sessionID: session, toolCallID: tool,
                                            toolName: tool == nil ? nil : "Bash", source: .sessionLog), now: date)
        }
        func count(_ seconds: Double) async -> Int {
            let when = base.addingTimeInterval(seconds)
            let snapshot = await store.snapshot(now: when)
            return AgentDiscovery.buildAgentCards(snapshot: snapshot, processSnapshots: [:], now: when)
                .first { $0.agent == .codex }?.activeInFlightCount ?? 0
        }
        await signal(.invocationStart, seconds: 0)
        let generating = await count(0)
        XCTAssertEqual(generating, 1)
        await signal(.toolStart, tool: "first", seconds: 1)
        let toolDuringTurn = await count(1)
        XCTAssertEqual(toolDuringTurn, 1)
        await signal(.invocationStart, session: "two", seconds: 2)
        let simultaneous = await count(2)
        XCTAssertEqual(simultaneous, 2)
        await signal(.toolComplete, tool: "first", seconds: 595)
        await store.expireRunningCalls(now: base.addingTimeInterval(605))
        let turnAfterTool = await count(605)
        XCTAssertEqual(turnAfterTool, 1)
        await signal(.invocationEnd, seconds: 606)
        let finished = await count(606)
        XCTAssertEqual(finished, 0)
    }

    func testMonitoringHealthRequiresAHookEventAfterConfiguration() async {
        let store = EventStore()
        let configuredAt = Date()
        let running = [AgentKind.codex: AgentProcessSnapshot(agent: .codex, isRunning: true)]

        func event(at date: Date, call: String, source: EventSource) -> HookEnvelope {
            HookEnvelope(receivedAt: date, agent: .codex, hookEvent: "PreToolUse", phase: .toolStart,
                         sessionID: "session", toolCallID: call, toolName: "Bash", category: .shell, source: source)
        }
        func health(_ snapshot: EventStoreSnapshot, status: IntegrationInstallStatus = .installed) -> AgentHealthSummary? {
            AgentDiscovery.buildHealthSummaries(snapshot: snapshot, processSnapshots: running,
                                                integrationStatuses: [.codex: status],
                                                hookConfigurationDates: [.codex: configuredAt])
                .first { $0.agent == .codex }
        }

        await store.ingest(event(at: configuredAt.addingTimeInterval(-2), call: "old-hook", source: .harnessHook))
        await store.ingest(event(at: configuredAt.addingTimeInterval(2), call: "current", source: .sessionLog))
        let logsOnly = await store.snapshot()
        XCTAssertEqual(health(logsOnly)?.badge, .hooksInstalled)
        XCTAssertNil(health(logsOnly)?.lastHookEventAt)
        XCTAssertEqual(health(logsOnly, status: .notInstalled)?.badge, .partialCoverage)

        let freshHook = configuredAt.addingTimeInterval(1)
        await store.ingest(event(at: freshHook, call: "current", source: .harnessHook))
        let withHook = await store.snapshot()
        XCTAssertEqual(health(withHook)?.badge, .hooksConnected)
        XCTAssertEqual(health(withHook)?.lastHookEventAt, freshHook)
        XCTAssertEqual(withHook.lastEventSourceByAgent[.codex], .sessionLog)
        XCTAssertEqual(withHook.activeCalls.filter { $0.toolCallID == "current" }.count, 1)

        let expired = await store.expireRunningCalls(disabledHooks: [.codex])
        XCTAssertEqual(expired.map(\.toolCallID), ["old-hook"])
        let cleared = await store.snapshot()
        XCTAssertEqual(cleared.activeCalls.map(\.toolCallID), ["current"])
        XCTAssertEqual(health(cleared)?.badge, .hooksInstalled)
    }

    func testHistoricalHookActivityDoesNotChangePassiveCoverage() {
        let now = Date()
        let earlier = now.addingTimeInterval(-1_800)
        let agents: [AgentKind] = [.codex, .antigravity]
        let snapshot = EventStoreSnapshot(
            lastActivityAtByAgent: [.codex: earlier, .antigravity: earlier],
            lastEventSourceByAgent: [.codex: .sessionLog, .antigravity: .harnessHook],
            lastHookEventAtByAgent: [.antigravity: earlier]
        )
        let running = Dictionary(uniqueKeysWithValues: agents.map {
            ($0, AgentProcessSnapshot(agent: $0, isRunning: true))
        })
        let cards = AgentDiscovery.buildAgentCards(snapshot: snapshot, processSnapshots: running, now: now)
        XCTAssertEqual(Set(cards.map(\.agent)), Set(agents))
        for card in cards {
            XCTAssertEqual(card.status, .monitoringIncomplete)
            XCTAssertEqual(card.health?.badge, .partialCoverage)
            XCTAssertNil(card.health?.lastHookEventAt)
            XCTAssertEqual(card.lastActivityAt, earlier)
            XCTAssertEqual(card.activeInFlightCount, 0)
        }
    }

    func testSearchTextAndSevenAgentStatesDiscovery() async {
        let store = EventStore()
        let t0 = Date()

        // Concurrent sessions on Claude Code + permission waiting on Antigravity
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .claudeCode, hookEvent: "PreToolUse", phase: .toolStart, sessionID: "c-1", toolCallID: "t1", toolName: "Bash", category: .shell, activeTitle: "Running", completedTitle: "Ran", summary: "swift test", workingDirectory: "/Users/developer/Projects/agentstats"), now: t0)
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .claudeCode, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "c-2"), now: t0)
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .antigravity, hookEvent: "Notification", phase: .waitingForPermission, sessionID: "a-1", toolName: "permission_prompt", category: .other, summary: "Approval requested"), now: t0)

        let snap = await store.snapshot(now: t0)

        // Codex process running with NO hooks installed must report monitoringIncomplete (never idle!)
        let procs: [AgentKind: AgentProcessSnapshot] = [
            .codex: AgentProcessSnapshot(agent: .codex, rootPIDs: [900], isRunning: true),
            .claudeCode: AgentProcessSnapshot(agent: .claudeCode, rootPIDs: [800], isRunning: true)
        ]
        let statuses: [AgentKind: IntegrationInstallStatus] = [
            .claudeCode: .installed,
            .codex: .notInstalled,
            .antigravity: .installed
        ]

        let cards = AgentDiscovery.buildAgentCards(snapshot: snap, processSnapshots: procs, integrationStatuses: statuses, now: t0)
        let claudeCard = cards.first { $0.agent == .claudeCode }
        let agyCard = cards.first { $0.agent == .antigravity }
        let codexCard = cards.first { $0.agent == .codex }

        XCTAssertEqual(claudeCard?.status, .executingTools)
        XCTAssertEqual(claudeCard?.activeSessionCount, 2)
        XCTAssertEqual(agyCard?.status, .waitingForPermission)
        XCTAssertEqual(codexCard?.status, .monitoringIncomplete)

        // Interrupted Stop closes dangling active calls as cancelled
        await store.ingest(HookEnvelope(receivedAt: t0.addingTimeInterval(2), agent: .claudeCode, hookEvent: "turn_aborted", phase: .stop, sessionID: "c-1", isInterrupt: true), now: t0.addingTimeInterval(2))
        let afterStop = await store.snapshot(now: t0.addingTimeInterval(2))
        XCTAssertEqual(afterStop.activeCalls.count, 0)
        XCTAssertEqual(afterStop.recentEvents.first?.status, .cancelled)

        let searchMatch = FeedQueryEngine.query(
            events: afterStop.recentEvents,
            searchText: "agentstats",
            agentFilter: .all,
            toolFilter: .all,
            statusFilter: .all,
            sortOrder: .newestFirst,
            groupBy: .none,
            limit: .ten
        )
        XCTAssertEqual(searchMatch.displayedCount, 1)
    }

    func testDisablingHooksKeepsPassiveActivityUntilHistoryIsCleared() async {
        let store = EventStore()
        let t0 = Date()

        await store.ingest(HookEnvelope(receivedAt: t0, agent: .codex, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "cx-1", source: .sessionLog), now: t0)
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .antigravity, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "ag-1"), now: t0)

        var snap = await store.snapshot(now: t0)
        XCTAssertNotNil(snap.lastActivityAtByAgent[.codex])
        XCTAssertNotNil(snap.lastActivityAtByAgent[.antigravity])

        await store.expireRunningCalls(now: t0, disabledHooks: [.codex])
        snap = await store.snapshot(now: t0)
        XCTAssertEqual(snap.lastActivityAtByAgent[.codex], t0)
        XCTAssertEqual(snap.lastEventSourceByAgent[.codex], .sessionLog)
        XCTAssertEqual(snap.activeSessionIDsByAgent[.codex], ["cx-1"])
        XCTAssertNotNil(snap.lastActivityAtByAgent[.antigravity])

        await store.clearToday()
        snap = await store.snapshot(now: t0)
        XCTAssertNil(snap.activeSessionIDsByAgent[.codex])
        XCTAssertNil(snap.lastActivityAtByAgent[.antigravity])
        XCTAssertNil(snap.activeSessionIDsByAgent[.antigravity])
    }
}
