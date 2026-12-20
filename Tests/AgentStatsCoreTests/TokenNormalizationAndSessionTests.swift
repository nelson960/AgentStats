import XCTest
import SQLite3
@testable import AgentStatsCore

final class TokenNormalizationAndSessionTests: XCTestCase {
    func testHydratedInvocationAndReplayedObservationDoNotDoubleCount() async {
        let agg = SessionAggregator()
        let now = Date()
        let usage = TokenUsageRecord(inputNonCached: 10, cachedInput: 0, outputVisible: 4, reasoningOutput: 0)
        let invocation = ModelInvocationRecord(invocationID: "request:message", sessionID: "s", agent: .claudeCode,
            startedAt: now, completedAt: now, tokens: usage)
        await agg.hydrate(invocations: [invocation], sessions: [])
        _ = await agg.ingest([ParsedTokenObservation(agent: .claudeCode, sessionID: "s",
            invocationID: invocation.invocationID, startedAt: now, completedAt: now, usage: usage,
            attributionScope: .conversationTurn)])
        let snapshot = await agg.snapshot(sessions: [:], now: now)
        let key = SessionAggregator.sessionKey(agent: .claudeCode, sessionID: "s")
        XCTAssertEqual(snapshot.invocationsBySession[key]?.count, 1)
        XCTAssertEqual(snapshot.directTokensBySession[key]?.knownTotalTokens, 14)
    }

    func testRecursiveSubagentAggregationPreservesCacheCreationAndPartialCompleteness() async {
        let agg = SessionAggregator()
        let now = Date()

        let rootObs = ParsedTokenObservation(
            agent: .claudeCode,
            sessionID: "cl-root",
            rootSessionID: "cl-root",
            surface: .cli,
            turnID: "t1",
            invocationID: "inv-root",
            modelName: "claude-sonnet-4-6",
            provider: "anthropic",
            startedAt: now,
            completedAt: now.addingTimeInterval(1.2),
            durationMs: 1200,
            usage: TokenUsageRecord(inputNonCached: 1000, cachedInput: 4000, cacheCreationInput: 1200, outputVisible: 300, reasoningOutput: 100),
            attributionScope: .singleTool,
            toolCallCount: 1
        )
        let childObs = ParsedTokenObservation(
            agent: .claudeCode,
            sessionID: "cl-child",
            rootSessionID: "cl-root",
            parentSessionID: "cl-root",
            isSubagent: true,
            surface: .subagent,
            turnID: "t1-c",
            invocationID: "inv-child",
            modelName: "claude-sonnet-4-6",
            provider: "anthropic",
            startedAt: now.addingTimeInterval(0.2),
            completedAt: now.addingTimeInterval(0.9),
            usage: TokenUsageRecord(inputNonCached: 200, cachedInput: 500, cacheCreationInput: 400, outputVisible: 80, reasoningOutput: 20),
            attributionScope: .turnBatch(toolCount: 3),
            toolCallCount: 3
        )
        let grandchildObs = ParsedTokenObservation(
            agent: .claudeCode,
            sessionID: "cl-grand",
            rootSessionID: "cl-root",
            parentSessionID: "cl-child",
            isSubagent: true,
            surface: .subagent,
            turnID: "t1-g",
            invocationID: "inv-grand",
            modelName: "claude-haiku-4-5",
            provider: "anthropic",
            startedAt: now.addingTimeInterval(0.3),
            completedAt: now.addingTimeInterval(0.7),
            // Haiku without reasoningTokens -> partial completeness propagates upward
            usage: TokenUsageRecord(inputNonCached: 50, cachedInput: 100, cacheCreationInput: 200, outputVisible: 40, reasoningOutput: nil),
            attributionScope: .conversationTurn,
            toolCallCount: 0
        )
        let forkedObs = ParsedTokenObservation(
            agent: .claudeCode,
            sessionID: "cl-fork",
            rootSessionID: "cl-fork",
            parentSessionID: "cl-root",
            isSubagent: false,
            forkedFromSessionID: "cl-root",
            surface: .cli,
            invocationID: "inv-fork",
            startedAt: now.addingTimeInterval(2),
            completedAt: now.addingTimeInterval(3),
            usage: TokenUsageRecord(inputNonCached: 9999, cachedInput: 0, cacheCreationInput: 9999, outputVisible: 100, reasoningOutput: 10),
            attributionScope: .singleTool,
            toolCallCount: 1
        )

        _ = await agg.ingest([rootObs, childObs, grandchildObs, forkedObs])
        let snap = await agg.snapshot(now: now.addingTimeInterval(4))

        let rootKey = SessionAggregator.sessionKey(agent: .claudeCode, sessionID: "cl-root")
        let desc = try! XCTUnwrap(snap.descendantTokensBySession[rootKey])
        XCTAssertEqual(desc.cacheCreationInput, 600) // 400 + 200 (fork excluded)
        XCTAssertEqual(desc.completeness, .partial)

        let tree = try! XCTUnwrap(snap.treeTotalTokensBySession[rootKey])
        XCTAssertEqual(tree.cacheCreationInput, 1800) // 1200 + 400 + 200
        XCTAssertEqual(tree.inputNonCached, 1250)
        XCTAssertEqual(tree.cachedInput, 4600)
        XCTAssertEqual(tree.reasoningOutput, 120)
        XCTAssertEqual(tree.completeness, .partial)
    }

    func testCodexDeduplicationCompactionResetForkBaselineAndAntigravityPartial() async {
        var cxWM = TokenFileWatermark(filePath: "/tmp/rollout.jsonl")
        var ctx = CodexAdapter.SessionLogContext(sessionID: "cx-1")
        ctx.turnID = "turn-1"
        ctx.surface = .desktop
        let t0 = Date()

        let p1: [String: Any] = [
            "info": [
                "total_token_usage": ["input_tokens": 1000, "cached_input_tokens": 200, "cache_write_input_tokens": 0, "output_tokens": 100, "reasoning_output_tokens": 40, "total_tokens": 1100],
                "last_token_usage": ["input_tokens": 1000, "cached_input_tokens": 200, "cache_write_input_tokens": 0, "output_tokens": 100, "reasoning_output_tokens": 40, "total_tokens": 1100],
                "last_usage_includes_reasoning": true,
                "model_context_window": 258400
            ]
        ]
        let o1 = TokenNormalizer.parseCodexTokenCount(payload: p1, timestamp: t0, context: ctx, watermark: &cxWM, toolCallCountInTurn: 2)
        XCTAssertEqual(o1?.usage.inputNonCached, 800) // 1000 - 200
        XCTAssertEqual(o1?.usage.outputVisible, 60)   // 100 - 40
        XCTAssertEqual(o1?.usage.reasoningOutput, 40)
        XCTAssertEqual(o1?.usage.contextWindowTokens, 258400)
        XCTAssertEqual(o1?.usage.completeness, .complete)
        XCTAssertEqual(o1?.attributionScope, .turnBatch(toolCount: 2))

        // Exact duplicate consecutive sample -> nil (zero double count)
        XCTAssertNil(TokenNormalizer.parseCodexTokenCount(payload: p1, timestamp: t0.addingTimeInterval(1), context: ctx, watermark: &cxWM))

        // Compaction counter reset (`total_tokens` 1100 -> 450): uses `last_token_usage` cleanly
        let pReset: [String: Any] = [
            "info": [
                "total_token_usage": ["input_tokens": 400, "cached_input_tokens": 100, "cache_write_input_tokens": 0, "output_tokens": 50, "reasoning_output_tokens": 10, "total_tokens": 450],
                "last_token_usage": ["input_tokens": 400, "cached_input_tokens": 100, "cache_write_input_tokens": 0, "output_tokens": 50, "reasoning_output_tokens": 10, "total_tokens": 450],
                "last_usage_includes_reasoning": true
            ]
        ]
        let oReset = TokenNormalizer.parseCodexTokenCount(payload: pReset, timestamp: t0.addingTimeInterval(2), context: ctx, watermark: &cxWM)
        XCTAssertEqual(oReset?.usage.inputNonCached, 300)
        XCTAssertEqual(oReset?.usage.outputVisible, 40)

        // Forked session baseline exclusion: first total carries inherited 50,000 tokens; only fork delta (500) counts
        var forkWM = TokenFileWatermark(filePath: "/tmp/fork.jsonl")
        var forkCtx = CodexAdapter.SessionLogContext(sessionID: "cx-fork")
        forkCtx.forkedFromSessionID = "cx-1"
        let pFork: [String: Any] = [
            "info": [
                "total_token_usage": ["input_tokens": 50500, "cached_input_tokens": 50000, "output_tokens": 100, "reasoning_output_tokens": 30, "total_tokens": 50600],
                "last_token_usage": ["input_tokens": 500, "cached_input_tokens": 400, "output_tokens": 20, "reasoning_output_tokens": 5, "total_tokens": 520],
                "last_usage_includes_reasoning": true
            ]
        ]
        let oFork = TokenNormalizer.parseCodexTokenCount(payload: pFork, timestamp: t0, context: forkCtx, watermark: &forkWM)
        XCTAssertEqual(oFork?.usage.inputNonCached, 100) // 500 - 400 (NOT 50500!)
        XCTAssertEqual(oFork?.usage.cachedInput, 400)

        // Antigravity transcript missing cacheCreation & reasoning + unavailable empty row
        var agWM = TokenFileWatermark(filePath: "/tmp/transcript.jsonl")
        XCTAssertNil(TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"USER_INPUT","step_index":0,"created_at":"2026-12-12T00:00:00Z","content":"SECRET PROMPT"}"#,
            conversationID: "ag-conv",
            watermark: &agWM
        ))
        let agStep = TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"PLANNER_RESPONSE","step_index":1,"model":"gemini-4-hydrogen-high","created_at":"2026-12-12T00:00:03Z","input_tokens":2000,"cache_read_tokens":500,"output_tokens":150,"thinking":"SECRET THINKING","tool_calls":[{"name":"read_file"},{"name":"edit_file"}]}"#,
            conversationID: "ag-conv",
            watermark: &agWM
        )
        XCTAssertEqual(agStep?.turnID, "turn-0")
        XCTAssertEqual(agStep?.usage.completeness, .partial)
        XCTAssertNil(agStep?.usage.cacheCreationInput)
        XCTAssertNil(agStep?.usage.reasoningOutput)
        XCTAssertEqual(agStep?.attributionScope, .turnBatch(toolCount: 2))
        XCTAssertEqual(agStep?.durationMs ?? 0, 3000, accuracy: 10)

        let agUnavailable = TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"PLANNER_RESPONSE","step_index":2,"model":"gemini-4-hydrogen-high","created_at":"2026-12-12T00:00:05Z"}"#,
            conversationID: "ag-conv",
            watermark: &agWM
        )
        XCTAssertEqual(agUnavailable?.usage.completeness, .unavailable)
        XCTAssertNil(agUnavailable?.usage.knownTotalTokens)
    }

    func testMultiDayResumedSessionSeparatesTodayVsLifetimeAndClaudeSubagentTailing() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("s3-tail-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let store = EventStore()
        let agg = SessionAggregator()
        let collector = EventCollector(
            eventStore: store,
            sessionAggregator: agg,
            historyStore: history,
            spoolDirectory: SecureStorage.spoolDirectory(root: root),
            onBatchIngested: {}
        )
        defer { collector.stop() }

        let now = Date()
        let yesterday = Calendar.current.date(byAdding: .day, value: -1, to: now)!
        let iso = ISO8601DateFormatter()

        // Create Claude main + subagent transcripts with duplicate streaming assistant rows + multi-day resumed turn
        let projectDir = root.appendingPathComponent(".claude/projects/demo-proj", isDirectory: true)
        let subDir = projectDir.appendingPathComponent("cl-main/subagents", isDirectory: true)
        try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)

        let mainFile = projectDir.appendingPathComponent("cl-main.jsonl")
        let subFile = subDir.appendingPathComponent("agent-a1.jsonl")
        let lineYday = #"{"type":"assistant","sessionId":"cl-main","isSidechain":false,"entrypoint":"cli","requestRef":"req-y","thinkingDurationMs":400,"timestamp":"\#(iso.string(from: yesterday))","message":{"id":"msg-y","model":"claude-sonnet-4-6","content":[{"type":"text","text":"SECRET"}],"usage":{"input_tokens":500,"cache_creation_input_tokens":100,"cache_read_input_tokens":0,"output_tokens":80,"output_tokens_details":{"thinking_tokens":20}}}}"#
        let lineToday = #"{"type":"assistant","sessionId":"cl-main","isSidechain":false,"entrypoint":"cli","requestRef":"req-t","thinkingDurationMs":650,"timestamp":"\#(iso.string(from: now))","message":{"id":"msg-t","model":"claude-sonnet-4-6","content":[{"type":"tool_use","name":"Read"}],"usage":{"input_tokens":200,"cache_creation_input_tokens":50,"cache_read_input_tokens":500,"output_tokens":40,"output_tokens_details":{"thinking_tokens":10}}}}"#
        let subLine = #"{"type":"assistant","sessionId":"cl-main","isSidechain":true,"agentId":"a1","requestRef":"req-s","timestamp":"\#(iso.string(from: now))","message":{"id":"msg-s","model":"claude-sonnet-4-6","content":[],"usage":{"input_tokens":100,"cache_creation_input_tokens":25,"cache_read_input_tokens":0,"output_tokens":30,"output_tokens_details":{"thinking_tokens":5}}}}"#

        // Write duplicate of lineToday intentionally inside same log to test dedup!
        try Data((lineYday + "\n" + lineToday + "\n" + lineToday + "\n").utf8).write(to: mainFile)
        try Data((subLine + "\n").utf8).write(to: subFile)

        let obs = ModelTranscriptReader.scanTokenObservations(
            in: root,
            loadWatermark: { history.loadTokenWatermark(for: $0) },
            saveWatermark: { try? history.saveTokenWatermark($0) },
            now: now
        )
        _ = await agg.ingest(obs)
        await store.ensureTranscriptSessions(from: obs)
        let currentSnap = await store.snapshot(now: now)
        let aggSnap = await agg.snapshot(sessions: currentSnap.sessionsByAgent, now: now)
        await store.updateTokenAggregation(aggSnap)
        let finalSnap = await store.snapshot(now: now)

        // Today KPI for Claude sums today's main (200+500+50+40 = 790) + today's subagent (100+25+30 = 155) = 945 (NOT yesterday's 680!)
        XCTAssertEqual(finalSnap.todayTokensByAgent[.claudeCode]?.knownTotalTokens, 945)
        XCTAssertEqual(finalSnap.lifetimeTokensByAgent[.claudeCode]?.knownTotalTokens, 1625)

        let mainSession = try! XCTUnwrap(finalSnap.sessionsByAgent[.claudeCode]?.first(where: { $0.sessionID == "cl-main" }))
        XCTAssertEqual(mainSession.directTokens?.knownTotalTokens, 1470) // 680 yday + 790 today (deduped)
        XCTAssertEqual(mainSession.descendantTokens?.knownTotalTokens, 155)
        XCTAssertEqual(mainSession.treeTotalTokens?.knownTotalTokens, 1625)

        // Second scan with no appended bytes yields 0 observations (`O(appended bytes)`)
        let secondPass = ModelTranscriptReader.scanTokenObservations(
            in: root,
            loadWatermark: { history.loadTokenWatermark(for: $0) },
            saveWatermark: { try? history.saveTokenWatermark($0) },
            now: now
        )
        XCTAssertTrue(secondPass.isEmpty)

        // Persisted invocations check in HistoryStore
        try history.upsertModelInvocations(obs.map { item in
            ModelInvocationRecord(
                invocationID: item.invocationID,
                sessionID: item.sessionID,
                turnID: item.turnID,
                agent: item.agent,
                model: item.modelName.flatMap { ReportedModel($0, provider: item.provider, effort: item.reasoningEffort) },
                startedAt: item.startedAt,
                completedAt: item.completedAt,
                thinkingDurationMs: item.durationMs.map { Int($0.rounded()) },
                tokens: item.usage,
                attributionScope: item.attributionScope
            )
        })
        XCTAssertEqual(history.queryModelInvocations(agent: .claudeCode, sessionID: "cl-main").count, 2)
        try history.upsertUserTurns([
            UserTurnRecord(
                turnID: "turn-sqlite-1",
                sessionID: "cl-main",
                agent: .claudeCode,
                startedAt: Date(),
                completedAt: Date().addingTimeInterval(1.5),
                invocationIDs: ["inv-1"],
                toolCallCount: 2
            )
        ])
        let linked = (0..<3).map { i in
            ActivityHistoryItem(id: "linked-\(i)", idempotencyKey: "linked-\(i)",
                recordKind: .toolCall, timestamp: Date(), agent: .claudeCode, sessionID: "cl-main",
                turnID: "turn-sqlite-1", category: .shell, toolName: "Bash",
                title: "Command", summary: "Command", status: .completed, source: .harnessHook)
        }
        try history.upsertBatch(linked)
        let queriedTurns = history.queryUserTurns(agent: .claudeCode, sessionID: "cl-main")
        XCTAssertEqual(queriedTurns.count, 1)
        XCTAssertEqual(queriedTurns.first?.toolCallCount, 2)
        XCTAssertEqual(queriedTurns.first?.linkedToolCallCount, 3)
    }

    func testCodexEventCollectorEndToEndSessionLogTokensAndSampleAge() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("s3-cx-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let store = EventStore()
        let agg = SessionAggregator()

        let now = Date()
        let dayPath = DateFormatter()
        dayPath.calendar = Calendar(identifier: .gregorian)
        dayPath.locale = Locale(identifier: "en_US_POSIX")
        dayPath.dateFormat = "yyyy/MM/dd"
        let codexDir = root.appendingPathComponent("codex_sessions/\(dayPath.string(from: now))", isDirectory: true)
        try FileManager.default.createDirectory(at: codexDir, withIntermediateDirectories: true)

        let iso = ISO8601DateFormatter()
        let lines = [
            #"{"timestamp":"\#(iso.string(from: now.addingTimeInterval(-4)))","type":"session_meta","payload":{"id":"cx-e2e","originator":"Codex Desktop","source":"desktop"}}"#,
            #"{"timestamp":"\#(iso.string(from: now.addingTimeInterval(-3)))","type":"turn_context","payload":{"turn_id":"t-1","model":"gpt-6.2-sol","effort":"high"}}"#,
            #"{"timestamp":"\#(iso.string(from: now.addingTimeInterval(-2)))","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":2000,"cached_input_tokens":500,"cache_write_input_tokens":100,"output_tokens":120,"reasoning_output_tokens":40,"total_tokens":2120},"last_token_usage":{"input_tokens":2000,"cached_input_tokens":500,"cache_write_input_tokens":100,"output_tokens":120,"reasoning_output_tokens":40,"total_tokens":2120},"last_usage_includes_reasoning":true,"model_context_window":258400}}}"#,
            // Exact consecutive duplicate `token_count` -> must NOT double-count!
            #"{"timestamp":"\#(iso.string(from: now.addingTimeInterval(-1)))","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":2000,"cached_input_tokens":500,"cache_write_input_tokens":100,"output_tokens":120,"reasoning_output_tokens":40,"total_tokens":2120},"last_token_usage":{"input_tokens":2000,"cached_input_tokens":500,"cache_write_input_tokens":100,"output_tokens":120,"reasoning_output_tokens":40,"total_tokens":2120},"last_usage_includes_reasoning":true,"model_context_window":258400}}}"#
        ]
        try Data((lines.joined(separator: "\n") + "\n").utf8).write(to: codexDir.appendingPathComponent("rollout-e2e.jsonl"))

        let settled = expectation(description: "Codex rollout tokens aggregated and persisted")
        let collector = EventCollector(
            eventStore: store,
            sessionAggregator: agg,
            historyStore: history,
            spoolDirectory: SecureStorage.spoolDirectory(root: root),
            codexSessionsRoot: root.appendingPathComponent("codex_sessions", isDirectory: true),
            codexSessionMonitoringEnabled: true,
            onBatchIngested: {
                Task {
                    if let tok = await store.snapshot().todayTokensByAgent[.codex], (tok.knownTotalTokens ?? 0) > 0 {
                        settled.fulfill()
                    }
                }
            }
        )
        defer { collector.stop() }
        collector.start()
        await fulfillment(of: [settled], timeout: 3.0)

        let snap = await store.snapshot(now: now)
        let cxTok = try! XCTUnwrap(snap.todayTokensByAgent[.codex])
        // 1500 nonCached + 500 cached + 100 cacheWrite + 120 out = 2220 (duplicate suppressed!)
        XCTAssertEqual(cxTok.inputNonCached, 1500)
        XCTAssertEqual(cxTok.cachedInput, 500)
        XCTAssertEqual(cxTok.cacheCreationInput, 100)
        XCTAssertEqual(cxTok.totalOutput, 120)
        XCTAssertEqual(cxTok.reasoningOutput, 40)
        XCTAssertEqual(cxTok.completeness, .complete)

        // Verify persisted model_invocations & session record tokens
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertEqual(history.queryModelInvocations(agent: .codex, sessionID: "cx-e2e").count, 1)
    }

    func testCrashSafeWatermarkOrderingAnd50CycleSustainedMonitoring() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("s3-soak-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let projectDir = root.appendingPathComponent(".claude/projects/soak", isDirectory: true)
        try FileManager.default.createDirectory(at: projectDir, withIntermediateDirectories: true)
        let logFile = projectDir.appendingPathComponent("cl-soak.jsonl")
        let iso = ISO8601DateFormatter()
        let baseDate = Date().addingTimeInterval(-1000)

        try Data().write(to: logFile)
        let handle = try FileHandle(forWritingTo: logFile)
        let agg = SessionAggregator()
        var prevCommittedOffset: UInt64? = nil

        for cycle in 0..<50 {
            let line = #"{"type":"assistant","sessionId":"cl-soak","isSidechain":false,"requestRef":"req-\#(cycle)","thinkingDurationMs":100,"timestamp":"\#(iso.string(from: baseDate.addingTimeInterval(Double(cycle))))","message":{"id":"m-\#(cycle)","model":"claude-sonnet-4-6","content":[],"usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":20,"output_tokens":4,"output_tokens_details":{"thinking_tokens":1}}}}"# + "\n"
            try handle.seekToEnd()
            try handle.write(contentsOf: Data(line.utf8))

            // Step 1: scan WITHOUT committing watermark (simulating crash before DB commit)
            let uncommitted = ModelTranscriptReader.scanTokenObservationsWithWatermarks(
                in: root,
                loadWatermark: { history.loadTokenWatermark(for: $0) }
            )
            XCTAssertEqual(uncommitted.observations.count, 1)
            XCTAssertEqual(history.loadTokenWatermark(for: logFile.path)?.byteOffset, prevCommittedOffset)

            // Step 2: commit invocations + watermarks normally
            _ = await agg.ingest(uncommitted.observations)
            try history.saveTokenWatermarks(uncommitted.watermarks)
            prevCommittedOffset = uncommitted.watermarks.first?.byteOffset
        }
        try handle.close()

        let snap = await agg.snapshot()
        XCTAssertEqual(snap.lifetimeTokensByAgent[.claudeCode]?.knownTotalTokens, 50 * 39)

        // Truncate/reset simulation: shorter file re-reads cleanly from offset 0
        try Data((#"{"type":"assistant","sessionId":"cl-soak","isSidechain":false,"requestRef":"req-reset","thinkingDurationMs":50,"timestamp":"\#(iso.string(from: Date()))","message":{"id":"m-reset","model":"claude-sonnet-4-6","content":[],"usage":{"input_tokens":100,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":20,"output_tokens_details":{"thinking_tokens":0}}}}"# + "\n").utf8).write(to: logFile)
        let afterTrunc = ModelTranscriptReader.scanTokenObservationsWithWatermarks(
            in: root,
            loadWatermark: { history.loadTokenWatermark(for: $0) }
        )
        XCTAssertEqual(afterTrunc.observations.count, 1)
        XCTAssertEqual(afterTrunc.observations.first?.usage.knownTotalTokens, 120)
    }

    func testStage6LifecycleGenerationHistoricalTokensAndUntruncatedTotals() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("s6-regression-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let store = EventStore()
        let agg = SessionAggregator()
        let now = Date()

        // 1. Provider-specific EventSource labels
        XCTAssertEqual(EventSource.sessionLog.displayLabel(for: .claudeCode), "Claude transcript")
        XCTAssertEqual(EventSource.sessionLog.displayLabel(for: .codex), "Codex session log")
        XCTAssertEqual(EventSource.sessionLog.displayLabel(for: .antigravity), "Antigravity transcript")

        // 2. Session remains .working when toolComplete fires during an active invocation,
        // and transcript-only sessions start as .historical (never false .idle).
        let invStart = HookEnvelope(
            receivedAt: now,
            agent: .antigravity,
            hookEvent: "PreInvocation",
            phase: .invocationStart,
            sessionID: "ag-live-1",
            model: ReportedModel("gemini-4-hydrogen-high"),
            turnID: "turn-1",
            surface: .desktop,
            workingDirectory: "file:///Users/demo/project",
            source: .harnessHook
        )
        let toolStart = HookEnvelope(
            receivedAt: now.addingTimeInterval(1),
            agent: .antigravity,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "ag-live-1",
            toolCallID: "call-1",
            toolName: "read_file",
            category: .file,
            turnID: "turn-1",
            source: .harnessHook
        )
        let toolEnd = HookEnvelope(
            receivedAt: now.addingTimeInterval(2),
            agent: .antigravity,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "ag-live-1",
            toolCallID: "call-1",
            toolName: "read_file",
            category: .file,
            turnID: "turn-1",
            source: .harnessHook
        )
        await store.ingestBatch([invStart, toolStart, toolEnd], now: now.addingTimeInterval(2))
        let midTurnSnap = await store.snapshot(now: now.addingTimeInterval(3))
        let liveSession = try XCTUnwrap(midTurnSnap.sessionsByAgent[.antigravity]?.first(where: { $0.sessionID == "ag-live-1" }))
        XCTAssertEqual(liveSession.lifecycleState, .working)
        XCTAssertNotNil(midTurnSnap.activeInvocationsByAgent[.antigravity])

        // 3. Codex historical rollout scan + CodexAdapter turn_attribution + thread_settings_applied + reasoning
        let yday = Calendar.current.date(byAdding: .day, value: -1, to: now)!
        let ydayParts = SpoolPaths.dayKey(for: yday).split(separator: "-")
        let codexDir = root.appendingPathComponent(".codex/sessions/\(ydayParts[0])/\(ydayParts[1])/\(ydayParts[2])", isDirectory: true)
        try FileManager.default.createDirectory(at: codexDir, withIntermediateDirectories: true)
        let codexFile = codexDir.appendingPathComponent("rollout-hist-1.jsonl")
        let iso = ISO8601DateFormatter()
        let codexLines = [
            #"{"timestamp":"\#(iso.string(from: yday))","type":"session_meta","payload":{"id":"cx-hist-1","cwd":"file:///Users/demo/repo","originator":"codex_vscode"}}"#,
            #"{"timestamp":"\#(iso.string(from: yday.addingTimeInterval(1)))","type":"event_msg","payload":{"type":"thread_settings_applied","thread_settings":{"model":"gpt-6.2-sol","model_provider_id":"openai"}}}"#,
            #"{"timestamp":"\#(iso.string(from: yday.addingTimeInterval(2)))","type":"event_msg","payload":{"type":"task_started","turn_attribution":{"turn_id":"cx-turn-1","turn_trigger":"user_message"}}}"#,
            #"{"timestamp":"\#(iso.string(from: yday.addingTimeInterval(3)))","type":"response_item","payload":{"type":"reasoning","id":"rs_1"}}"#,
            #"{"timestamp":"\#(iso.string(from: yday.addingTimeInterval(4)))","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":100,"cached_input_tokens":40,"cache_write_input_tokens":0,"output_tokens":30,"reasoning_output_tokens":10,"total_tokens":130},"last_token_usage":{"input_tokens":100,"cached_input_tokens":40,"cache_write_input_tokens":0,"output_tokens":30,"reasoning_output_tokens":10,"total_tokens":130}}}}"#,
            #"{"timestamp":"\#(iso.string(from: yday.addingTimeInterval(5)))","type":"event_msg","payload":{"type":"task_complete","turn_id":"cx-turn-1"}}"#
        ].joined(separator: "\n") + "\n"
        try Data(codexLines.utf8).write(to: codexFile)

        let adapter = CodexAdapter()
        var ctx = CodexAdapter.SessionLogContext(sessionID: "fallback")
        var sawReasoningHeartbeat = false
        for l in codexLines.split(separator: "\n").map(String.init) {
            if case .envelope(let env) = adapter.parseSessionLogLineWithOutcome(l, context: &ctx) {
                if env.phase == .sessionStart {
                    XCTAssertEqual(env.workingDirectory, "/Users/demo/repo")
                    XCTAssertEqual(env.surface, .vscode)
                }
                if env.hookEvent == "reasoning" {
                    XCTAssertEqual(env.phase, .invocationStart)
                    XCTAssertEqual(env.turnID, "cx-turn-1")
                    sawReasoningHeartbeat = true
                }
            }
        }
        XCTAssertTrue(sawReasoningHeartbeat)

        let scanned = ModelTranscriptReader.scanTokenObservationsWithWatermarks(
            in: root,
            loadWatermark: { history.loadTokenWatermark(for: $0) },
            now: now,
            includeCodexSessions: true
        )
        XCTAssertEqual(scanned.observations.count, 1)
        XCTAssertEqual(scanned.observations.first?.sessionID, "cx-hist-1")
        XCTAssertEqual(scanned.observations.first?.modelName, "gpt-6.2-sol")
        XCTAssertEqual(scanned.observations.first?.usage.knownTotalTokens, 130)
        try history.saveTokenWatermarks(scanned.watermarks)
        await store.ensureTranscriptSessions(from: scanned.observations)
        let afterScanSnap = await store.snapshot(now: now)
        XCTAssertEqual(afterScanSnap.sessionsByAgent[.codex]?.first(where: { $0.sessionID == "cx-hist-1" })?.lifecycleState, .historical)

        // Second scan must yield 0 duplicates
        let secondScan = ModelTranscriptReader.scanTokenObservationsWithWatermarks(
            in: root,
            loadWatermark: { history.loadTokenWatermark(for: $0) },
            now: now,
            includeCodexSessions: true
        )
        XCTAssertTrue(secondScan.observations.isEmpty)

        // 4. Memory limits (>256 invocations) never truncate session/agent token totals
        var bulkObs: [ParsedTokenObservation] = []
        for idx in 0..<270 {
            bulkObs.append(
                ParsedTokenObservation(
                    agent: .claudeCode,
                    sessionID: "cl-bulk",
                    invocationID: "inv-\(idx)",
                    modelName: "claude-sonnet-4-6",
                    startedAt: now.addingTimeInterval(-300 + Double(idx)),
                    completedAt: now.addingTimeInterval(-299 + Double(idx)),
                    usage: TokenUsageRecord(inputNonCached: 10, cachedInput: 0, cacheCreationInput: 0, outputVisible: 5, reasoningOutput: 0),
                    attributionScope: .conversationTurn
                )
            )
        }
        let persisted = await agg.ingest(bulkObs)
        try history.upsertModelInvocations(persisted.invocations)
        let aggSnap = await agg.snapshot(now: now)
        XCTAssertEqual(aggSnap.directTokensBySession["claude_code|cl-bulk"]?.knownTotalTokens, 270 * 15)
        XCTAssertEqual(aggSnap.todayTokensByAgent[.claudeCode]?.knownTotalTokens, 270 * 15)
        XCTAssertEqual(aggSnap.lifetimeTokensByAgent[.claudeCode]?.knownTotalTokens, 270 * 15)

        let dbTotals = history.queryUntruncatedTokenTotals(now: now)
        XCTAssertEqual(dbTotals.directBySessionKey["claude_code|cl-bulk"]?.knownTotalTokens, 270 * 15)
        XCTAssertEqual(dbTotals.todayByAgent[.claudeCode]?.knownTotalTokens, 270 * 15)

        // 5. Exited agent reconciles non-ended open sessions to .historical
        _ = await store.reconcileSessionStates(inactiveAgents: [.antigravity], liveClaudeSessionIDs: nil, now: now.addingTimeInterval(30))
        let reconciledSnap = await store.snapshot(now: now.addingTimeInterval(30))
        XCTAssertEqual(reconciledSnap.sessionsByAgent[.antigravity]?.first(where: { $0.sessionID == "ag-live-1" })?.lifecycleState, .historical)

        // 6. Multi-step Antigravity duration advances per step & clamps multi-hour gaps
        var stepWM = TokenFileWatermark(filePath: "/tmp/ag-step-test.jsonl")
        let tStep0 = now.addingTimeInterval(-10_000)
        _ = TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"USER_INPUT","step_index":1,"created_at":"\#(iso.string(from: tStep0))"}"#,
            conversationID: "ag-dur", watermark: &stepWM
        )
        let s1 = TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"PLANNER_RESPONSE","step_index":2,"model":"gemini-4","input_tokens":10,"output_tokens":5,"created_at":"\#(iso.string(from: tStep0.addingTimeInterval(4)))"}"#,
            conversationID: "ag-dur", watermark: &stepWM
        )
        let s2 = TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"PLANNER_RESPONSE","step_index":3,"model":"gemini-4","input_tokens":10,"output_tokens":5,"created_at":"\#(iso.string(from: tStep0.addingTimeInterval(10)))"}"#,
            conversationID: "ag-dur", watermark: &stepWM
        )
        let sSleep = TokenNormalizer.parseAntigravityJSONLLine(
            #"{"type":"PLANNER_RESPONSE","step_index":4,"model":"gemini-4","input_tokens":10,"output_tokens":5,"created_at":"\#(iso.string(from: tStep0.addingTimeInterval(8000)))"}"#,
            conversationID: "ag-dur", watermark: &stepWM
        )
        XCTAssertEqual(s1?.durationMs ?? 0, 4000, accuracy: 10)
        XCTAssertEqual(s2?.durationMs ?? 0, 6000, accuracy: 10)
        XCTAssertNil(sSleep?.durationMs)

        // 7. Replayed old events never demote an ended session back to .idle or create old .idle sessions
        let replayStore = EventStore()
        let oldTime = now.addingTimeInterval(-600)
        _ = await replayStore.ingest(
            HookEnvelope(receivedAt: oldTime, agent: .codex, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "old-s1"),
            now: now
        )
        let endedEnv = HookEnvelope(receivedAt: oldTime.addingTimeInterval(10), agent: .codex, hookEvent: "SessionEnd", phase: .sessionEnd, sessionID: "old-ended")
        _ = await replayStore.ingest(endedEnv, now: oldTime.addingTimeInterval(10))
        _ = await replayStore.ingest(
            HookEnvelope(receivedAt: oldTime.addingTimeInterval(12), agent: .codex, hookEvent: "Stop", phase: .stop, sessionID: "old-ended", source: .sessionLog),
            now: now
        )
        let replaySnap = await replayStore.snapshot(now: now)
        XCTAssertEqual(replaySnap.sessionsByAgent[.codex]?.first(where: { $0.sessionID == "old-s1" })?.lifecycleState, .historical)
        XCTAssertEqual(replaySnap.sessionsByAgent[.codex]?.first(where: { $0.sessionID == "old-ended" })?.lifecycleState, .ended)
    }

    func testLegacyCodexRolloutSessionConsolidation() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("s3-rollout-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let dbURL = SecureStorage.historyDatabaseURL(root: root)

        let canonID = "01a230d4-f6f8-78c2-a297-e2fa7582902a"
        let legacyID = "rollout-2026-12-01T14-29-52-\(canonID)"
        let now = Date()

        do {
            let store = try HistoryStore(databaseURL: dbURL)
            let legacySession = SessionRecord(
                sessionID: legacyID,
                agent: .codex,
                rootSessionID: legacyID,
                surface: .desktop,
                lifecycleState: .historical,
                startedAt: now.addingTimeInterval(-3600),
                lastActivityAt: now.addingTimeInterval(-1800),
                directTokens: TokenUsageRecord(inputNonCached: 100, cachedInput: 400, outputVisible: 20, completeness: .complete)
            )
            let canonSession = SessionRecord(
                sessionID: canonID,
                agent: .codex,
                rootSessionID: canonID,
                surface: .desktop,
                lifecycleState: .historical,
                startedAt: now.addingTimeInterval(-1700),
                lastActivityAt: now.addingTimeInterval(-60),
                directTokens: TokenUsageRecord(inputNonCached: 50, cachedInput: 200, outputVisible: 10, completeness: .complete)
            )
            try store.upsertSessions([legacySession, canonSession])
            try store.upsertModelInvocations([
                ModelInvocationRecord(
                    invocationID: "inv-legacy",
                    sessionID: legacyID,
                    agent: .codex,
                    startedAt: now.addingTimeInterval(-2000),
                    completedAt: now.addingTimeInterval(-1999),
                    tokens: TokenUsageRecord(inputNonCached: 100, cachedInput: 400, cacheCreationInput: 0, outputVisible: 20, reasoningOutput: 0, totalOutput: 20, completeness: .complete)
                ),
                ModelInvocationRecord(
                    invocationID: "inv-canon",
                    sessionID: canonID,
                    agent: .codex,
                    startedAt: now.addingTimeInterval(-100),
                    completedAt: now.addingTimeInterval(-99),
                    tokens: TokenUsageRecord(inputNonCached: 50, cachedInput: 200, cacheCreationInput: 0, outputVisible: 10, reasoningOutput: 0, totalOutput: 10, completeness: .complete)
                )
            ])
        }

        // Simulate an existing DB opened prior to codex_rollout_sid_v1 consolidation.
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &rawDB), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(rawDB, "DELETE FROM schema_meta WHERE key = 'codex_rollout_sid_v1';", nil, nil, nil), SQLITE_OK)
        sqlite3_close(rawDB)

        let reopened = try HistoryStore(databaseURL: dbURL)
        let sessions = reopened.querySessions(agent: .codex)
        XCTAssertEqual(sessions.map(\.sessionID), [canonID])
        XCTAssertEqual(sessions.first?.directTokens?.knownTotalTokens, 780)
        XCTAssertEqual(reopened.queryModelInvocations(agent: .codex, sessionID: canonID).count, 2)
        XCTAssertTrue(reopened.queryModelInvocations(agent: .codex, sessionID: legacyID).isEmpty)
        XCTAssertEqual(reopened.queryUntruncatedTokenTotals(now: now).directBySessionKey["codex|\(canonID)"]?.knownTotalTokens, 780)
    }

    func testLiveUpdatesPreserveHistoricalSubagentRollupsTodayCountsAndModelUsage() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("s3-sublineage-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))

        let now = Date()
        let yesterday = Calendar.current.date(byAdding: .day, value: -2, to: now) ?? now.addingTimeInterval(-172_800)
        let rootID = "cx-root"
        let oldSubID = "cx-sub-old"
        let liveSubID = "cx-sub-live"

        let rootSession = SessionRecord(
            sessionID: rootID,
            agent: .codex,
            rootSessionID: rootID,
            surface: .vscode,
            lifecycleState: .working,
            startedAt: yesterday,
            lastActivityAt: now
        )
        let oldSubSession = SessionRecord(
            sessionID: oldSubID,
            agent: .codex,
            rootSessionID: rootID,
            parentSessionID: rootID,
            isSubagent: true,
            surface: .subagent,
            lifecycleState: .historical,
            startedAt: yesterday,
            lastActivityAt: yesterday
        )
        let liveSubSession = SessionRecord(
            sessionID: liveSubID,
            agent: .codex,
            rootSessionID: rootID,
            parentSessionID: rootID,
            isSubagent: true,
            surface: .subagent,
            lifecycleState: .idle,
            startedAt: now.addingTimeInterval(-10),
            lastActivityAt: now
        )
        try history.upsertSessions([rootSession, oldSubSession, liveSubSession])
        try history.upsertModelInvocations([
            ModelInvocationRecord(
                invocationID: "inv-root-yday",
                sessionID: rootID,
                agent: .codex,
                model: ReportedModel("gpt-6.0", provider: "openai"),
                startedAt: yesterday,
                completedAt: yesterday.addingTimeInterval(2),
                tokens: TokenUsageRecord(inputNonCached: 1000, cachedInput: 0, cacheCreationInput: 0, outputVisible: 100, reasoningOutput: 0, totalOutput: 100, completeness: .complete)
            ),
            ModelInvocationRecord(
                invocationID: "inv-root-today",
                sessionID: rootID,
                agent: .codex,
                model: ReportedModel("gpt-6.2-sol", provider: "openai"),
                startedAt: now.addingTimeInterval(-5),
                completedAt: now,
                tokens: TokenUsageRecord(inputNonCached: 400, cachedInput: 0, cacheCreationInput: 0, outputVisible: 50, reasoningOutput: 0, totalOutput: 50, completeness: .complete)
            ),
            ModelInvocationRecord(
                invocationID: "inv-sub-old",
                sessionID: oldSubID,
                agent: .codex,
                model: ReportedModel("gpt-6.2-sol", provider: "openai"),
                startedAt: yesterday.addingTimeInterval(5),
                completedAt: yesterday.addingTimeInterval(6),
                tokens: TokenUsageRecord(inputNonCached: 5000, cachedInput: 0, cacheCreationInput: 0, outputVisible: 200, reasoningOutput: 0, totalOutput: 200, completeness: .complete)
            ),
            ModelInvocationRecord(
                invocationID: "inv-sub-live",
                sessionID: liveSubID,
                agent: .codex,
                model: ReportedModel("gpt-6.2-sol", provider: "openai"),
                startedAt: now.addingTimeInterval(-3),
                completedAt: now,
                tokens: TokenUsageRecord(inputNonCached: 300, cachedInput: 0, cacheCreationInput: 0, outputVisible: 20, reasoningOutput: 0, totalOutput: 20, completeness: .complete)
            )
        ])

        let summary = history.queryUntruncatedTokenTotals(now: now)
        let agg = SessionAggregator()
        await agg.applyAuthoritativeDatabaseTotals(summary)

        // Simulate a live update passing only today's active sessions (omitting oldSubSession).
        let snap = await agg.snapshot(sessions: [.codex: [rootSession, liveSubSession]], now: now)
        let rootKey = SessionAggregator.sessionKey(agent: .codex, sessionID: rootID)
        XCTAssertEqual(snap.directTokensBySession[rootKey]?.knownTotalTokens, 1550)
        XCTAssertEqual(snap.descendantTokensBySession[rootKey]?.knownTotalTokens, 5520) // 5200 old + 320 live!
        XCTAssertEqual(snap.treeTotalTokensBySession[rootKey]?.knownTotalTokens, 7070)
        XCTAssertEqual(snap.todayDirectTokensBySession[rootKey]?.knownTotalTokens, 450)
        XCTAssertEqual(snap.todayTreeTokensBySession[rootKey]?.knownTotalTokens, 770) // 450 root today + 320 live sub today
        XCTAssertEqual(snap.invocationCountsBySession[rootKey], 2)

        let modelUsage = history.querySessionModelUsage(agent: .codex, sessionID: rootID)
        XCTAssertEqual(modelUsage.totalInvocations, 2)
        XCTAssertEqual(modelUsage.models.map(\.modelName), ["gpt-6.0", "gpt-6.2-sol"])
    }
}
