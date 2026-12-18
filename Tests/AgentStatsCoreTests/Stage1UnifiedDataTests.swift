import XCTest
@testable import AgentStatsCore

final class Stage1UnifiedDataTests: XCTestCase {
    func testTokenUsageRecordNullableSemanticsPartialAndUnavailable() {
        let claudeMsg = TokenUsageRecord(
            inputNonCached: 140,
            cachedInput: 1200,
            cacheCreationInput: 50,
            outputVisible: 110,
            reasoningOutput: nil
        )
        XCTAssertNil(claudeMsg.reasoningOutput)
        XCTAssertEqual(claudeMsg.completeness, .partial)
        XCTAssertEqual(claudeMsg.knownTotalTokens, 1500)

        let emptyUsage = TokenUsageRecord()
        XCTAssertEqual(emptyUsage.completeness, .unavailable)
        XCTAssertNil(emptyUsage.knownTotalTokens)

        let subagent = TokenUsageRecord(
            inputNonCached: 60,
            cachedInput: 100,
            cacheCreationInput: 25,
            outputVisible: 40,
            reasoningOutput: 15
        )
        XCTAssertEqual(subagent.completeness, .complete)

        let combined = TokenUsageRecord.combine([claudeMsg, subagent])
        XCTAssertEqual(combined.inputNonCached, 200)
        XCTAssertEqual(combined.cachedInput, 1300)
        XCTAssertEqual(combined.cacheCreationInput, 75)
        XCTAssertEqual(combined.outputVisible, 150)
        // One contributor missing reasoning keeps combined completeness strictly partial.
        XCTAssertEqual(combined.reasoningOutput, 15)
        XCTAssertEqual(combined.completeness, .partial)

        let agOnly = TokenUsageRecord.combine([
            TokenUsageRecord(inputNonCached: 300, cachedInput: 900, outputVisible: 80)
        ])
        XCTAssertNil(agOnly.cacheCreationInput)
        XCTAssertNil(agOnly.reasoningOutput)
        XCTAssertEqual(agOnly.completeness, .partial)

        let codexComplete1 = TokenUsageRecord(
            inputNonCached: 100,
            cachedInput: 400,
            cacheCreationInput: nil,
            outputVisible: 50,
            reasoningOutput: 20,
            completeness: .complete
        )
        let codexComplete2 = TokenUsageRecord(
            inputNonCached: 200,
            cachedInput: 300,
            cacheCreationInput: nil,
            outputVisible: 80,
            reasoningOutput: 10,
            completeness: .complete
        )
        let combinedComplete = TokenUsageRecord.combine([codexComplete1, codexComplete2])
        XCTAssertEqual(combinedComplete.completeness, .complete)
        XCTAssertNil(combinedComplete.cacheCreationInput)
        XCTAssertEqual(combinedComplete.knownTotalTokens, 1160)

        let mixedProviders = TokenUsageRecord.combine([codexComplete1, subagent])
        XCTAssertEqual(mixedProviders.completeness, .partial)
    }

    func testAdaptersExtractStage1CorrelationWithoutLeakingPromptProse() {
        let claude = ClaudeCodeAdapter()
        let claudeEnv = claude.normalizeHookPayload([
            "session_id": "cl-root",
            "hook_event_name": "PreToolUse",
            "prompt_id": "prompt-1",
            "request_ref": "req-9",
            "tool_use_id": "tu-1",
            "tool_name": "Bash",
            "permission_mode": "acceptEdits",
            "sandboxed": false,
            "is_sidechain": true,
            "parent_session_id": "cl-parent",
            "model": "claude-sonnet-4-6",
            "effort": "high",
            "tool_input": ["command": "git status"]
        ], hookEventHint: nil)
        XCTAssertEqual(claudeEnv?.turnID, "prompt-1")
        XCTAssertEqual(claudeEnv?.invocationID, "req-9")
        XCTAssertEqual(claudeEnv?.parentSessionID, "cl-parent")
        XCTAssertEqual(claudeEnv?.surface, .subagent)
        XCTAssertEqual(claudeEnv?.isSubagent, true)
        XCTAssertEqual(claudeEnv?.approvalMode, "acceptEdits")
        XCTAssertEqual(claudeEnv?.sandboxPolicy, "unsandboxed")
        XCTAssertEqual(claudeEnv?.model?.effort, "high")

        let codex = CodexAdapter()
        var ctx = CodexAdapter.SessionLogContext(sessionID: "fallback")
        let meta = #"{"timestamp":"2026-12-11T09:00:00Z","type":"session_meta","payload":{"id":"cx-fork","forked_from_id":"cx-base","originator":"Codex Desktop","sandbox_policy":"workspace-write","approval_mode":"on-request"}}"#
        if case .envelope(let metaEnv) = codex.parseSessionLogLineWithOutcome(meta, context: &ctx) {
            XCTAssertEqual(metaEnv.sessionID, "cx-fork")
            XCTAssertEqual(metaEnv.forkedFromSessionID, "cx-base")
            XCTAssertNil(metaEnv.parentSessionID)
            XCTAssertNotEqual(metaEnv.isSubagent, true)
            XCTAssertEqual(metaEnv.surface, .desktop)
            XCTAssertEqual(metaEnv.sandboxPolicy, "workspace-write")
            XCTAssertEqual(metaEnv.approvalMode, "on-request")
        } else {
            XCTFail("Expected Codex session_meta envelope")
        }

        // Real Codex Desktop host bridging a VS Code session (`source: "vscode"`, `originator: "Codex Desktop"`)
        var vscodeCtx = CodexAdapter.SessionLogContext(sessionID: "fallback")
        let vscodeMeta = #"{"timestamp":"2026-12-11T09:00:00Z","type":"session_meta","payload":{"id":"cx-vsc","originator":"Codex Desktop","source":"vscode"}}"#
        if case .envelope(let env) = codex.parseSessionLogLineWithOutcome(vscodeMeta, context: &vscodeCtx) {
            XCTAssertEqual(env.surface, .vscode)
        } else {
            XCTFail("Expected VS Code Codex surface")
        }

        // Thread-spawn fallback inside nested `source.subagent.thread_spawn.parent_thread_id`
        var spawnCtx = CodexAdapter.SessionLogContext(sessionID: "fallback")
        let spawnMeta = #"{"timestamp":"2026-12-11T09:01:00Z","type":"session_meta","payload":{"id":"cx-spawn","originator":"codex_cli_rs","source":{"subagent":{"thread_spawn":{"parent_thread_id":"cx-root-parent"}}}}}"#
        if case .envelope(let env) = codex.parseSessionLogLineWithOutcome(spawnMeta, context: &spawnCtx) {
            XCTAssertEqual(env.surface, .subagent)
            XCTAssertEqual(env.parentSessionID, "cx-root-parent")
            XCTAssertEqual(env.isSubagent, true)
        } else {
            XCTFail("Expected nested thread_spawn parent")
        }

        // Hook payload surface prioritizes `source` ("vscode") over `originator` ("Codex Desktop")
        let codexHookVscode = codex.normalizeHookPayload([
            "hook_event_name": "SessionStart",
            "session_id": "cx-hook-vsc",
            "originator": "Codex Desktop",
            "source": "vscode"
        ], hookEventHint: nil)
        XCTAssertEqual(codexHookVscode?.surface, .vscode)

        let ag = AntigravityAdapter()
        let agEnv = ag.normalizeHookPayload([
            "conversationId": "ag-child",
            "parentConversationId": "ag-root",
            "hookEventName": "PreInvocation",
            "invocationNum": 3,
            "modelName": "gemini-4-hydrogen-high",
            "lastUserInput": "SECRET USER PROMPT MUST NOT LEAK"
        ], hookEventHint: nil)
        XCTAssertEqual(agEnv?.invocationID, "step-3")
        XCTAssertEqual(agEnv?.parentSessionID, "ag-root")
        XCTAssertEqual(agEnv?.surface, .subagent)
        XCTAssertEqual(agEnv?.summary, "Turn #3")
        XCTAssertFalse(agEnv?.summary.contains("SECRET") ?? true)
    }

    func testEventStoreRecordsPreDeduplicationSourceHealthAndRecursiveSubagentCounts() async {
        let store = EventStore()
        let t0 = Date()

        // Dual delivery of the exact same call_id from hook first, then session log.
        let hookCall = HookEnvelope(
            receivedAt: t0,
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "cx-main",
            toolCallID: "call-1",
            toolName: "Bash",
            category: .shell,
            summary: "swift build",
            surface: .cli,
            source: .harnessHook
        )
        let dupLogCall = HookEnvelope(
            receivedAt: t0.addingTimeInterval(0.5),
            agent: .codex,
            hookEvent: "function_call",
            phase: .toolStart,
            sessionID: "cx-main",
            toolCallID: "call-1",
            toolName: "shell",
            category: .shell,
            summary: "swift build",
            source: .sessionLog
        )
        // Subagent + grandchild subagent under cx-main; plus a forked session (which must NOT roll up).
        let childSub = HookEnvelope(
            receivedAt: t0.addingTimeInterval(1.0),
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "cx-sub-1",
            toolCallID: "call-sub-1",
            toolName: "Bash",
            category: .shell,
            summary: "swift test",
            parentSessionID: "cx-main",
            surface: .subagent,
            isSubagent: true,
            source: .sessionLog
        )
        let grandChildSub = HookEnvelope(
            receivedAt: t0.addingTimeInterval(2.0),
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "cx-sub-2",
            toolCallID: "call-sub-2",
            toolName: "read_file",
            category: .file,
            summary: "Package.swift",
            parentSessionID: "cx-sub-1",
            surface: .subagent,
            isSubagent: true,
            source: .sessionLog
        )
        let forked = HookEnvelope(
            receivedAt: t0.addingTimeInterval(3.0),
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "cx-fork-1",
            toolCallID: "call-fork-1",
            toolName: "Bash",
            category: .shell,
            summary: "git status",
            forkedFromSessionID: "cx-main",
            surface: .cli,
            source: .sessionLog
        )

        await store.ingestBatch([hookCall, dupLogCall, childSub, grandChildSub, forked], now: t0.addingTimeInterval(3.5))
        let snap = await store.snapshot(now: t0.addingTimeInterval(4.0))

        // Deduplication kept call count exact (1 main + 2 subagents + 1 fork = 4).
        XCTAssertEqual(snap.totalCallsToday, 4)

        // Pre-dedup health must mark BOTH .harnessHook and .sessionLog active for cx-main!
        let mainSources = snap.sourceStatusesBySession[.codex]?["cx-main"]
        XCTAssertEqual(mainSources?[.harnessHook], .active)
        XCTAssertEqual(mainSources?[.sessionLog], .active)
        XCTAssertEqual(mainSources?[.processObservation], .notYetSeen)

        let sessions = snap.sessionsByAgent[.codex] ?? []
        let mainRec = try! XCTUnwrap(sessions.first(where: { $0.sessionID == "cx-main" }))
        XCTAssertEqual(mainRec.directCallCount, 1)
        // Descendant rollup counts cx-sub-1 + cx-sub-2 (=2) while excluding cx-fork-1!
        XCTAssertEqual(mainRec.descendantCallCount, 2)
    }

    func testEventStoreSessionRecordsAreBoundedInMemory() async {
        let store = EventStore()
        let t0 = Date()
        for idx in 0..<700 {
            let env = HookEnvelope(
                receivedAt: t0.addingTimeInterval(Double(idx)),
                agent: .codex,
                hookEvent: "SessionEnd",
                phase: .sessionEnd,
                sessionID: "sess-\(idx)",
                source: .sessionLog
            )
            await store.ingest(env, now: t0.addingTimeInterval(Double(idx)))
        }
        let snap = await store.snapshot(now: t0.addingTimeInterval(800))
        let count = snap.sessionsByAgent[.codex]?.count ?? 0
        XCTAssertEqual(count, 512)
        XCTAssertTrue(snap.sessionsByAgent[.codex]?.contains(where: { $0.sessionID == "sess-699" }) ?? false)
        XCTAssertFalse(snap.sessionsByAgent[.codex]?.contains(where: { $0.sessionID == "sess-0" }) ?? true)
    }

    func testSessionEvictionNeverDropsLiveInFlightOrActiveParentSessions() async {
        let store = EventStore()
        let t0 = Date()

        // Start a parent + running child subagent at t0
        await store.ingest(HookEnvelope(
            receivedAt: t0,
            agent: .codex,
            hookEvent: "SessionStart",
            phase: .sessionStart,
            sessionID: "live-parent",
            source: .sessionLog
        ), now: t0)
        await store.ingest(HookEnvelope(
            receivedAt: t0.addingTimeInterval(1),
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "live-child",
            toolCallID: "live-c1",
            toolName: "Bash",
            category: .shell,
            summary: "swift test",
            parentSessionID: "live-parent",
            isSubagent: true,
            source: .harnessHook
        ), now: t0.addingTimeInterval(1))

        // Flood 550 newer ended sessions so live-parent & live-child are the oldest by lastActivityAt
        for idx in 0..<550 {
            let ts = t0.addingTimeInterval(Double(idx + 10))
            await store.ingest(HookEnvelope(
                receivedAt: ts,
                agent: .codex,
                hookEvent: "SessionEnd",
                phase: .sessionEnd,
                sessionID: "ended-\(idx)",
                source: .sessionLog
            ), now: ts)
        }

        let snap = await store.snapshot(now: t0.addingTimeInterval(600))
        let ids = Set((snap.sessionsByAgent[.codex] ?? []).map(\.sessionID))
        XCTAssertEqual(ids.count, 512)
        XCTAssertTrue(ids.contains("live-parent"), "Active parent session must not be evicted")
        XCTAssertTrue(ids.contains("live-child"), "In-flight child subagent session must not be evicted")
    }
}
