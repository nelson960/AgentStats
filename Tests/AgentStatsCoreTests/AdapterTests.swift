import XCTest
@testable import AgentStatsCore

final class AdapterTests: XCTestCase {
    func testPassiveModelMetadataUsesOnlyObservedTranscriptRecords() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: home) }
        let claude = home.appendingPathComponent(".claude/projects/project/thread.jsonl")
        let antigravity = home.appendingPathComponent(".gemini/antigravity/brain/session/.system_generated/logs/transcript.jsonl")
        for (file, json) in [
            (claude, """
                {"type":"assistant","sessionId":"claude-thread","message":{"model":"custom-model","content":"Do not collect this"}}
                {"type":"user","message":{"model":"ignore-this"}}
                """),
            (antigravity, """
                {"type":"PLANNER_RESPONSE","model":"gemini-example","response":"Do not collect this"}
                {"type":"OTHER","model":"ignore-this"}
                """)
        ] {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data(json.utf8).write(to: file)
        }
        // Resuming an old conversation changes transcript mtime, but may leave its directory old.
        let conversation = antigravity.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let brain = conversation.deletingLastPathComponent()
        try FileManager.default.setAttributes([.modificationDate: Date().addingTimeInterval(-30 * 86_400)], ofItemAtPath: conversation.path)
        for index in 0..<25 {
            try FileManager.default.createDirectory(at: brain.appendingPathComponent("newer-\(index)"), withIntermediateDirectories: true)
        }
        let claudeModel = try XCTUnwrap(ModelTranscriptReader.latest(in: home, for: .claudeCode))
        let antigravityModel = try XCTUnwrap(ModelTranscriptReader.latest(in: home, for: .antigravity))
        XCTAssertEqual(claudeModel.sessionID, "claude-thread")
        XCTAssertEqual(antigravityModel.sessionID, "session")
        XCTAssertEqual(claudeModel.model?.name, "custom-model")
        XCTAssertEqual(antigravityModel.model?.name, "gemini-example")
        for envelope in [claudeModel, antigravityModel] {
            XCTAssertEqual(envelope.phase, .modelUpdate)
            XCTAssertEqual(envelope.source, .sessionLog)
            XCTAssertTrue(envelope.summary.isEmpty)
            XCTAssertNil(envelope.argumentsSummary)
        }
    }

    func testClaudeModelSwitchIsMetadata() throws {
        let event = try XCTUnwrap(ClaudeCodeAdapter().normalizeHookPayload(
            ["session_id": "session", "hook_event_name": "PostModelSwitch", "to_model": "new-model"],
            hookEventHint: nil,
            receivedAt: Date()
        ))
        XCTAssertEqual(event.phase, .modelUpdate)
        XCTAssertEqual(event.model?.name, "new-model")
    }

    func testOutOfRangeProcessIdentifiersDoNotCrashHookNormalization() throws {
        for agent in [AgentKind.claudeCode, .codex, .antigravity] {
            for pid in [Double(Int32.max) + 1, 1e50] {
                let payload = try JSONSerialization.data(withJSONObject: ["tool_name": "Bash", "pid": pid])
                let envelope = try XCTUnwrap(EventNormalizer.normalize(agent: agent, hookEventHint: "PreToolUse", jsonData: payload))
                XCTAssertNil(envelope.processID)
            }
        }
    }

    private func loadFixture(_ name: String) throws -> Data {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "Fixtures"))
        return try Data(contentsOf: url)
    }

    func testClaudeCodeFixtureAndFailure() throws {
        let data = try loadFixture("claude_pre_bash")
        let env = try XCTUnwrap(EventNormalizer.normalize(agent: .claudeCode, hookEventHint: nil, jsonData: data))
        XCTAssertEqual(env.agent, .claudeCode)
        XCTAssertEqual(env.phase, .toolStart)
        XCTAssertEqual(env.toolCallID, "toolu_01ABC")
        XCTAssertEqual(env.category, .shell)
        XCTAssertEqual(env.activeTitle, "Building Swift application")
        XCTAssertEqual(env.summary, "swift build -c release")

        let failJSON: [String: Any] = [
            "session_id": "sess-claude-001",
            "hook_event_name": "PostToolUseFailure",
            "tool_use_id": "toolu_01ABC",
            "tool_name": "Bash",
            "error": "Command failed with exit code 1",
            "is_interrupt": true
        ]
        let failEnv = try XCTUnwrap(EventNormalizer.normalize(agent: .claudeCode, hookEventHint: nil, json: failJSON))
        XCTAssertEqual(failEnv.phase, .toolFail)
        XCTAssertTrue(failEnv.isInterrupt)
        XCTAssertEqual(failEnv.errorMessage, "Command failed with exit code 1")

        // UserPromptSubmit excludes raw prompt text
        let promptJSON: [String: Any] = [
            "session_id": "sess-claude-001",
            "cwd": "/Users/developer/Projects/agentstats",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "DO NOT STORE THIS SECRET PROMPT"
        ]
        let promptEnv = try XCTUnwrap(EventNormalizer.normalize(agent: .claudeCode, hookEventHint: nil, json: promptJSON))
        XCTAssertEqual(promptEnv.phase, .invocationStart)
        XCTAssertFalse(promptEnv.summary.contains("SECRET PROMPT"))

        // Notification permission_prompt transitions to waitingForPermission
        let notifJSON: [String: Any] = [
            "session_id": "sess-claude-001",
            "hook_event_name": "Notification",
            "notification_type": "permission_prompt",
            "message": "Allow Bash?"
        ]
        let notifEnv = try XCTUnwrap(EventNormalizer.normalize(agent: .claudeCode, hookEventHint: nil, json: notifJSON))
        XCTAssertEqual(notifEnv.phase, .waitingForPermission)
    }

    func testCodexRolloutLogSchemas() throws {
        let codex = CodexAdapter()
        var ctx = CodexAdapter.SessionLogContext(sessionID: "fallback-id")

        let metaLine = #"{"timestamp":"2026-12-02T05:00:00Z","type":"session_meta","payload":{"id":"codex-sess-99","cwd":"/Users/developer/Projects/agentstats"}}"#
        if case .envelope(let metaEnv) = codex.parseSessionLogLineWithOutcome(metaLine, context: &ctx) {
            XCTAssertEqual(metaEnv.phase, .sessionStart)
            XCTAssertEqual(metaEnv.sessionID, "codex-sess-99")
            XCTAssertEqual(metaEnv.workingDirectory, "/Users/developer/Projects/agentstats")
        } else {
            XCTFail("Expected session_meta envelope")
        }

        let fnCall = #"{"timestamp":"2026-12-02T05:00:01Z","type":"response_item","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"git status\"}","call_id":"call_fn_1"}}"#
        if case .envelope(let fnEnv) = codex.parseSessionLogLineWithOutcome(fnCall, context: &ctx) {
            XCTAssertEqual(fnEnv.phase, .toolStart)
            XCTAssertEqual(fnEnv.sessionID, "codex-sess-99")
            XCTAssertEqual(fnEnv.category, .shell)
            XCTAssertEqual(fnEnv.summary, "git status")
        } else {
            XCTFail("Expected function_call envelope")
        }

        let fnOut = #"{"timestamp":"2026-12-02T05:00:02Z","type":"response_item","payload":{"type":"function_call_output","call_id":"call_fn_1","output":"{\"metadata\":{\"exit_code\":2}}"}}"#
        if case .envelope(let outEnv) = codex.parseSessionLogLineWithOutcome(fnOut, context: &ctx) {
            XCTAssertEqual(outEnv.phase, .toolFail)
            XCTAssertEqual(outEnv.exitCode, 2)
        } else {
            XCTFail("Expected function_call_output envelope")
        }

        let localShell = #"{"timestamp":"2026-12-02T05:00:03Z","type":"response_item","payload":{"type":"local_shell_call","call_id":"sh_1","status":"completed","action":{"command":["swift","test"]}}}"#
        if case .envelope(let shEnv) = codex.parseSessionLogLineWithOutcome(localShell, context: &ctx) {
            XCTAssertEqual(shEnv.category, .shell)
            XCTAssertEqual(shEnv.summary, "swift test")
            XCTAssertEqual(shEnv.phase, .toolComplete)
        } else {
            XCTFail("Expected local_shell_call envelope")
        }

        let customPatch = #"{"timestamp":"2026-12-02T05:00:04Z","type":"response_item","payload":{"type":"custom_tool_call","name":"apply_patch","call_id":"patch_1","input":"*** Begin Patch\n*** Update File: /Users/developer/Projects/agentstats/Sources/App.swift\n*** End Patch"}}"#
        if case .envelope(let patchEnv) = codex.parseSessionLogLineWithOutcome(customPatch, context: &ctx) {
            XCTAssertEqual(patchEnv.category, .file)
            XCTAssertEqual(patchEnv.summary, "Sources/App.swift")
        } else {
            XCTFail("Expected custom_tool_call envelope")
        }

        let customPatchOut = #"{"timestamp":"2026-12-02T05:00:05Z","type":"response_item","payload":{"type":"custom_tool_call_output","call_id":"patch_1","output":"Success"}}"#
        if case .envelope(let patchOutEnv) = codex.parseSessionLogLineWithOutcome(customPatchOut, context: &ctx) {
            XCTAssertEqual(patchOutEnv.category, .file)
            XCTAssertEqual(patchOutEnv.summary, "Sources/App.swift")
        } else {
            XCTFail("Expected custom_tool_call_output envelope")
        }

        if case .parseError = codex.parseSessionLogLineWithOutcome("{bad json", context: &ctx) {
            // Expected
        } else {
            XCTFail("Expected parseError")
        }
    }

    func testCodexFixtureAndSessionLogHostedSearch() throws {
        let data = try loadFixture("codex_pre_patch")
        let env = try XCTUnwrap(EventNormalizer.normalize(agent: .codex, hookEventHint: nil, jsonData: data))
        XCTAssertEqual(env.agent, .codex)
        XCTAssertEqual(env.phase, .toolStart)
        XCTAssertEqual(env.category, .file)
        XCTAssertEqual(env.activeTitle, "Applying file patch")
        XCTAssertEqual(env.summary, "Sources/EventCollector.swift")

        let logLine = #"{"timestamp":"2026-12-02T04:00:00Z","type":"response_item","payload":{"type":"web_search_call","id":"ws_1","status":"completed","action":{"query":"SwiftUI MenuBarExtra window"}}}"#
        let codex = CodexAdapter()
        let logEnv = try XCTUnwrap(codex.parseSessionLogLine(logLine, sessionIDHint: "rollout-1"))
        XCTAssertEqual(logEnv.source, .sessionLog)
        XCTAssertEqual(logEnv.category, .web)
        XCTAssertEqual(logEnv.summary, "SwiftUI MenuBarExtra window")
        XCTAssertEqual(logEnv.phase, .toolComplete)
    }

    func testCodexActivityDetailsSurviveASparseStartAndOpaqueExecRemainsOpaque() async throws {
        let adapter = CodexAdapter()
        let patch = "*** Begin Patch\n*** Update File: Sources/App.swift\n*** End Patch"
        let start = try XCTUnwrap(adapter.normalizeHookPayload([
            "tool_name": "apply_patch", "tool_use_id": "patch-1", "session_id": "test"
        ], hookEventHint: "PreToolUse"))
        let finish = try XCTUnwrap(adapter.normalizeHookPayload([
            "tool_name": "apply_patch", "tool_use_id": "patch-1", "session_id": "test", "tool_input": patch
        ], hookEventHint: "PostToolUse"))

        let store = EventStore()
        let result = await store.ingestBatch([start, finish])
        XCTAssertEqual(result.count, 2)
        XCTAssertEqual(result.last?.id, start.id)
        XCTAssertEqual(result.last?.status, .completed)
        XCTAssertEqual(result.last?.fileOperations?.map(\.path), ["Sources/App.swift"])
        XCTAssertEqual(result.last?.summary, "Sources/App.swift")

        let direct = #"{"type":"codex.tool_call","tool":"exec_command","call_id":"shell-1","arguments":"{\"cmd\":\"git status\"}"}"#
        XCTAssertEqual(adapter.parseSessionLogLine(direct, sessionIDHint: "test")?.formattedCommand?.rawRedactedCommand, "git status")
        let exec = #"{"type":"response_item","payload":{"type":"custom_tool_call","name":"exec","call_id":"exec-1","input":"await tools.exec_command({cmd: 'git status'})"}}"#
        let opaque = try XCTUnwrap(adapter.parseSessionLogLine(exec, sessionIDHint: "test"))
        XCTAssertEqual(opaque.category, .other)
        XCTAssertEqual(opaque.summary, "exec")
        XCTAssertNil(opaque.formattedCommand)
        XCTAssertNil(opaque.fileOperations)
    }

    func testAntigravityFixture() throws {
        let data = try loadFixture("antigravity_pre_web")
        let env = try XCTUnwrap(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, jsonData: data))
        XCTAssertEqual(env.agent, .antigravity)
        XCTAssertEqual(env.phase, .toolStart)
        XCTAssertEqual(env.toolCallID, "agy_call_7")
        XCTAssertEqual(env.category, .web)
        XCTAssertEqual(env.activeTitle, "Searching the web")
        XCTAssertEqual(env.summary, "SwiftUI MenuBarExtra documentation")

        let preInvJSON: [String: Any] = [
            "conversationId": "conv-1",
            "cwd": "/Users/developer/Projects/agentstats",
            "hookEventName": "PreInvocation",
            "invocationNum": 4,
            "modelName": "gemini-pro",
            "lastUserInput": "SECRET PROMPT TEXT THAT MUST NOT BE LOGGED"
        ]
        let invEnv = try XCTUnwrap(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, json: preInvJSON))
        XCTAssertEqual(invEnv.phase, .invocationStart)
        XCTAssertEqual(invEnv.summary, "Turn #4")
        XCTAssertEqual(invEnv.argumentsSummary, "gemini-pro")
        XCTAssertFalse(invEnv.summary.contains("SECRET PROMPT"))

        // Stringified JSON toolCall.args should still extract file path
        let stringifiedArgsJSON: [String: Any] = [
            "conversationId": "conv-1",
            "cwd": "/Users/developer/Projects/agentstats",
            "hookEventName": "PreToolUse",
            "toolCall": [
                "id": "call-str-1",
                "name": "read_file",
                "args": "{\"Path\":\"/Users/developer/Projects/agentstats/Sources/App.swift\"}"
            ]
        ]
        let strEnv = try XCTUnwrap(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, json: stringifiedArgsJSON))
        XCTAssertEqual(strEnv.category, .file)
        XCTAssertEqual(strEnv.summary, "Sources/App.swift")
    }

    func testAntigravityCommandResultExitStatusAndPrivacy() throws {
        var payload: [String: Any] = [
            "hookEventName": "PostToolUse",
            "conversationId": "test",
            "toolCall": ["id": "command", "name": "run_command", "args": [
                "CommandLine": "osascript -e 'tell application \"System Events\" to count processes'"
            ]],
            "error": "",
            "result": "Created At: 2026-12-20T04:56:35+05:30\nCompleted At: 2026-12-20T04:56:38+05:30\nCommand exited with code 1.\n\nCommand output:\nPRIVATE_OUTPUT_MARKER"
        ]
        let failed = try XCTUnwrap(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, json: payload))
        XCTAssertEqual(failed.phase, .toolFail)
        XCTAssertEqual(failed.exitCode, 1)
        XCTAssertEqual(failed.category, .computerUse)
        let encoded = try JSONEncoder().encode(failed)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("PRIVATE_OUTPUT_MARKER"))

        payload["result"] = "Command exited with code 0.\n\nCommand output:\nCommand exited with code 9."
        let completed = try XCTUnwrap(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, json: payload))
        XCTAssertEqual(completed.phase, .toolComplete)
        XCTAssertEqual(completed.exitCode, 0)

        payload["result"] = "Command output:\nCommand exited with code 9."
        let unreported = try XCTUnwrap(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, json: payload))
        XCTAssertNil(unreported.exitCode)
        XCTAssertEqual(unreported.phase, .toolComplete)

        payload["exit_code"] = 7
        XCTAssertEqual(EventNormalizer.normalize(agent: .antigravity, hookEventHint: nil, json: payload)?.exitCode, 7)
    }
}
