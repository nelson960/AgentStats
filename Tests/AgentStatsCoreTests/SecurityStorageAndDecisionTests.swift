import XCTest
@testable import AgentStatsCore

final class SecurityStorageAndDecisionTests: XCTestCase {
    func testSecureStorageEnforcesUserOnlyPermissions() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-sec-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let dir = SecureStorage.spoolDirectory(root: tmpRoot)
        try SecureStorage.ensureUserOnlyDirectory(dir)
        let dirAttrs = try FileManager.default.attributesOfItem(atPath: dir.path)
        XCTAssertEqual((dirAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o700)

        let fileURL = SecureStorage.guardConfigURL(root: tmpRoot)
        try SecureStorage.writeUserOnlyFile(Data("{\"version\":1}".utf8), to: fileURL)
        let fileAttrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        XCTAssertEqual((fileAttrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testHarnessDecisionEncoderNeverAutoApprovesInPassThrough() {
        for agent in [AgentKind.claudeCode, .codex] {
            let resp = HarnessDecisionEncoder.encode(action: .passThrough, agent: agent, hookEvent: "PreToolUse")
            XCTAssertEqual(resp.exitCode, 0)
            XCTAssertEqual(resp.stdout?.trimmingCharacters(in: .whitespacesAndNewlines), "{}")
            XCTAssertFalse((resp.stdout ?? "").contains("allow"))
        }
        let antigravityPassThrough = HarnessDecisionEncoder.encode(action: .passThrough, agent: .antigravity, hookEvent: "PreToolUse")
        XCTAssertEqual(antigravityPassThrough, HarnessEncodedResponse(stdout: "{\"decision\":\"allow\"}\n"))
        let antigravityPostTool = HarnessDecisionEncoder.encode(action: .passThrough, agent: .antigravity, hookEvent: "PostToolUse")
        XCTAssertEqual(antigravityPostTool, HarnessEncodedResponse(stdout: "{}\n"))

        let claudeDeny = HarnessDecisionEncoder.encode(
            action: .deny(reason: "Sensitive file ~/.ssh/id_ed25519", ruleID: "ssh-creds"),
            agent: .claudeCode,
            hookEvent: "PreToolUse"
        )
        XCTAssertEqual(claudeDeny.exitCode, 0)
        XCTAssertTrue((claudeDeny.stdout ?? "").contains("\"permissionDecision\":\"deny\""))

        let codexDeny = HarnessDecisionEncoder.encode(
            action: .deny(reason: "Blocked rm -rf", ruleID: "destructive-cmd"),
            agent: .codex,
            hookEvent: "PreToolUse"
        )
        XCTAssertEqual(codexDeny.exitCode, 2)
        XCTAssertTrue((codexDeny.stdout ?? "").contains("\"decision\":\"block\""))
        XCTAssertTrue((codexDeny.stderr ?? "").contains("destructive-cmd"))

        let agyDeny = HarnessDecisionEncoder.encode(
            action: .deny(reason: "Blocked outside workspace", ruleID: "workspace-escape"),
            agent: .antigravity,
            hookEvent: "PreToolUse"
        )
        XCTAssertEqual(agyDeny.exitCode, 0)
        XCTAssertTrue((agyDeny.stdout ?? "").contains("\"decision\":\"deny\""))
    }

    func testBlockedHookRedactsPersistedError() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        _ = try GuardPolicyStore(rootDirectory: root).save(policy)
        let secret = "fixture-audit-secret"
        let payload = try JSONSerialization.data(withJSONObject: [
            "tool_name": "Bash", "session_id": "fixture",
            "tool_input": ["command": "sudo printf TOKEN=\(secret)"]
        ])
        let outcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode, hookEventHint: "PreToolUse", rawStdinData: payload,
            guardRootDirectory: root, requireLiveApp: false
        )
        guard case .deny = outcome.responseAction else { return XCTFail("Expected a denial") }
        let envelope = try XCTUnwrap(outcome.annotatedEnvelope)
        let errorMessage = try XCTUnwrap(envelope.errorMessage)
        XCTAssertTrue(errorMessage.contains("[REDACTED]"))
        XCTAssertFalse(errorMessage.contains(secret))
    }

    func testDisabledCachedHooksRecordNothingAndRespectNativeApproval() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = GuardPolicyStore(rootDirectory: root)
        try store.update { $0.blockedSessions = ["test"] }
        let lease = try AppLivenessLease.acquire(rootDirectory: root)
        defer { lease.release() }
        try store.setHooksDisabled(true, for: .antigravity)
        let payload = Data(#"{"hookEventName":"PreToolUse","conversationId":"test","toolCall":{"id":"test","name":"read_file","args":{"file_path":"/tmp/fixture"}}}"#.utf8)
        let disabled = HookGuardEvaluator.evaluateHook(agent: .antigravity, hookEventHint: "PreToolUse",
            rawStdinData: payload, guardRootDirectory: root)
        XCTAssertEqual(disabled.responseAction, .passThrough)
        XCTAssertNil(disabled.annotatedEnvelope)
        XCTAssertFalse(disabled.shouldAppendToSpool)
        let response = HarnessDecisionEncoder.encode(action: disabled.responseAction, agent: .antigravity, hookEvent: "PreToolUse")
        XCTAssertEqual(response.stdout, "{\"decision\":\"allow\"}\n")

        try store.setHooksDisabled(false, for: .antigravity)
        let enabled = HookGuardEvaluator.evaluateHook(agent: .antigravity, hookEventHint: "PreToolUse",
            rawStdinData: payload, guardRootDirectory: root)
        XCTAssertEqual(enabled.annotatedEnvelope?.securityRuleID, "emergency-session-block")
        XCTAssertTrue(enabled.shouldAppendToSpool)
    }

    func testUnavailableExceptionLockLeavesOneTimeExceptionUnconsumed() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = ExceptionStore(rootDirectory: root)
        let target = root.appendingPathComponent("fixture.txt").path
        let record = try store.add(ScopedExceptionRecord(
            resourcePath: target, expiresAt: Date().addingTimeInterval(60), oneTimeUse: true
        ))
        let lock = store.exceptionsDirectory.appendingPathComponent(".exceptions.lock")
        try FileManager.default.removeItem(at: lock)
        try FileManager.default.createDirectory(at: lock, withIntermediateDirectories: false)

        XCTAssertNil(store.consumeMatchingException(
            agent: .claudeCode, sessionID: nil, operation: .read, candidateResources: [target]
        ))
        XCTAssertTrue(FileManager.default.fileExists(atPath: store.exceptionsDirectory
            .appendingPathComponent("\(record.id).json").path))
    }

    func testNestedAntigravityCommandUsesFullInputForPolicyEvaluation() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        _ = try GuardPolicyStore(rootDirectory: root).save(policy)
        let command = "printf '\(String(repeating: "x", count: 450))'; sudo id"
        let payload = try JSONSerialization.data(withJSONObject: [
            "hookEventName": "PreToolUse", "conversationId": "fixture",
            "toolCall": ["id": "sample", "name": "run_command", "args": ["CommandLine": command]]
        ])
        let result = HookGuardEvaluator.evaluateHook(
            agent: .antigravity, hookEventHint: "PreToolUse", rawStdinData: payload,
            guardRootDirectory: root, requireLiveApp: false
        )
        guard case .deny(_, let ruleID) = result.responseAction else { return XCTFail("Expected a denial") }
        XCTAssertEqual(ruleID, "privilege-escalation")
    }

    func testLegacyAntigravityDecisionAllowHookRequiresUpdateRepair() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-legacyhook-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let configDir = tmpRoot.appendingPathComponent(".gemini/config", isDirectory: true)
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        let forwarderPath = "/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
        let legacyJSON: [String: Any] = [
            "agentstats": [
                "PreInvocation": [["type": "command", "command": "\"\(forwarderPath)\" --agent antigravity --event PreInvocation", "timeout": 5]],
                "PostInvocation": [["type": "command", "command": "\"\(forwarderPath)\" --agent antigravity --event PostInvocation", "timeout": 5]],
                "PreToolUse": [
                    [
                        "matcher": "",
                        "hooks": [
                            ["type": "command", "command": "\"\(forwarderPath)\" --agent antigravity --event PreToolUse --decision-allow", "timeout": 5]
                        ]
                    ]
                ]
            ]
        ]
        let data = try JSONSerialization.data(withJSONObject: legacyJSON, options: [.prettyPrinted])
        try data.write(to: configDir.appendingPathComponent("hooks.json"))

        let installer = IntegrationInstaller(homeDirectory: tmpRoot, forwarderPath: forwarderPath)
        XCTAssertEqual(installer.status(for: .antigravity), .needsRepair("Update hooks"))

        try installer.install(for: .antigravity)
        XCTAssertEqual(installer.status(for: .antigravity), .installed)
    }
}
