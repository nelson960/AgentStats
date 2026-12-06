import XCTest
import Darwin
@testable import AgentStatsCore

final class StageDEnforcementAndControlTests: XCTestCase {
    private var tempRoot: URL!
    private var fakeHome: URL!

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("AgentStatsStageDTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        tempRoot = base
        fakeHome = base.appendingPathComponent("home", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeHome, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempRoot)
    }

    func testAtomicOneTimeExceptionConcurrencyAndScopeIsolation() throws {
        let store = ExceptionStore(rootDirectory: tempRoot)
        let targetResource = fakeHome.appendingPathComponent(".ssh/id_ed25519").path

        let oneTime = ScopedExceptionRecord(
            agent: .claudeCode,
            sessionID: "sess-1",
            operation: .read,
            resourcePath: targetResource,
            ruleID: "ssh-credentials",
            expiresAt: Date().addingTimeInterval(300),
            oneTimeUse: true
        )
        try store.add(oneTime)

        // Wrong session must NOT consume the one-time exception
        let wrongSession = store.consumeMatchingException(
            agent: .claudeCode,
            sessionID: "sess-OTHER",
            operation: .read,
            candidateResources: [targetResource],
            matchedRuleIDs: ["ssh-credentials"],
            homeDirectory: fakeHome
        )
        XCTAssertNil(wrongSession)

        // Wrong operation (.write instead of .read) must NOT consume
        let wrongOp = store.consumeMatchingException(
            agent: .claudeCode,
            sessionID: "sess-1",
            operation: .write,
            candidateResources: [targetResource],
            matchedRuleIDs: ["ssh-credentials"],
            homeDirectory: fakeHome
        )
        XCTAssertNil(wrongOp)

        // 8 concurrent threads race to consume the single one-time exception -> EXACTLY ONE succeeds
        let lock = NSLock()
        var consumedIDs: [String] = []
        DispatchQueue.concurrentPerform(iterations: 8) { _ in
            if let match = store.consumeMatchingException(
                agent: .claudeCode,
                sessionID: "sess-1",
                operation: .read,
                candidateResources: [targetResource],
                matchedRuleIDs: ["ssh-credentials"],
                homeDirectory: fakeHome
            ) {
                lock.lock()
                consumedIDs.append(match.exceptionID)
                lock.unlock()
            }
        }
        XCTAssertEqual(consumedIDs.count, 1)
        XCTAssertTrue(store.listActive().isEmpty)

        // Expired exceptions must prune cleanly
        let expired = ScopedExceptionRecord(
            agent: .codex,
            sessionID: "sess-2",
            operation: .read,
            resourcePath: targetResource,
            ruleID: "ssh-credentials",
            expiresAt: Date().addingTimeInterval(-10),
            oneTimeUse: false
        )
        try store.add(expired)
        XCTAssertTrue(store.listActive().isEmpty)
    }

    func testHookGuardEvaluatorFailClosedProtectVsMonitorAndBlockingAcrossHarnesses() throws {
        let sshKey = fakeHome.appendingPathComponent(".ssh/id_rsa").path
        let payloadJSON = """
        {
          "session_id": "s-guard",
          "tool_name": "Read",
          "tool_use_id": "tu-1",
          "cwd": "\(fakeHome.path)",
          "tool_input": { "file_path": "\(sshKey)" }
        }
        """.data(using: .utf8)!

        // 1. Acquire live app lock and confirm default Monitor mode never blocks
        let liveLease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        defer { liveLease.release() }

        let monitorOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: payloadJSON,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        XCTAssertEqual(monitorOutcome.responseAction, .passThrough)
        XCTAssertEqual(monitorOutcome.annotatedEnvelope?.securityBlocked, nil)

        // 2. Enable Protect mode -> blocks PreToolUse cleanly across Claude, Codex, Antigravity
        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        var policy = policyStore.load()
        policy.mode = .protect
        policy.protectionFailMode = .failClosed
        try policyStore.save(policy)

        let start = CFAbsoluteTimeGetCurrent()
        let claudeOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: payloadJSON,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        let elapsedMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
        XCTAssertLessThan(elapsedMs, 50.0)
        guard case .deny(_, let ruleID) = claudeOutcome.responseAction else {
            return XCTFail("Expected .deny in Protect mode")
        }
        XCTAssertEqual(ruleID, "ssh-credentials")
        XCTAssertEqual(claudeOutcome.annotatedEnvelope?.securityBlocked, true)
        XCTAssertEqual(claudeOutcome.annotatedEnvelope?.securityRuleID, "ssh-credentials")

        // Verify per-harness denial encodings
        let codexDeny = HarnessDecisionEncoder.encode(action: claudeOutcome.responseAction, agent: .codex, hookEvent: "PreToolUse")
        XCTAssertEqual(codexDeny.exitCode, 2)
        XCTAssertTrue(codexDeny.stdout?.contains("\"block\"") == true)

        let claudeDeny = HarnessDecisionEncoder.encode(action: claudeOutcome.responseAction, agent: .claudeCode, hookEvent: "PreToolUse")
        XCTAssertEqual(claudeDeny.exitCode, 0)
        XCTAssertTrue(claudeDeny.stdout?.contains("\"deny\"") == true)

        let agDeny = HarnessDecisionEncoder.encode(action: claudeOutcome.responseAction, agent: .antigravity, hookEvent: "before_tool_call")
        XCTAssertTrue(agDeny.stdout?.contains("\"deny\"") == true)

        // 3. Corrupt guard-config.json while guard-protect.enabled marker exists -> fails CLOSED
        try Data("corrupt{{{".utf8).write(to: SecureStorage.guardConfigURL(root: tempRoot))
        let corruptOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: payloadJSON,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        guard case .deny(_, let corruptRuleID) = corruptOutcome.responseAction else {
            return XCTFail("Expected fail-closed deny when protect marker present and config unreadable")
        }
        XCTAssertEqual(corruptRuleID, "guard-policy-corrupt")

        // 4. Switch protect marker to Monitor (remove protect marker) and restore corrupt config -> fails OPEN
        try? FileManager.default.removeItem(at: SecureStorage.guardProtectMarkerURL(root: tempRoot))
        let failOpenOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: payloadJSON,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        XCTAssertEqual(failOpenOutcome.responseAction, .passThrough)
    }

    func testProcessControlSafetyExclusionsStartTimeMismatchAndRealEmergencyStopOrdering() throws {
        // 1. Verify safety exclusions for PID 1, self PID, Antigravity UI Electron host, and shared MCP daemon
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let snapshot = AgentProcessSnapshot(
            agent: .antigravity,
            rootPIDs: [ownPID],
            rootProcesses: [
                ObservedProcess(pid: ownPID, parentPID: 1, name: "AgentStats"),
                ObservedProcess(
                    pid: 999991,
                    parentPID: 1,
                    name: "Electron",
                    executablePath: "/Applications/Antigravity.app/Contents/MacOS/Electron"
                )
            ],
            childProcesses: [
                ObservedProcess(
                    pid: 999992,
                    parentPID: 999991,
                    name: "uv",
                    executablePath: "/opt/homebrew/bin/uv",
                    commandLine: "uv tool run mcp-server --stdio",
                    isRuntimeHelper: true
                )
            ]
        )

        let workerPlan = ProcessControl.buildPlan(
            scope: .agentWorkers,
            agent: .antigravity,
            snapshots: [.antigravity: snapshot]
        )
        XCTAssertTrue(workerPlan.targets.isEmpty)
        XCTAssertGreaterThanOrEqual(workerPlan.excluded.count, 3)

        // 2. Spawn a real harmless subprocess `/bin/sleep 30` to test real Darwin verification & Emergency Stop!
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["30"]
        try process.run()
        let sleepPID = process.processIdentifier

        defer {
            if process.isRunning { process.terminate() }
        }

        // Read actual start time via proc_pidinfo
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        XCTAssertEqual(proc_pidinfo(sleepPID, PROC_PIDTBSDINFO, 0, &bsd, bsdSize), bsdSize)

        // Wrong start time MUST fail verification cleanly (protects against PID recycling)
        let mismatchedTarget = ProcessStopTarget(
            agent: .codex,
            pid: sleepPID,
            parentPID: ownPID,
            name: "sleep",
            executablePath: "/bin/sleep",
            startTimeSeconds: UInt64(bsd.pbi_start_tvsec) + 123,
            startTimeMicroseconds: UInt64(bsd.pbi_start_tvusec),
            userID: bsd.pbi_uid,
            isRoot: false,
            isRuntimeHelper: false
        )
        let verifyMismatch = ProcessControl.verifyTargetIdentity(mismatchedTarget)
        guard case .failure(.startTimeMismatch) = verifyMismatch else {
            return XCTFail("Expected .startTimeMismatch, got \(verifyMismatch)")
        }
        XCTAssertTrue(process.isRunning)

        // Valid Emergency Stop plan blocks new tools in GuardPolicyStore BEFORE terminating `/bin/sleep`
        let validObserved = ObservedProcess(
            pid: sleepPID,
            parentPID: ownPID,
            name: "sleep",
            executablePath: "/bin/sleep",
            startTimeSeconds: UInt64(bsd.pbi_start_tvsec),
            startTimeMicroseconds: UInt64(bsd.pbi_start_tvusec),
            userID: bsd.pbi_uid
        )
        let stopPlan = ProcessControl.buildPlan(
            scope: .emergencyStopAgent,
            agent: .codex,
            snapshots: [
                .codex: AgentProcessSnapshot(
                    agent: .codex,
                    rootPIDs: [sleepPID],
                    rootProcesses: [validObserved]
                )
            ]
        )
        XCTAssertTrue(stopPlan.blockNewToolsFirst)
        XCTAssertEqual(stopPlan.targets.map(\.pid), [sleepPID])

        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        let installer = try makeInstaller()
        try installer.install(for: .codex)
        let liveLease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        defer { liveLease.release() }
        let result = ProcessControl.executePlan(stopPlan, forceKill: false, graceTimeoutSeconds: 2.0,
                                                policyStore: policyStore, livenessLease: liveLease, installer: installer)
        process.waitUntilExit()

        XCTAssertTrue(result.emergencyPolicySaved)
        XCTAssertNil(result.blockCoverageMessage)
        XCTAssertEqual(result.terminatedPIDs, [sleepPID])
        XCTAssertTrue(result.isFullyStopped)
        XCTAssertFalse(process.isRunning)

        // Verify Emergency Stop persisted new-tool block for Codex in GuardPolicyStore
        let updatedPolicy = policyStore.load()
        XCTAssertFalse(updatedPolicy.blockNewTools)
        XCTAssertTrue(updatedPolicy.hasEmergencyBlock)
        XCTAssertTrue(updatedPolicy.isNewToolsBlocked(for: .codex))
        XCTAssertFalse(updatedPolicy.isNewToolsBlocked(for: .claudeCode))

        // Verify HookGuardEvaluator immediately blocks new Codex tools (even safe `ls`) while Emergency Stop active & app live
        let safeCodexHook = """
        {"session_id":"s-safe","tool_name":"Bash","cwd":"\(fakeHome.path)","tool_input":{"command":"ls -la"}}
        """.data(using: .utf8)!
        let blockedByEmergency = HookGuardEvaluator.evaluateHook(
            agent: .codex,
            hookEventHint: "PreToolUse",
            rawStdinData: safeCodexHook,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        guard case .deny(_, let emergencyRuleID) = blockedByEmergency.responseAction else {
            return XCTFail("Expected emergency stop to deny new Codex tool call")
        }
        XCTAssertEqual(emergencyRuleID, "emergency-block-new-tools")

        // Verify releasing the liveness lock immediately disarms Emergency Stop blocking
        liveLease.release()
        let quitEmergency = HookGuardEvaluator.evaluateHook(
            agent: .codex,
            hookEventHint: "PreToolUse",
            rawStdinData: safeCodexHook,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        XCTAssertEqual(quitEmergency.responseAction, .passThrough)
    }

    func testQuitSafetyBypassesProtectFailClosedAndEmergencyStopWhenAppNotLive() throws {
        let sshKey = fakeHome.appendingPathComponent(".ssh/id_rsa").path
        let payloadJSON = """
        {
          "session_id": "s-quit",
          "tool_name": "Read",
          "tool_use_id": "tu-quit",
          "cwd": "\(fakeHome.path)",
          "tool_input": { "file_path": "\(sshKey)" }
        }
        """.data(using: .utf8)!

        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        var policy = policyStore.load()
        policy.mode = .protect
        policy.protectionFailMode = .failClosed
        policy.blockNewTools = true
        try policyStore.save(policy)

        // Without AppLivenessLease (e.g. app quit, crashed, or SIGKILLed), Guard must NEVER block.
        XCTAssertFalse(AppLivenessLock.isAppLive(in: tempRoot))
        for (agent, event) in [(AgentKind.claudeCode, "PreToolUse"), (.codex, "PreToolUse"), (.antigravity, "before_tool_call")] {
            let outcome = HookGuardEvaluator.evaluateHook(
                agent: agent,
                hookEventHint: event,
                rawStdinData: payloadJSON,
                guardRootDirectory: tempRoot,
                homeDirectory: fakeHome
            )
            XCTAssertEqual(outcome.responseAction, .passThrough, "\(agent) must passThrough when app is not live")
        }

        // Corrupt guard-config.json & unreadable payload must ALSO fail open when app is not live
        try Data("corrupt{{{".utf8).write(to: SecureStorage.guardConfigURL(root: tempRoot))
        let corruptQuitOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: Data("bad json".utf8),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome
        )
        XCTAssertEqual(corruptQuitOutcome.responseAction, .passThrough)
    }

    func testHookLifecycleCoordinatorSuspendsOnQuitAndRestoresOnLaunch() throws {
        let claudeDir = fakeHome.appendingPathComponent(".claude", isDirectory: true)
        let codexDir = fakeHome.appendingPathComponent(".codex", isDirectory: true)
        let agDir = fakeHome.appendingPathComponent(".gemini/config", isDirectory: true)
        for dir in [claudeDir, codexDir, agDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }

        let suiteName = "AgentStatsQuitTest-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let prefs = ActivityPreferences(defaults: defaults)

        let installer = try makeInstaller()
        try installer.install(for: .claudeCode)
        try installer.install(for: .codex)
        try installer.install(for: .antigravity)

        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        var policy = policyStore.load()
        policy.mode = .protect
        policy.blockNewTools = true
        policy.blockedNewToolsAgents = [.codex]
        try policyStore.save(policy)

        let lease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        XCTAssertTrue(AppLivenessLock.isAppLive(in: tempRoot))

        // Quit: hooks removed across all agents, emergency stop cleared, liveness lock released, Protect preference kept
        try HookLifecycleCoordinator.suspendOnQuit(
            installer: installer,
            guardPolicyStore: policyStore,
            preferences: prefs,
            livenessLease: lease
        )

        XCTAssertFalse(AppLivenessLock.isAppLive(in: tempRoot))
        XCTAssertEqual(installer.status(for: .claudeCode), .notInstalled)
        XCTAssertEqual(installer.status(for: .codex), .notInstalled)
        XCTAssertEqual(installer.status(for: .antigravity), .notInstalled)
        let afterQuitPolicy = policyStore.load()
        XCTAssertEqual(afterQuitPolicy.mode, .protect)
        XCTAssertFalse(afterQuitPolicy.blockNewTools)
        XCTAssertTrue(afterQuitPolicy.blockedNewToolsAgents.isEmpty)

        // Relaunch: acquires live lock and restores previously active integrations cleanly
        try policyStore.setHooksDisabled(true, for: .codex)
        let restoredLease = try HookLifecycleCoordinator.acquireLaunchLease(guardPolicyStore: policyStore)
        defer { restoredLease.release() }
        try HookLifecycleCoordinator.restoreSuspendedHooks(installer: installer, guardPolicyStore: policyStore, preferences: prefs)

        XCTAssertTrue(AppLivenessLock.isAppLive(in: tempRoot))
        XCTAssertTrue(installer.status(for: .claudeCode).isInstalled)
        XCTAssertTrue(installer.status(for: .codex).isInstalled)
        XCTAssertFalse(policyStore.areHooksDisabled(for: .codex))
        XCTAssertTrue(installer.status(for: .antigravity).isInstalled)
        // Second restore does not re-enable hooks if user later uninstalled them
        try installer.uninstallAll()
        try HookLifecycleCoordinator.restoreSuspendedHooks(installer: installer, guardPolicyStore: policyStore, preferences: prefs)
        XCTAssertEqual(installer.status(for: .claudeCode), .notInstalled)
    }

    func testAppInstanceOwnershipOutlivesGuardLiveness() throws {
        let owner = try AppLivenessLease.acquireAppInstance(rootDirectory: tempRoot)
        let guardLease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        XCTAssertTrue(AppLivenessLock.isAppLive(in: tempRoot))
        XCTAssertThrowsError(try AppLivenessLease.acquireAppInstance(rootDirectory: tempRoot))
        guardLease.release()
        XCTAssertFalse(AppLivenessLock.isAppLive(in: tempRoot))
        XCTAssertThrowsError(try AppLivenessLease.acquireAppInstance(rootDirectory: tempRoot))
        owner.release()
        let nextOwner = try AppLivenessLease.acquireAppInstance(rootDirectory: tempRoot)
        defer { nextOwner.release() }
    }

    func testQuitContinuesAfterMalformedConfigsAndRestoresOnlyIntendedHooks() throws {
        let installer = try makeInstaller()
        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        let suiteName = "AgentStatsQuitTest-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let prefs = ActivityPreferences(defaults: defaults)
        let claude = try XCTUnwrap(installer.configURL(for: .claudeCode))
        let primary = try XCTUnwrap(installer.configURL(for: .antigravity))
        let legacy = fakeHome.appendingPathComponent(".gemini/antigravity/hooks.json")
        try FileManager.default.createDirectory(at: legacy.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(#"{"legacySetting":true}"#.utf8).write(to: legacy)
        try installer.install(for: .claudeCode)
        try installer.install(for: .codex)
        try installer.install(for: .antigravity)

        // Only the running app's prior observation proves the malformed Claude config was enabled.
        // The legacy Antigravity config remains readable and removable.
        let invalid = Data("{".utf8)
        try invalid.write(to: claude)
        try invalid.write(to: primary)
        let lease = try HookLifecycleCoordinator.acquireLaunchLease(guardPolicyStore: policyStore)
        XCTAssertThrowsError(try HookLifecycleCoordinator.suspendOnQuit(
            installer: installer, guardPolicyStore: policyStore, preferences: prefs,
            knownInstalled: [.claudeCode], excludedFromRestore: [.antigravity], livenessLease: lease
        )) { error in
            XCTAssertTrue(error.localizedDescription.contains(claude.path))
            XCTAssertTrue(error.localizedDescription.contains(primary.path))
        }
        XCTAssertFalse(AppLivenessLock.isAppLive(in: tempRoot))
        XCTAssertEqual(installer.status(for: .codex), .notInstalled)
        let legacyContents = try JSONSerialization.jsonObject(with: Data(contentsOf: legacy)) as? [String: Any]
        XCTAssertNil(legacyContents?["agentstats"])
        XCTAssertEqual(legacyContents?["legacySetting"] as? Bool, true)
        XCTAssertEqual(try Data(contentsOf: claude), invalid)

        XCTAssertThrowsError(try HookLifecycleCoordinator.restoreSuspendedHooks(
            installer: installer, guardPolicyStore: policyStore, preferences: prefs
        ))
        XCTAssertTrue(installer.status(for: .codex).isInstalled)
        XCTAssertEqual(prefs.suspendedHookAgents, [.claudeCode])
        try Data(#"{"unrelated":true}"#.utf8).write(to: claude)
        try HookLifecycleCoordinator.restoreSuspendedHooks(installer: installer, guardPolicyStore: policyStore, preferences: prefs)
        XCTAssertTrue(installer.status(for: .claudeCode).isInstalled)
        XCTAssertEqual(prefs.suspendedHookAgents, [])
        let repaired = try JSONSerialization.jsonObject(with: Data(contentsOf: claude)) as? [String: Any]
        XCTAssertEqual(repaired?["unrelated"] as? Bool, true)
        XCTAssertEqual(try Data(contentsOf: primary), invalid)
    }

    func testQuitDoesNotRestoreDisabledHooksWhoseConfigSurvivedRemoval() throws {
        let installer = try makeInstaller()
        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        let suiteName = "AgentStatsDisabledHooks-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let preferences = ActivityPreferences(defaults: defaults)
        try installer.install(for: .codex)
        try policyStore.setHooksDisabled(true, for: .codex)
        XCTAssertTrue(installer.status(for: .codex).isInstalled)

        try HookLifecycleCoordinator.suspendOnQuit(
            installer: installer,
            guardPolicyStore: policyStore,
            preferences: preferences,
            livenessLease: nil
        )
        XCTAssertTrue(preferences.suspendedHookAgents.isEmpty)
        try HookLifecycleCoordinator.restoreSuspendedHooks(installer: installer, guardPolicyStore: policyStore, preferences: preferences)
        XCTAssertEqual(installer.status(for: .codex), .notInstalled)
        XCTAssertTrue(policyStore.areHooksDisabled(for: .codex))
    }

    func testAntigravityEmergencyStopReportsUnverifiedBlockingCoverage() throws {
        let installer = try makeInstaller()
        try installer.install(for: .antigravity)
        XCTAssertTrue(installer.status(for: .antigravity).isInstalled)
        XCTAssertEqual(installer.status(for: .antigravity, requiresPreToolHook: true), .installed)
        let plan = ProcessControl.buildPlan(scope: .emergencyStopAgent, agent: .antigravity, snapshots: [:])
        let policyStore = GuardPolicyStore(rootDirectory: tempRoot)
        let lease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        let result = ProcessControl.executePlan(plan, policyStore: policyStore, livenessLease: lease, installer: installer)
        XCTAssertTrue(policyStore.load().isNewToolsBlocked(for: .antigravity))
        XCTAssertTrue(result.emergencyPolicySaved)
        XCTAssertNotNil(result.blockCoverageMessage)
        XCTAssertFalse(result.isFullyStopped)
        XCTAssertTrue(result.terminatedPIDs.isEmpty)

        lease.release()
        try policyStore.update { $0.blockedNewToolsAgents.removeAll() }
        let afterQuit = ProcessControl.executePlan(plan, policyStore: policyStore, livenessLease: lease, installer: installer)
        XCTAssertFalse(afterQuit.emergencyPolicySaved)
        XCTAssertNotNil(afterQuit.blockErrorMessage)
        XCTAssertFalse(policyStore.load().isNewToolsBlocked(for: .antigravity))
    }

    private func makeInstaller() throws -> IntegrationInstaller {
        let forwarder = tempRoot.appendingPathComponent("event-forwarder")
        try Data("#!/bin/sh\necho '{}'\n".utf8).write(to: forwarder)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: forwarder.path)
        return IntegrationInstaller(homeDirectory: fakeHome, forwarderPath: forwarder.path)
    }
}
