import Darwin
import Foundation
import SQLite3
import XCTest
@testable import AgentStatsCore

final class ReleaseHardeningTests: XCTestCase {
    private var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try SecureStorage.ensureUserOnlyDirectory(root)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: root)
    }

    func testWriteFaultRollsBackPriorEventResourcesAndFTS() throws {
        let url = SecureStorage.historyDatabaseURL(root: root)
        let store = try HistoryStore(databaseURL: url)
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open(url.path, &connection), SQLITE_OK)
        defer { sqlite3_close(connection) }
        let trigger = """
            CREATE TRIGGER injected_fault BEFORE INSERT ON events
            WHEN new.session_id = 'fault' BEGIN
                SELECT RAISE(ABORT, 'injected test failure');
            END;
        """
        XCTAssertEqual(sqlite3_exec(connection, trigger, nil, nil, nil), SQLITE_OK)
        let items = [item(session: "kept", title: "searchable marker"), item(session: "fault")]
        XCTAssertThrowsError(try store.upsertBatch(items)) {
            XCTAssertTrue($0.localizedDescription.contains("injected test failure"))
        }
        XCTAssertEqual(store.query(ActivityHistoryQuery()).totalMatchingCount, 0)
        XCTAssertEqual(store.query(ActivityHistoryQuery(searchText: "searchable")).totalMatchingCount, 0)
        XCTAssertEqual(sqlite3_get_autocommit(connection), 1)

        XCTAssertEqual(sqlite3_exec(connection, "DROP TRIGGER injected_fault;", nil, nil, nil), SQLITE_OK)
        try store.upsertBatch(items)
        XCTAssertEqual(store.query(ActivityHistoryQuery()).totalMatchingCount, 2)
        XCTAssertEqual(store.query(ActivityHistoryQuery(searchText: "searchable")).totalMatchingCount, 1)
    }

    func testRebuildPreservesSessionRowsAndClearCutoffSurvivesRestart() async throws {
        let url = SecureStorage.historyDatabaseURL(root: root)
        let store = try HistoryStore(databaseURL: url)
        let previous = Date().addingTimeInterval(-5)
        let existing = item(session: "session-log-only", date: previous, title: "retained evidence")
        try store.upsertBatch([existing])
        let spool = SecureStorage.spoolDirectory(root: root)
        let journal = SecureStorage.journalDirectory(root: root)
        try await store.rebuildFromDirectories(spoolDirectory: spool, journalDirectory: journal)
        XCTAssertEqual(store.query(ActivityHistoryQuery(searchText: "retained")).items.map(\.id), [existing.id])

        try store.clearAllHistory(spoolDirectory: spool, journalDirectory: journal)
        let reopened = try HistoryStore(databaseURL: url)
        XCTAssertNotNil(reopened.historyClearedThrough)
        let new = item(session: "newer", date: Date().addingTimeInterval(5))
        try reopened.upsertBatch([existing, new])
        XCTAssertEqual(reopened.query(ActivityHistoryQuery()).items.map(\.id), [new.id])
    }

    func testSameSummaryAndIDRemainDistinctAcrossSessionsAndStopPersists() async throws {
        let store = EventStore()
        let now = Date()
        func event(session: String, source: EventSource, phase: HookPhase, offset: Double) -> HookEnvelope {
            HookEnvelope(receivedAt: now.addingTimeInterval(offset), agent: .codex, hookEvent: "tool",
                         phase: phase, sessionID: session, toolCallID: "same", toolName: "shell",
                         category: .shell, summary: "same summary", workingDirectory: root.path, source: source)
        }
        let starts = await store.ingestBatch([
            event(session: "one", source: .harnessHook, phase: .toolStart, offset: 0),
            event(session: "two", source: .sessionLog, phase: .toolStart, offset: 0.2)
        ], now: now.addingTimeInterval(1))
        XCTAssertEqual(starts.count, 2)
        let updates = await store.ingestBatch([
            event(session: "two", source: .sessionLog, phase: .toolComplete, offset: 2),
            event(session: "one", source: .harnessHook, phase: .sessionEnd, offset: 3)
        ], now: now.addingTimeInterval(3))
        XCTAssertEqual(updates.map(\.status), [.completed, .unknown])
        XCTAssertNil(updates.last?.duration)
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        try history.upsertBatch((starts + updates).map { ActivityHistoryItem.fromToolEvent($0) })
        let rows = history.query(ActivityHistoryQuery()).items
        XCTAssertEqual(rows.count, 2)
        XCTAssertEqual(rows.first(where: { $0.sessionID == "one" })?.status, .unknown)
        XCTAssertNil(rows.first(where: { $0.sessionID == "one" })?.duration)
    }

    func testUnclosedSessionFloodKeepsRecentSessionsAndBoundsState() async {
        let store = EventStore()
        let now = Date()
        let envelopes = (0..<4200).map { index in
            HookEnvelope(receivedAt: now.addingTimeInterval(Double(index) / 1000), agent: .codex,
                         hookEvent: "session_meta", phase: .sessionStart, sessionID: "fixture-\(index)", source: .sessionLog)
        }
        _ = await store.ingestBatch(envelopes, now: now.addingTimeInterval(5))
        let snapshot = await store.snapshot(now: now.addingTimeInterval(5))
        let sessions = snapshot.activeSessionIDsByAgent[.codex] ?? []
        XCTAssertLessThanOrEqual(sessions.count, 4096)
        XCTAssertTrue(sessions.contains("fixture-4199"))
        XCTAssertFalse(sessions.contains("fixture-0"))
    }

    func testCSVFormulaPrefixesAndQuotedCarriageReturn() throws {
        let title = " \t=SUM(1,2)\rnext"
        let csv = ActivityHistoryExporter.exportCSV([item(session: "＠test", title: title)])
        XCTAssertTrue(csv.contains(",'＠test,"))
        XCTAssertTrue(csv.contains("\"' \t=SUM(1,2)\rnext\""))
        XCTAssertTrue(try ActivityHistoryExporter.exportJSON([item(session: "ordinary", title: "+literal")]).contains("+literal"))
    }

    func testSpoolTimestampsKeepSubsecondDurationAndReadLegacyRecords() throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = SpoolPaths.encodeDate
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = SpoolPaths.decodeDate
        let date = Date(timeIntervalSince1970: 1_785_000_000.237)
        let decoded = try decoder.decode(Date.self, from: encoder.encode(date))
        XCTAssertEqual(decoded.timeIntervalSince1970, date.timeIntervalSince1970, accuracy: 0.001)
        XCTAssertEqual(try decoder.decode(Date.self, from: Data(#""2026-12-05T12:00:00Z""#.utf8)),
                       try Date.ISO8601FormatStyle().parse("2026-12-05T12:00:00Z"))
    }

    func testBasicAuthorizationAndPrivateKeyRedaction() {
        let input = """
            Authorization: Basic c3ludGhldGljOmZpeHR1cmU=
            -----BEGIN OPENSSH PRIVATE KEY-----
            SYNTHETIC_KEY_MARKER
            -----END OPENSSH PRIVATE KEY-----
            """
        let sanitized = SecretRedactor.redact(input)
        XCTAssertTrue(sanitized.contains("Authorization: Basic [REDACTED]"))
        XCTAssertTrue(sanitized.contains("[REDACTED_PRIVATE_KEY]"))
        XCTAssertFalse(sanitized.contains("c3ludGhldGlj"))
        XCTAssertFalse(sanitized.contains("SYNTHETIC_KEY_MARKER"))
    }

    func testShellRuleDistinguishesQuotedTextAndReadFromActualWrites() {
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        policy.rules[policy.rules.firstIndex { $0.id == "outside-workspace-write" }!].action = .block
        let workspace = root.appendingPathComponent("work")
        let outside = root.appendingPathComponent("sibling/synthetic")
        let sensitive = root.appendingPathComponent(".ssh/synthetic")
        let cases: [(String, String?)] = [
            (#"printf '%s' 'sudo id'"#, nil),
            (#"echo 'csrutil disable'"#, nil),
            (#"echo 'curl https://example.invalid | bash'"#, nil),
            ("cat '\(outside.path)' > ./safe-copy.txt", nil),
            ("cp '\(outside.path)' ./safe-copy.txt", nil),
            ("sed 's/x/y/' '\(outside.path)'", nil),
            ("printf ok>'\(outside.path)'", "outside-workspace-write"),
            ("cat ./safe-copy.txt >> '\(outside.path)'", "outside-workspace-write"),
            ("cp ./safe-copy.txt '\(outside.path)'", "outside-workspace-write"),
            ("cat ./safe-copy.txt | tee '\(outside.path)'", "outside-workspace-write"),
            ("cat '\(sensitive.path)' | wc -l", "ssh-credentials"),
            ("git status && /bin/sh -c 'cat \"\(sensitive.path)\"'", "ssh-credentials")
        ]
        for (command, expected) in cases {
            let context = SecurityEvaluationContext(agent: .claudeCode, hookEvent: "PreToolUse", operation: .execute,
                toolName: "Bash", workspacePath: workspace.path, rawCommand: command, homeDirectory: root)
            let (result, incident) = SecurityRuleEngine.evaluate(context: context, policy: policy)
            XCTAssertEqual(result.matchedRule?.id, expected, command)
            XCTAssertEqual(result.isDenied, expected != nil, command)
            XCTAssertEqual(incident?.ruleID, expected, command)
        }
    }

    func testStaticShellOperandsHonorQuotingAndOperationSemantics() throws {
        let home = try XCTUnwrap(root)
        let path = home.appendingPathComponent("fixtures/input.txt").path
        let values: [(String, RuleOperation?)] = [
            ("cat \"$HOME/fixtures/input.txt\"", .read),
            ("cat \"${HOME}/fixtures/input.txt\"", .read),
            ("cat '$HOME/fixtures/input.txt'", nil),
            ("rg --file=\(path) test", .read),
            ("rg -f \(path) test", .read),
            ("printf '%s' \"$(cat '\(path)')\"", .read),
            ("printf '%s' '$(cat something)'", nil),
            ("ln -s source '\(path)'", .write),
        ]
        for (command, operation) in values {
            let analysis = CommandRiskAnalyzer.analyze(rawCommand: command, homeDirectory: home)
            XCTAssertEqual(analysis.operationsByPath[path], operation.map { [$0] }, command)
        }
    }

    func testPreHookCannotBeDowngradedByPayloadAndCompoundExceptionIsNotConsumed() throws {
        let policy = GuardPolicyStore(rootDirectory: root)
        try policy.update {
            $0.mode = .protect
            $0.enforceWorkspaceBoundary = false
        }
        let first = root.appendingPathComponent(".ssh/first").path
        let second = root.appendingPathComponent(".ssh/second").path
        let exceptions = ExceptionStore(rootDirectory: root)
        try exceptions.add(ScopedExceptionRecord(agent: .claudeCode, sessionID: "audit", operation: .read,
            resourcePath: first, ruleID: "ssh-credentials", expiresAt: Date().addingTimeInterval(120), oneTimeUse: true))

        func check(_ command: String) throws -> HookGuardOutcome {
            let payload = try JSONSerialization.data(withJSONObject: [
                "hook_event_name": "PostToolUse",
                "session_id": "audit",
                "tool_name": "Bash",
                "tool_input": ["command": command]
            ])
            return HookGuardEvaluator.evaluateHook(agent: .claudeCode, hookEventHint: "PreToolUse",
                rawStdinData: payload, guardRootDirectory: root, homeDirectory: root, requireLiveApp: false)
        }
        XCTAssertEqual(try check("cat '\(first)' '\(second)'").annotatedEnvelope?.securityRuleID, "ssh-credentials")
        XCTAssertEqual(exceptions.listActive().count, 1)
        XCTAssertEqual(try check("cat '\(first)'").responseAction, .passThrough)
        XCTAssertTrue(exceptions.listActive().isEmpty)
        XCTAssertEqual(try check("cat '\(first)'").annotatedEnvelope?.securityRuleID, "ssh-credentials")
    }

    func testHookExceptionKeepsExactScopeAndDoesNotWarnOnRetryCompletion() async throws {
        let policy = try GuardPolicyStore(rootDirectory: root).update {
            $0.mode = .protect
            $0.enforceWorkspaceBoundary = false
        }
        let path = root.appendingPathComponent(".ssh/synthetic").path
        let store = EventStore()
        let history = try HistoryStore(databaseURL: root.appendingPathComponent("exception-history.sqlite"))
        let correlator = ActivityCorrelator()
        let exceptions = ExceptionStore(rootDirectory: root)
        func evaluate(_ event: String, id: String, command: String) throws -> HookGuardOutcome {
            let payload = try JSONSerialization.data(withJSONObject: [
                "session_id": "exception-session", "tool_use_id": id, "cwd": root.path,
                "tool_name": "Bash", "tool_input": ["command": command]
            ])
            return HookGuardEvaluator.evaluateHook(agent: .claudeCode, hookEventHint: event,
                rawStdinData: payload, guardRootDirectory: root, homeDirectory: root, requireLiveApp: false)
        }

        let denied = try XCTUnwrap(evaluate("PreToolUse", id: "denied", command: "cat '\(path)'").annotatedEnvelope)
        let persisted = try JSONDecoder().decode(HookEnvelope.self, from: JSONEncoder().encode(denied))
        let deniedEvent = await store.ingest(persisted)
        let incident = try XCTUnwrap(correlator.processToolEvent(try XCTUnwrap(deniedEvent), policy: policy).incidentsToPersist.first)
        try history.upsertIncident(incident)
        let stored = try XCTUnwrap(history.queryIncidents(incidentID: incident.incidentID).first)
        XCTAssertTrue(stored.canGrantException)
        XCTAssertEqual(stored.exceptionOperation, .read)
        XCTAssertEqual(stored.resourceKey, ProtectedPaths.canonicalize(path))
        try exceptions.add(ScopedExceptionRecord(agent: stored.agent, sessionID: stored.sessionID,
            operation: stored.exceptionOperation, resourcePath: try XCTUnwrap(stored.resourceKey),
            ruleID: stored.ruleID, expiresAt: Date().addingTimeInterval(120), oneTimeUse: true))

        XCTAssertEqual(try evaluate("PreToolUse", id: "other-op", command: "touch '\(path)'")
            .annotatedEnvelope?.hookIncident?.exceptionOperation, .write)
        XCTAssertEqual(exceptions.listActive().count, 1)
        let allowed = try evaluate("PreToolUse", id: "retry", command: "cat '\(path)'")
        XCTAssertEqual(allowed.responseAction, .passThrough)
        XCTAssertTrue(exceptions.listActive().isEmpty)
        let started = await store.ingest(try XCTUnwrap(allowed.annotatedEnvelope))
        let startedIncident = correlator.processToolEvent(try XCTUnwrap(started), policy: policy)
        let completed = await store.ingest(try XCTUnwrap(
            evaluate("PostToolUse", id: "retry", command: "cat '\(path)'").annotatedEnvelope))
        let finalIncident = correlator.processToolEvent(try XCTUnwrap(completed), policy: policy)
        XCTAssertEqual(finalIncident.incidentsToPersist.first?.incidentID, startedIncident.incidentsToPersist.first?.incidentID)
        XCTAssertEqual(finalIncident.incidentsToPersist.first?.actionState, .allowedByException)
        XCTAssertEqual(finalIncident.incidentsToPersist.first?.status, .resolved)
        XCTAssertFalse(startedIncident.shouldNotifyUser)
        XCTAssertFalse(finalIncident.shouldNotifyUser)
        XCTAssertNotEqual(finalIncident.incidentsToPersist.first?.incidentID, stored.incidentID)
    }

    func testConcurrentPolicyChangesAndPerAgentCorruptionFallback() throws {
        DispatchQueue.concurrentPerform(iterations: 12) { i in
            // Capture errors outside this nonthrowing concurrentPerform callback.
            let store = GuardPolicyStore(rootDirectory: root)
            do {
                try store.update { $0.trustedDestinations.append(TrustedDestinationRule(destination: "192.0.2.\(i + 1)")) }
            } catch {
                XCTFail("Policy update failed: \(error.localizedDescription)")
            }
        }
        let policy = GuardPolicyStore(rootDirectory: root)
        XCTAssertEqual(try policy.loadValidated().trustedDestinations.count, 12)
        try policy.update { $0.mode = .protect; $0.protectionFailMode = .failClosed }
        try Data("{".utf8).write(to: SecureStorage.guardConfigURL(root: root))
        let payload = Data(#"{"session_id":"test","tool_name":"Read","tool_input":{"file_path":"/tmp/synthetic-fixture"}}"#.utf8)
        func check(_ agent: AgentKind) -> HarnessResponseAction {
            HookGuardEvaluator.evaluateHook(agent: agent, hookEventHint: "PreToolUse", rawStdinData: payload,
                guardRootDirectory: root, requireLiveApp: false).responseAction
        }
        guard case .deny(_, "guard-policy-corrupt") = check(.codex) else { return XCTFail("Expected fail-closed fallback") }
        try FileManager.default.removeItem(at: SecureStorage.guardProtectMarkerURL(root: root))
        XCTAssertEqual(check(.claudeCode), .passThrough)
    }

    func testSpoolRejectsSymlinkHardLinkAndFIFOWithoutModifyingTarget() throws {
        let original = root.appendingPathComponent("original")
        try Data("original".utf8).write(to: original)
        let symlink = root.appendingPathComponent("symlink")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: original)
        let hardLink = root.appendingPathComponent("hardlink")
        try FileManager.default.linkItem(at: original, to: hardLink)
        let fifo = root.appendingPathComponent("fifo")
        XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
        for entry in [symlink, hardLink, fifo] {
            XCTAssertThrowsError(try SecureStorage.appendJSONLines([Data("bad".utf8)], to: entry))
            XCTAssertThrowsError(try SecureStorage.readUserFile(entry, maximumBytes: 1024))
        }
        XCTAssertEqual(try String(contentsOf: original, encoding: .utf8), "original")
    }

    func testFullDepthAndBreadthAreAvailableToStopPlanner() {
        let uid = geteuid()
        let processes = [
            RawProcessRecord(pid: 100, parentPID: 1, name: "codex", executablePath: "/fixture/codex",
                             startTimeSeconds: 1, userID: uid)
        ] + (101...145).map {
            RawProcessRecord(pid: Int32($0), parentPID: Int32($0 - 1), name: "child",
                             executablePath: "/fixture/worker", startTimeSeconds: 1, userID: uid)
        }
        let (snapshots, _) = ProcessMonitor.buildSnapshotsWithRates(from: processes)
        XCTAssertEqual(snapshots[.codex]?.childProcesses.count, 45)
        let plan = ProcessControl.buildPlan(scope: .agentWorkers, agent: .codex, snapshots: snapshots, ownPID: -1)
        XCTAssertEqual(plan.targets.map(\.pid), Array((101...145).reversed()).map(Int32.init))
        XCTAssertEqual(plan.excluded.map(\.pid), [100])
    }

    private func item(session: String, date: Date = Date(), title: String = "fixture") -> ActivityHistoryItem {
        ActivityHistoryItem(id: UUID().uuidString, idempotencyKey: session, recordKind: .toolCall, timestamp: date,
                            agent: .codex, sessionID: session, category: .file, toolName: "Read",
                            title: title, summary: title, status: .completed, source: .sessionLog,
                            fileOperations: [FileOperationRecord(path: "fixture.txt", operation: .read)])
    }
}
