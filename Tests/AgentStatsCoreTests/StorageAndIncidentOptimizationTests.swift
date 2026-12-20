import XCTest
import SQLite3
@testable import AgentStatsCore

final class StorageAndIncidentOptimizationTests: XCTestCase {
    func testCorroborationAndCursorCommitAtomically() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let item = ActivityHistoryItem(id: "call", idempotencyKey: "call-key", recordKind: .toolCall,
            timestamp: Date(), agent: .codex, sessionID: "session", category: .shell, toolName: "Bash",
            title: "echo", summary: "echo", status: .completed, source: .harnessHook)
        try db.upsertBatch([item])
        var injection: OpaquePointer?
        XCTAssertEqual(sqlite3_open(db.databaseURL.path, &injection), SQLITE_OK)
        defer { sqlite3_close(injection) }
        XCTAssertEqual(sqlite3_exec(injection, "CREATE TRIGGER fail_cursor BEFORE INSERT ON schema_meta WHEN NEW.key = 'os_es_cursor' BEGIN SELECT RAISE(ABORT, 'cursor failure'); END;", nil, nil, nil), SQLITE_OK)
        let cursor = OSObservationCursor(instanceID: UUID(), sequence: 10)
        XCTAssertThrowsError(try db.upsertIncidentsAndAnchors([], source: .processObservation,
            observationCursors: [.es: cursor], corroboratedToolCallKeys: [item.idempotencyKey]))
        XCTAssertEqual(db.query(ActivityHistoryQuery()).items.first?.supportingObservationCount, 0)
        XCTAssertNil(try db.loadObservationCursor(for: .es))
        XCTAssertEqual(sqlite3_exec(injection, "DROP TRIGGER fail_cursor;", nil, nil, nil), SQLITE_OK)
        XCTAssertTrue(try db.upsertIncidentsAndAnchors([], source: .processObservation,
            observationCursors: [.es: cursor], corroboratedToolCallKeys: [item.idempotencyKey]))
        XCTAssertEqual(db.query(ActivityHistoryQuery()).items.first?.supportingObservationCount, 1)
        XCTAssertEqual(try db.loadObservationCursor(for: .es), cursor)
    }

    func testPausedNetworkDenialAndCursorSurviveTransactionFailureAndReplay() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("cursor-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let policyStore = GuardPolicyStore(rootDirectory: root)
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        policy.isMonitoringPaused = true
        policy = try policyStore.save(policy)
        let collector = EventCollector(eventStore: EventStore(), historyStore: db, guardPolicyStore: policyStore,
            correlator: ActivityCorrelator(), spoolDirectory: SecureStorage.spoolDirectory(root: root), onBatchIngested: {})
        defer { collector.stop() }
        var injectionDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(db.databaseURL.path, &injectionDB), SQLITE_OK)
        defer { sqlite3_close(injectionDB) }
        XCTAssertEqual(sqlite3_exec(injectionDB, "CREATE TRIGGER fail_cursor BEFORE INSERT ON schema_meta WHEN NEW.key = 'os_ne_cursor' BEGIN SELECT RAISE(ABORT, 'injected cursor failure'); END;", nil, nil, nil), SQLITE_OK)
        let instance = UUID()
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let denied = NEFlowObservation(seq: 1, timestampMs: now, sourcePID: 123, sourcePIDVersion: 1, appPID: 123,
            agent: AgentKind.codex.rawValue, remoteHostname: nil, remoteEndpoint: "127.0.0.1:50575",
            socketProtocol: IPPROTO_TCP, direction: "outbound", authorizationRuleID: "destination-block-test",
            authorizationPolicyVersion: policy.policyVersion, authorizationEventID: UUID())
        let allowed = NEFlowObservation(seq: 2, timestampMs: now, sourcePID: 123, sourcePIDVersion: 1, appPID: 123,
            agent: AgentKind.codex.rawValue, remoteHostname: nil, remoteEndpoint: "127.0.0.1:50576", socketProtocol: IPPROTO_TCP, direction: "outbound")
        let batch = NEFlowBatch(snapshot: NEExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 10, instanceID: instance), nextSeq: 2, flows: [denied, allowed])
        let failed = expectation(description: "cursor failure rolls back history and incident")
        collector.ingestOSObservations(esBatch: nil, neBatch: batch, processSnapshots: [:]) { ok in
            XCTAssertFalse(ok)
            failed.fulfill()
        }
        await fulfillment(of: [failed], timeout: 5)
        XCTAssertNil(try db.loadObservationCursor(for: .ne))
        XCTAssertTrue(db.queryIncidents().isEmpty)
        XCTAssertTrue(db.query(ActivityHistoryQuery(recordKinds: [.socketObservation])).items.isEmpty)
        XCTAssertEqual(sqlite3_exec(injectionDB, "DROP TRIGGER fail_cursor;", nil, nil, nil), SQLITE_OK)
        for attempt in 1...2 {
            let committed = expectation(description: "batch committed or already ingested \(attempt)")
            collector.ingestOSObservations(esBatch: nil, neBatch: batch, processSnapshots: [:]) { ok in
                XCTAssertTrue(ok)
                committed.fulfill()
            }
            await fulfillment(of: [committed], timeout: 5)
        }
        XCTAssertEqual(try db.loadObservationCursor(for: .ne), OSObservationCursor(instanceID: instance, sequence: 2))
        let incidents = db.queryIncidents()
        XCTAssertEqual(incidents.count, 1)
        XCTAssertEqual(incidents.first?.occurrenceCount, 1)
        let events = db.query(ActivityHistoryQuery(recordKinds: [.socketObservation])).items
        XCTAssertEqual(events.count, 1)
        XCTAssertTrue(events.first?.isBlocked == true)
        let unavailable = EventCollector(eventStore: EventStore(), spoolDirectory: SecureStorage.spoolDirectory(root: root), onBatchIngested: {})
        defer { unavailable.stop() }
        let noDatabase = expectation(description: "missing database must not acknowledge observations")
        unavailable.ingestOSObservations(esBatch: nil, neBatch: batch, processSnapshots: [:]) { ok in
            XCTAssertFalse(ok)
            noDatabase.fulfill()
        }
        await fulfillment(of: [noDatabase], timeout: 5)
    }

    func testAuthoritativeSQLiteRetiresJournalAndPreventsContinuousJournalGrowth() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("storage-auth-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }

        let dbURL = SecureStorage.historyDatabaseURL(root: root)
        let spoolDir = SecureStorage.spoolDirectory(root: root)
        let journalDir = SecureStorage.journalDirectory(root: root)
        let db = try HistoryStore(databaseURL: dbURL)
        let legacyJournal = JournalStore(directoryURL: journalDir)

        // Seed legacy journal record prior to migration
        let legacyEvent = ToolEvent(
            sessionID: "legacy-s1",
            agent: .claudeCode,
            toolName: "Read",
            category: .file,
            activeTitle: "Reading file",
            completedTitle: "Read file",
            summary: "legacy.swift",
            status: .completed
        )
        try legacyJournal.append(JournalRecord(item: ActivityHistoryItem.fromToolEvent(legacyEvent)))
        let journalFile = legacyJournal.journalFileURL()
        XCTAssertTrue(FileManager.default.fileExists(atPath: journalFile.path))

        let ready = expectation(description: "Collector recovers and retires legacy journal")
        let collector = EventCollector(
            eventStore: EventStore(),
            historyStore: db,
            journalStore: legacyJournal,
            spoolDirectory: spoolDir,
            onBatchIngested: {}
        )
        defer { collector.stop() }
        collector.start {
            ready.fulfill()
        }
        await fulfillment(of: [ready], timeout: 3.0)

        // Legacy record must exist in SQLite and legacy JSONL journal must be retired.
        XCTAssertEqual(db.query(ActivityHistoryQuery(searchText: "legacy.swift")).totalMatchingCount, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: journalFile.path))

        // Live OS/hook/incident activity must persist cleanly in SQLite without writing continuous JSONL journals.
        let now = Date()
        let ms = Int64(now.timeIntervalSince1970 * 1000)
        let fileEvents = (0..<25).map { idx in
            ESFileObservation(
                seq: UInt64(idx + 1),
                timestampMs: ms,
                operation: "edit",
                path: "/tmp/ws/Sources/File\(idx).swift",
                pid: 500,
                pidVersion: 1,
                rootPID: 500,
                agent: "codex"
            )
        }
        let batchCommitted = expectation(description: "OS batch committed to authoritative SQLite")
        collector.ingestOSObservations(
            esBatch: ESObservationBatch(
                snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 10),
                nextSeq: 26,
                fileEvents: fileEvents
            ),
            neBatch: nil,
            processSnapshots: [:]
        ) { ok in
            XCTAssertTrue(ok)
            batchCommitted.fulfill()
        }
        await fulfillment(of: [batchCommitted], timeout: 3.0)

        let remainingJournals = (try? FileManager.default.contentsOfDirectory(at: journalDir, includingPropertiesForKeys: nil))?
            .filter { $0.pathExtension == "jsonl" } ?? []
        XCTAssertTrue(remainingJournals.isEmpty, "Continuous JSONL journal files must not be recreated")
        XCTAssertGreaterThan(db.query(ActivityHistoryQuery(limit: 50)).totalMatchingCount, 1)
    }

    func testLegacyHistoryBackupsRemovedAfterPrimaryVerificationAndNeverRecreated() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("backup-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let item = ToolEvent(sessionID: "bak-s1", agent: .claudeCode, toolName: "Bash", category: .shell,
            activeTitle: "Running echo", completedTitle: "Ran echo", summary: "echo ok", status: .completed)
        try db.upsertToolEvent(item)
        try SecureStorage.ensureUserOnlyDirectory(db.backupDirectoryURL)
        let oldCopy = db.backupDirectoryURL.appendingPathComponent("history-20261201-010000.sqlite")
        let unrelated = db.backupDirectoryURL.appendingPathComponent("user-export.sqlite")
        try SecureStorage.writeUserOnlyFile(Data("legacy history backup".utf8), to: oldCopy)
        try SecureStorage.writeUserOnlyFile(Data("unrelated export".utf8), to: unrelated)
        let started = expectation(description: "Startup completed")
        let collector = EventCollector(eventStore: EventStore(), historyStore: db,
            spoolDirectory: SecureStorage.spoolDirectory(root: root), onBatchIngested: {})
        defer { collector.stop() }
        collector.start { started.fulfill() }
        await fulfillment(of: [started], timeout: 5)
        XCTAssertFalse(FileManager.default.fileExists(atPath: oldCopy.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: unrelated.path))
        XCTAssertTrue(try db.verifyIntegrity())
        XCTAssertEqual(db.query(ActivityHistoryQuery()).totalMatchingCount, 1)

        collector.handleSystemWake()
        collector.recordJournalItems([ActivityHistoryItem.fromToolEvent(ToolEvent(
            sessionID: "bak-s2", agent: .codex, toolName: "Read", category: .file,
            activeTitle: "Reading file", completedTitle: "Read file", summary: "live.swift", status: .completed))])
        for _ in 0..<40 where db.query(ActivityHistoryQuery(searchText: "live.swift")).totalMatchingCount == 0 {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(db.query(ActivityHistoryQuery(searchText: "live.swift")).totalMatchingCount, 1)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: db.backupDirectoryURL.path), ["user-export.sqlite"])
    }

    func testEpisodeIncidentGroupingBookkeepingStdioSinkAndAnchorDedup() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("incident-opt-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))

        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        if let idx = policy.rules.firstIndex(where: { $0.id == "outside-workspace-write" }) {
            policy.rules[idx].action = .block
        }
        let workspace = root.appendingPathComponent("ws", isDirectory: true)
        let home = root.appendingPathComponent("home", isDirectory: true)

        // 1. /dev/null sink redirection allowed; rm /dev/null or /dev/disk0 blocked!
        let redirect = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .claudeCode,
                sessionID: "s1",
                hookEvent: "PreToolUse",
                operation: .execute,
                toolName: "Bash",
                workspacePath: workspace.path,
                targetPaths: ["/dev/null"],
                rawCommand: "echo hi > /dev/null",
                homeDirectory: home
            ),
            policy: policy
        )
        XCTAssertEqual(redirect.result.responseAction, .passThrough)

        let rmDevNull = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .claudeCode,
                sessionID: "s1",
                hookEvent: "PreToolUse",
                operation: .execute,
                toolName: "Bash",
                workspacePath: workspace.path,
                targetPaths: ["/dev/null"],
                rawCommand: "rm -f /dev/null",
                homeDirectory: home
            ),
            policy: policy
        )
        if case .deny = rmDevNull.result.responseAction {} else {
            XCTFail("Deleting /dev/null must not be exempted")
        }

        // 2. Context-aware bookkeeping: Antigravity runtime writing conversations/*.pb allowed; Codex or config write flagged!
        let agConv = home.appendingPathComponent(".gemini/antigravity/conversations/abc.pb").path
        let agBookkeeping = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .antigravity,
                sessionID: "s1",
                hookEvent: "EndpointSecurity",
                operation: .write,
                toolName: "os_file_edit",
                workspacePath: workspace.path,
                targetPaths: [agConv],
                actorExecutable: "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
                homeDirectory: home
            ),
            policy: policy
        )
        XCTAssertNil(agBookkeeping.incident)

        let crossAgent = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .codex,
                sessionID: "s1",
                hookEvent: "EndpointSecurity",
                operation: .write,
                toolName: "os_file_edit",
                workspacePath: workspace.path,
                targetPaths: [agConv],
                actorExecutable: "/usr/local/bin/codex",
                homeDirectory: home
            ),
            policy: policy
        )
        XCTAssertEqual(crossAgent.incident?.ruleID, "outside-workspace-write")

        let hooksConfig = home.appendingPathComponent(".gemini/config/hooks.json").path
        let agHooksEdit = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .antigravity,
                sessionID: "s1",
                hookEvent: "EndpointSecurity",
                operation: .write,
                toolName: "os_file_edit",
                workspacePath: workspace.path,
                targetPaths: [hooksConfig],
                actorExecutable: "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
                homeDirectory: home
            ),
            policy: policy
        )
        XCTAssertNotNil(agHooksEdit.incident, "Config files must never be waived as bookkeeping")

        // 3. Mass file modification burst groups across 80 unique file paths into 1 episode incident + 1 events anchor!
        let correlator = ActivityCorrelator()
        let now = Date()
        var incidents: [SecurityIncident] = []
        for i in 0..<80 {
            let out = correlator.processOSFileObservation(
                agent: .antigravity,
                sessionID: "s-burst",
                operation: .edit,
                targetPaths: [workspace.appendingPathComponent("src/File\(i).swift").path],
                workingDirectory: nil,
                actorExecutable: "/usr/bin/swift-frontend",
                processID: 888,
                timestamp: now.addingTimeInterval(Double(i) * 0.1),
                policy: policy,
                homeDirectory: home
            )
            incidents.append(contentsOf: out.incidentsToPersist)
        }
        _ = try db.upsertIncidentsAndAnchors(incidents, source: .processObservation)
        let dbIncidents = db.queryIncidents(agent: .antigravity)
        XCTAssertEqual(dbIncidents.count, 1, "80 file modifications in same episode must collapse to 1 grouped incident")
        XCTAssertEqual(dbIncidents.first?.ruleID, "mass-file-modification-burst")
        XCTAssertGreaterThan(dbIncidents.first?.occurrenceCount ?? 0, 50)
        XCTAssertEqual(db.query(ActivityHistoryQuery(recordKinds: [.securityIncident])).totalMatchingCount, 1)

        for i in 0..<200 {
            let repeated = correlator.processOSFileObservation(
                agent: .antigravity, sessionID: "s-repeat", operation: .edit,
                targetPaths: [workspace.appendingPathComponent("same-file").path],
                workingDirectory: workspace.path, processID: 889,
                timestamp: now.addingTimeInterval(Double(i) * 0.01), policy: policy, homeDirectory: home)
            XCTAssertFalse(repeated.incidentsToPersist.contains { $0.ruleID == "mass-file-modification-burst" })
        }
        let ordinarySignal = correlator.processOSSystemSecurityObservation(
            ESSystemSecurityObservation(seq: 3, timestampMs: 3000, kind: "signal", pid: 100,
                agent: "antigravity", actorPath: "/usr/bin/pkill", targetPathOrService: "/tmp/helper"),
            agent: .antigravity, sessionID: "s-burst", policy: policy)
        XCTAssertTrue(ordinarySignal.incidentsToPersist.isEmpty)

        // 4. Benign get_task_read on unrelated process is filtered; get_task targeting AgentStats triggers alert
        let benign = correlator.processOSSystemSecurityObservation(
            ESSystemSecurityObservation(seq: 1, timestampMs: 1000, kind: "get_task_read", pid: 100, pidVersion: 1, agent: "antigravity", actorPath: "/Applications/Antigravity.app/Contents/MacOS/Antigravity", targetPathOrService: "/usr/sbin/syslogd"),
            agent: .antigravity,
            sessionID: "s-burst",
            policy: policy
        )
        XCTAssertTrue(benign.incidentsToPersist.isEmpty)

        let tamper = correlator.processOSSystemSecurityObservation(
            ESSystemSecurityObservation(seq: 2, timestampMs: 2000, kind: "get_task", pid: 100, pidVersion: 1, agent: "antigravity", actorPath: "/usr/bin/lldb", targetPathOrService: "/Applications/AgentStats.app/Contents/MacOS/AgentStats", detail: "get_task on AgentStats"),
            agent: .antigravity,
            sessionID: "s-burst",
            policy: policy
        )
        XCTAssertEqual(tamper.incidentsToPersist.first?.ruleID, "os-monitoring-interference")
    }

    func testPostEvaluationCompactionPreservesSensitiveEvidenceAndCutsBuildStorage() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("compact-bench-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))

        let home = root.appendingPathComponent("home", isDirectory: true)
        let workspace = root.appendingPathComponent("ws", isDirectory: true)
        let policy = GuardPolicySnapshot.defaultPolicy()
        let correlator = ActivityCorrelator()
        let osCorrelator = OSObservationCorrelator()
        let now = Date()
        let ms = Int64(now.timeIntervalSince1970 * 1000)

        var fileEvents: [ESFileObservation] = []
        // 480 routine build outputs inside workspace/.build/Objects/
        for i in 0..<480 {
            let p = workspace.appendingPathComponent(".build/Objects/Obj\(i).o").path
            fileEvents.append(ESFileObservation(
                seq: UInt64(i + 1),
                timestampMs: ms + Int64(i),
                operation: "create",
                path: p,
                pid: 901,
                pidVersion: 1,
                rootPID: 900,
                agent: "codex"
            ))
        }
        // 5 sensitive reads on ~/.ssh/id_ed25519 (must NEVER be compacted away!)
        let sshPath = home.appendingPathComponent(".ssh/id_ed25519").path
        for j in 0..<5 {
            fileEvents.append(ESFileObservation(
                seq: UInt64(500 + j),
                timestampMs: ms + Int64(500 + j * 10_000),
                operation: "read",
                path: sshPath,
                pid: 902,
                pidVersion: 1,
                rootPID: 900,
                agent: "codex",
                isSensitivePath: true
            ))
        }

        let out = osCorrelator.process(
            esBatch: ESObservationBatch(
                snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 1),
                nextSeq: 600,
                fileEvents: fileEvents
            ),
            neBatch: nil,
            snapshot: EventStoreSnapshot(),
            processSnapshots: [:],
            disabledAgents: [],
            policy: policy,
            correlator: correlator,
            homeDirectory: home,
            now: now
        )

        XCTAssertLessThan(out.historyItems.count, 20, "480 repetitive build creates should compact sharply")
        let totalCount = out.historyItems.reduce(0) { $0 + max(1, $1.supportingObservationCount) }
        XCTAssertEqual(totalCount, 485, "Compaction must preserve full operation count")
        XCTAssertTrue(out.incidents.contains(where: { $0.ruleID == "ssh-credentials" }), "Sensitive credential alerts must still fire")

        let t0 = ContinuousClock().now
        try db.upsertBatch(out.historyItems)
        _ = try db.upsertIncidentsAndAnchors(out.incidents, source: .processObservation)
        let burst = try XCTUnwrap(out.incidents.first { $0.ruleID == "mass-file-modification-burst" })
        let evidence = db.query(ActivityHistoryQuery(linkedIncidentID: burst.id)).items
        XCTAssertFalse(evidence.isEmpty)
        XCTAssertTrue(evidence.allSatisfy { $0.incidentID == burst.id })
        let secret = try XCTUnwrap(out.incidents.first { $0.ruleID == "ssh-credentials" })
        let secretIDs = Set(secret.evidenceEventIDs.map(\.uuidString))
        XCTAssertFalse(secretIDs.isEmpty)
        XCTAssertTrue(secretIDs.isSubset(of: Set(out.historyItems.map(\.id))))
        let elapsed = t0.duration(to: ContinuousClock().now)
        let msElapsed = Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15
        let footprint = db.databaseFootprintBytes()
        print("BENCH_STORAGE_OPT compacted_rows=\(out.historyItems.count) preserved_ops=\(totalCount) incidents=\(out.incidents.count) ingest_ms=\(String(format: "%.2f", msElapsed)) db_bytes=\(footprint)")
    }

    func testDurableSpoolCheckpointingCrashRecoveryAndContention() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("crash-rec-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }

        let spoolDir = SecureStorage.spoolDirectory(root: root)
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let now = Date()
        let spoolURL = SpoolPaths.spoolFileURL(for: now, in: spoolDir)

        let enc = JSONEncoder()
        enc.dateEncodingStrategy = SpoolPaths.encodeDate
        let lines = (0..<12).map { i -> Data in
            let env = HookEnvelope(
                receivedAt: now.addingTimeInterval(Double(i)),
                agent: .claudeCode,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "crash-s1",
                toolCallID: "crash-call-\(i)",
                toolName: "Read",
                category: .file,
                summary: "File\(i).swift",
                source: .harnessHook
            )
            return (try! enc.encode(env)) + Data([0x0A])
        }
        try SecureStorage.writeUserOnlyFile(Data(lines.prefix(6).joined()), to: spoolURL)

        // Start collector #1 -> commits first 6 lines and writes durable checkpoint
        let ready1 = expectation(description: "First collector ingests 6 lines")
        let collector1 = EventCollector(eventStore: EventStore(), historyStore: db, spoolDirectory: spoolDir, onBatchIngested: {})
        collector1.start { ready1.fulfill() }
        await fulfillment(of: [ready1], timeout: 3.0)
        for _ in 0..<30 where db.query(ActivityHistoryQuery(limit: 20)).totalMatchingCount < 6 {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        collector1.stop()
        XCTAssertEqual(db.query(ActivityHistoryQuery(limit: 20)).totalMatchingCount, 6)
        let cpAfter6 = db.checkpoint(for: spoolURL.path)
        XCTAssertNotNil(cpAfter6)
        XCTAssertGreaterThan(cpAfter6?.byteOffset ?? 0, 0)

        // Append remaining 6 lines while app is stopped ("crash/offline gap"), then restart collector #2
        try SecureStorage.appendJSONLines(lines.dropFirst(6).map { Data($0.dropLast()) }, to: spoolURL)
        let ready2 = expectation(description: "Second collector resumes from checkpoint")
        let collector2 = EventCollector(eventStore: EventStore(), historyStore: db, spoolDirectory: spoolDir, onBatchIngested: {})
        defer { collector2.stop() }
        collector2.start { ready2.fulfill() }
        await fulfillment(of: [ready2], timeout: 3.0)
        for _ in 0..<30 where db.query(ActivityHistoryQuery(limit: 20)).totalMatchingCount < 12 {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(db.query(ActivityHistoryQuery(limit: 20)).totalMatchingCount, 12)

        // Database size limit pruning trims oldest events safely without breaking FTS
        try db.prune(retentionDays: 30, maxDatabaseBytes: 1024)
        XCTAssertNoThrow(try db.rebuildSearchIndex())
    }

    func testTodayToolCountsHydrateAcrossCheckpointedRestart() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("today-hydrate-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }

        let spoolDir = SecureStorage.spoolDirectory(root: root)
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let now = Date()
        let spoolURL = SpoolPaths.spoolFileURL(for: now, in: spoolDir)

        let enc = JSONEncoder()
        enc.dateEncodingStrategy = SpoolPaths.encodeDate
        func encode(_ env: HookEnvelope) -> Data {
            (try! enc.encode(env)) + Data([0x0A])
        }

        let initialEnvelopes: [HookEnvelope] = [
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-30),
                agent: .claudeCode,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "s-hydrate-1",
                toolCallID: "c-shell-1",
                toolName: "Bash",
                category: .shell,
                summary: "ls",
                source: .harnessHook
            ),
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-25),
                agent: .claudeCode,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "s-hydrate-1",
                toolCallID: "c-file-1",
                toolName: "Read",
                category: .file,
                summary: "a.swift",
                source: .harnessHook
            ),
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-20),
                agent: .codex,
                hookEvent: "web_search",
                phase: .toolComplete,
                sessionID: "s-hydrate-2",
                toolCallID: "c-web-1",
                toolName: "web_search",
                category: .web,
                summary: "docs",
                source: .sessionLog
            ),
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-15),
                agent: .codex,
                hookEvent: "call_mcp_tool",
                phase: .toolComplete,
                sessionID: "s-hydrate-2",
                toolCallID: "c-mcp-1",
                toolName: "call_mcp_tool",
                category: .mcp,
                summary: "github",
                source: .sessionLog
            ),
            // Empty model turn (persisted as toolName == "model_invocation", must NOT increment Calls today)
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-12),
                agent: .antigravity,
                hookEvent: "PreInvocation",
                phase: .invocationStart,
                sessionID: "s-hydrate-3",
                toolName: "model_invocation",
                category: .other,
                summary: "Turn #1",
                source: .harnessHook
            ),
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-10),
                agent: .antigravity,
                hookEvent: "PostInvocation",
                phase: .invocationEnd,
                sessionID: "s-hydrate-3",
                toolName: "model_invocation",
                category: .other,
                summary: "Turn #1",
                source: .harnessHook
            ),
            // In-flight start before restart
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-8),
                agent: .claudeCode,
                hookEvent: "PreToolUse",
                phase: .toolStart,
                sessionID: "s-hydrate-1",
                toolCallID: "c-inflight-1",
                toolName: "Write",
                category: .file,
                summary: "b.swift",
                source: .harnessHook
            )
        ]
        try SecureStorage.writeUserOnlyFile(Data(initialEnvelopes.map(encode).joined()), to: spoolURL)

        let store1 = EventStore()
        let ready1 = expectation(description: "First collector hydrates & ingests initial batch")
        let collector1 = EventCollector(eventStore: store1, historyStore: db, spoolDirectory: spoolDir, onBatchIngested: {})
        collector1.start { ready1.fulfill() }
        await fulfillment(of: [ready1], timeout: 3.0)
        for _ in 0..<40 {
            if await store1.snapshot().totalCallsToday == 5 && db.checkpoint(for: spoolURL.path) != nil {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let snap1 = await store1.snapshot()
        XCTAssertEqual(snap1.totalCallsToday, 5)
        XCTAssertEqual(db.query(ActivityHistoryQuery(limit: 20)).totalMatchingCount, 6)
        collector1.stop()

        // Append completion for the pre-restart in-flight call plus 2 new calls while app is restarted.
        let postRestartEnvelopes: [HookEnvelope] = [
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-5),
                agent: .claudeCode,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "s-hydrate-1",
                toolCallID: "c-inflight-1",
                toolName: "Write",
                category: .file,
                summary: "b.swift",
                source: .harnessHook
            ),
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-2),
                agent: .codex,
                hookEvent: "shell",
                phase: .toolComplete,
                sessionID: "s-hydrate-2",
                toolCallID: "c-shell-2",
                toolName: "shell",
                category: .shell,
                summary: "git status",
                source: .sessionLog
            ),
            HookEnvelope(
                receivedAt: now.addingTimeInterval(-1),
                agent: .claudeCode,
                hookEvent: "browser_navigate",
                phase: .toolComplete,
                sessionID: "s-hydrate-1",
                toolCallID: "c-browser-1",
                toolName: "browser_navigate",
                category: .browser,
                summary: "example.com",
                source: .harnessHook
            )
        ]
        try SecureStorage.appendJSONLines(postRestartEnvelopes.map { Data(encode($0).dropLast()) }, to: spoolURL)

        let store2 = EventStore()
        let ready2 = expectation(description: "Second collector hydrates DB today counts and tails post-checkpoint spool")
        let collector2 = EventCollector(eventStore: store2, historyStore: db, spoolDirectory: spoolDir, onBatchIngested: {})
        defer { collector2.stop() }
        collector2.start { ready2.fulfill() }
        await fulfillment(of: [ready2], timeout: 3.0)
        for _ in 0..<40 where await store2.snapshot().totalCallsToday < 7 {
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let snap2 = await store2.snapshot()
        XCTAssertEqual(snap2.totalCallsToday, 7, "Expected 5 hydrated + 2 new calls without double-counting c-inflight-1 or model_invocation")
        XCTAssertEqual(snap2.categoryCountsToday[.shell], 2)
        XCTAssertEqual(snap2.categoryCountsToday[.files], 2)
        XCTAssertEqual(snap2.categoryCountsToday[.web], 1)
        XCTAssertEqual(snap2.categoryCountsToday[.mcp], 1)
        XCTAssertEqual(snap2.categoryCountsToday[.other], 1)
        XCTAssertEqual(snap2.recentEvents.count, 8, "7 tool calls + 1 empty model_invocation turn")
        XCTAssertNotNil(snap2.lastCompletedByAgent[.claudeCode])
        XCTAssertNotNil(snap2.lastHookEventAtByAgent[.claudeCode])
        XCTAssertNotNil(snap2.lastActivityAtByAgent[.codex])

        // Disabled-agent filtering uses categoryCountsByAgentToday per agent
        let filteredSnap = await store2.snapshot(excludingAgents: [.claudeCode, .antigravity])
        XCTAssertEqual(filteredSnap.totalCallsToday, 3)
        XCTAssertEqual(filteredSnap.categoryCountsToday[.shell], 1)
        XCTAssertEqual(filteredSnap.categoryCountsToday[.web], 1)
        XCTAssertEqual(filteredSnap.categoryCountsToday[.mcp], 1)
    }
}
