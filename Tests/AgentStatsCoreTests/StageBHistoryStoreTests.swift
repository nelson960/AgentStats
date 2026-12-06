import XCTest
@testable import AgentStatsCore

final class StageBHistoryStoreTests: XCTestCase {
    func testCollectorPublishesStartupHistoryAfterJournalRecovery() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let journal = JournalStore(directoryURL: SecureStorage.journalDirectory(root: root))
        let event = ToolEvent(sessionID: "startup", agent: .codex, toolName: "read_file", category: .file,
            activeTitle: "Reading file", completedTitle: "Read file", summary: "fixture.txt", status: .completed)
        try journal.append(JournalRecord(item: ActivityHistoryItem.fromToolEvent(event)))
        let ready = expectation(description: "Recovered history is queryable at startup completion")
        let collector = EventCollector(eventStore: EventStore(), historyStore: db, journalStore: journal,
            spoolDirectory: SecureStorage.spoolDirectory(root: root), onBatchIngested: {})
        defer { collector.stop() }
        collector.start {
            XCTAssertEqual(db.query(ActivityHistoryQuery()).items.first?.id, event.id.uuidString)
            ready.fulfill()
        }
        await fulfillment(of: [ready], timeout: 3)
    }

    func testDailyJSONLRetentionKeepsSpoolAndJournalBudgetsSeparate() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let spool = SecureStorage.spoolDirectory(root: root)
        let journal = JournalStore(directoryURL: SecureStorage.journalDirectory(root: root))
        let now = Date()
        let old = now.addingTimeInterval(-9 * 86_400)
        let yesterday = now.addingTimeInterval(-86_400)
        let staleSpool = SpoolPaths.spoolFileURL(for: old, in: spool)
        let currentSpool = SpoolPaths.spoolFileURL(for: now, in: spool)
        let previousJournal = journal.journalFileURL(for: yesterday)
        let currentJournal = journal.journalFileURL(for: now)
        for (url, modified) in [(staleSpool, old), (currentSpool, now), (previousJournal, yesterday), (currentJournal, now)] {
            try SecureStorage.writeUserOnlyFile(Data(repeating: 0x20, count: 10), to: url)
            try FileManager.default.setAttributes([.modificationDate: modified], ofItemAtPath: url.path)
        }
        SpoolPaths.pruneOldSpoolFiles(in: spool)
        journal.prune(maxTotalBytes: 10)
        XCTAssertFalse(FileManager.default.fileExists(atPath: staleSpool.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: currentSpool.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: previousJournal.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: currentJournal.path))
        XCTAssertEqual(currentSpool.lastPathComponent, currentJournal.lastPathComponent)
    }

    func testCodexChatTurnReplaysAdoptLegacyHistoryRow() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: directory))
        let started = Date()
        func item(turnID: String?) -> ActivityHistoryItem {
            ActivityHistoryItem.fromToolEvent(ToolEvent(
                sessionID: "session", agent: .codex, toolName: "model_invocation", category: .other,
                activeTitle: "Generating", completedTitle: "Agent interaction", summary: "Chat turn", turnID: turnID,
                timestamp: started, completedAt: started.addingTimeInterval(2), status: .completed, source: .sessionLog
            ))
        }
        let legacy = item(turnID: nil)
        try history.upsertBatch([legacy])
        try history.upsertBatch([item(turnID: "turn")])
        try history.upsertBatch([item(turnID: "turn")])

        let result = history.query(ActivityHistoryQuery())
        XCTAssertEqual(result.totalMatchingCount, 1)
        XCTAssertEqual(result.items.first?.id, legacy.id)
        XCTAssertEqual(result.items.first?.idempotencyKey, "turn|codex|session|turn")
    }

    func testCodexFileChangesEnrichExistingPatchesAcrossMidnightWithoutNewCalls() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let spool = SecureStorage.spoolDirectory(root: root)
        let journal = JournalStore(directoryURL: SecureStorage.journalDirectory(root: root))
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let eventStore = EventStore()
        let sessions = root.appendingPathComponent("sessions")
        let now = Date()
        let earlier = now.addingTimeInterval(-2 * 86_400)
        let days = DateFormatter()
        days.calendar = Calendar(identifier: .gregorian)
        days.locale = Locale(identifier: "en_US_POSIX")
        days.dateFormat = "yyyy/MM/dd"
        let oldDirectory = sessions.appendingPathComponent(days.string(from: earlier))
        try FileManager.default.createDirectory(at: oldDirectory, withIntermediateDirectories: true)
        try SecureStorage.ensureUserOnlyDirectory(spool)

        let session = "test-session"
        let cwd = "/tmp/agentstats-project"
        let original = ToolEvent(
            sessionID: session, toolCallID: "saved", agent: .codex, toolName: "apply_patch", category: .file,
            activeTitle: "Applying patch", completedTitle: "Applied patch", summary: "apply_patch",
            timestamp: earlier, completedAt: earlier.addingTimeInterval(2), workingDirectory: cwd,
            status: .completed, duration: 2
        )
        try db.upsertToolEvent(original)
        let iso = ISO8601DateFormatter()
        func fileChange(_ callID: String, at date: Date, changes: [String: Any]) -> [String: Any] {
            ["type": "event_msg", "timestamp": iso.string(from: date), "payload": [
                "type": "item_completed", "item": ["type": "FileChange", "id": callID,
                    "status": "completed", "changes": changes, "stdout": "PRIVATE PATCH OUTPUT"]
            ]]
        }
        let records: [[String: Any]] = [
            ["type": "session_meta", "timestamp": iso.string(from: earlier), "payload": ["id": session, "cwd": cwd]],
            ["type": "event_msg", "timestamp": iso.string(from: now), "payload": ["type": "task_started"]],
            fileChange("saved", at: earlier.addingTimeInterval(2), changes: [
                cwd + "/Saved.swift": ["type": "update", "unified_diff": "PRIVATE PATCH BODY"],
                cwd + "/Old.swift": ["type": "update", "move_path": cwd + "/Renamed.swift"],
                cwd + "/Removed.swift": ["type": "delete"]
            ]),
            fileChange("live", at: now, changes: [cwd + "/Created.swift": ["type": "add"]]),
            fileChange("later", at: now, changes: [cwd + "/Later.swift": ["type": "update"]]),
            fileChange("unmatched", at: now, changes: [cwd + "/Unmatched.swift": ["type": "add"]])
        ]
        let rollout = try records.map { try JSONSerialization.data(withJSONObject: $0) }.reduce(into: Data()) {
            $0.append($1)
            $0.append(0x0A)
        }
        try rollout.write(to: oldDirectory.appendingPathComponent("rollout-test.jsonl"))

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = SpoolPaths.encodeDate
        func completion(_ id: String) -> HookEnvelope {
            HookEnvelope(receivedAt: now, agent: .codex, hookEvent: "PostToolUse", phase: .toolComplete,
                         sessionID: session, toolCallID: id, toolName: "apply_patch", category: .file,
                         summary: "apply_patch", workingDirectory: cwd, source: .harnessHook)
        }
        let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spool)
        try (encoder.encode(completion("live")) + Data([0x0A])).write(to: spoolFile)
        let collector = EventCollector(eventStore: eventStore, historyStore: db, journalStore: journal,
                                       spoolDirectory: spool, codexSessionsRoot: sessions,
                                       codexSessionMonitoringEnabled: true, onBatchIngested: {})
        collector.start()
        defer { collector.stop() }

        let deadline = ContinuousClock.now + .seconds(5)
        while db.query(ActivityHistoryQuery(searchText: "Created")).items.isEmpty, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        let handle = try FileHandle(forWritingTo: spoolFile)
        try handle.seekToEnd()
        try handle.write(contentsOf: encoder.encode(completion("later")) + Data([0x0A]))
        try handle.close()
        while db.query(ActivityHistoryQuery(searchText: "Later")).items.isEmpty, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }

        let saved = try XCTUnwrap(db.query(ActivityHistoryQuery(eventIDs: [original.id.uuidString])).items.first)
        XCTAssertEqual(saved.status, .completed)
        XCTAssertEqual(saved.duration, 2)
        XCTAssertEqual(saved.source, .harnessHook)
        XCTAssertEqual(Set(saved.fileOperations.map(\.path)), ["Saved.swift", "Old.swift", "Renamed.swift", "Removed.swift"])
        XCTAssertEqual(saved.fileOperations.filter { $0.operation == .rename }.count, 2)
        XCTAssertEqual(db.query(ActivityHistoryQuery(fileOperation: .delete)).totalMatchingCount, 1)
        XCTAssertEqual(db.query(ActivityHistoryQuery()).totalMatchingCount, 3)
        XCTAssertTrue(db.query(ActivityHistoryQuery(searchText: "PRIVATE")).items.isEmpty)
        let snapshot = await eventStore.snapshot()
        XCTAssertEqual(snapshot.totalCallsToday, 2)
        XCTAssertEqual(snapshot.pendingTurnCountsByAgent[.codex], 1)
        XCTAssertEqual(snapshot.recentEvents.first { $0.toolCallID == "live" }?.fileOperations?.first?.path, "Created.swift")
        XCTAssertEqual(snapshot.recentEvents.first { $0.toolCallID == "later" }?.fileOperations?.first?.path, "Later.swift")
    }

    func testIncidentLinksFindExactRecordedEvidenceAndLegacyLinks() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let evidenceIDs = [UUID(), UUID()]
        let incident = SecurityIncident(
            ruleID: "workspace-write", policyVersion: 1, agent: .codex, sessionID: "session",
            severity: .warning, category: .filesystem, evidenceQuality: .hookPayload, outcome: .requested,
            actionState: .warned, operationLabel: "Write", sourceLabel: "Hook", title: "Workspace write",
            summary: "Write outside the workspace", occurrenceCount: 2, evidenceEventIDs: evidenceIDs
        )
        try store.upsertIncident(incident)

        func item(id: String, incidentID: String? = nil) -> ActivityHistoryItem {
            ActivityHistoryItem(
                id: id, idempotencyKey: id, recordKind: .toolCall, timestamp: Date(),
                agent: .codex, sessionID: "session", category: .file, toolName: "Write",
                title: "Write", summary: "Write to file", status: .completed, source: .harnessHook,
                incidentID: incidentID
            )
        }

        let first = item(id: evidenceIDs[0].uuidString)
        let second = item(id: evidenceIDs[1].uuidString, incidentID: UUID().uuidString)
        let unrelated = item(id: UUID().uuidString)
        let directlyLinked = item(id: "older-activity-id", incidentID: incident.id)
        try store.upsertBatch([first, second, unrelated, directlyLinked])

        let evidence = store.query(ActivityHistoryQuery(eventIDs: Set(evidenceIDs.map(\.uuidString))))
        XCTAssertEqual(Set(evidence.items.map(\.id)), Set([first.id, second.id]))
        XCTAssertEqual(store.query(ActivityHistoryQuery(idempotencyKey: directlyLinked.idempotencyKey)).items.map(\.id), [directlyLinked.id])
        for event in [first, second, directlyLinked] {
            XCTAssertEqual(store.queryIncidents(linkedTo: event).map(\.id), [incident.id])
        }
        XCTAssertTrue(store.queryIncidents(linkedTo: unrelated).isEmpty)
        XCTAssertEqual(store.queryIncidents(incidentID: incident.id).first?.occurrenceCount, 2)
    }

    func testSQLiteHistoryStoreIdempotencyKeysetPaginationFTSAndResources() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-hist-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let dbURL = SecureStorage.historyDatabaseURL(root: tmpRoot)
        let store = try HistoryStore(databaseURL: dbURL)

        let attrs = try FileManager.default.attributesOfItem(atPath: dbURL.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        // Start then finish same tool_call_id -> updates same row without duplicating
        let startEv = ToolEvent(
            sessionID: "sess-1",
            toolCallID: "call-1",
            agent: .codex,
            toolName: "apply_patch",
            category: .file,
            activeTitle: "Patching 2 files",
            completedTitle: "Modified 2 files",
            summary: "Views.swift (Modified), Audio.swift (Created)",
            timestamp: t0,
            workingDirectory: "/Users/developer/Projects/framecheck",
            status: .running,
            fileOperations: [
                FileOperationRecord(path: "Sources/Views.swift", operation: .edit),
                FileOperationRecord(path: "Sources/Audio.swift", operation: .create)
            ]
        )
        try store.upsertToolEvent(startEv)

        var doneEv = startEv
        doneEv.status = .completed
        doneEv.completedAt = t0.addingTimeInterval(1.5)
        doneEv.duration = 1.5
        try store.upsertToolEvent(doneEv)

        let shellEv = ToolEvent(
            sessionID: "sess-1",
            toolCallID: "call-2",
            agent: .claudeCode,
            toolName: "Bash",
            category: .shell,
            activeTitle: "Running Swift tests",
            completedTitle: "Ran Swift tests",
            summary: "swift test --filter History",
            timestamp: t0.addingTimeInterval(5),
            completedAt: t0.addingTimeInterval(7),
            workingDirectory: "/Users/developer/Projects/agentstats",
            status: .failed,
            duration: 2.0,
            exitCode: 1,
            formattedCommand: CommandFormatter.format("swift test --filter History")
        )
        try store.upsertToolEvent(shellEv)

        let netItem = ActivityHistoryItem(
            id: UUID().uuidString,
            idempotencyKey: "sock|codex|104.18.32.47:443",
            recordKind: .socketObservation,
            timestamp: t0.addingTimeInterval(10),
            agent: .codex,
            sessionID: "sess-1",
            workingDirectory: "/Users/developer/Projects/framecheck",
            category: .web,
            toolName: "socket",
            title: "Observed external endpoint",
            summary: "104.18.32.47:443",
            status: .completed,
            source: .processObservation,
            severity: .notice,
            endpoint: "104.18.32.47:443",
            destinationClass: .publicInternet
        )
        try store.upsertBatch([netItem])

        // Only 3 distinct rows despite start + completion update
        let allPage1 = store.query(ActivityHistoryQuery(sortNewestFirst: true, limit: 2))
        XCTAssertEqual(allPage1.totalMatchingCount, 3)
        XCTAssertEqual(allPage1.items.count, 2)
        XCTAssertNotNil(allPage1.nextCursor)

        let allPage2 = store.query(ActivityHistoryQuery(sortNewestFirst: true, cursor: allPage1.nextCursor, limit: 2))
        XCTAssertEqual(allPage2.items.count, 1)
        XCTAssertNil(allPage2.nextCursor)
        XCTAssertEqual(allPage2.items.first?.status, .completed)

        // FTS5 search
        let ftsMatch = store.query(ActivityHistoryQuery(searchText: "History"))
        XCTAssertEqual(ftsMatch.totalMatchingCount, 1)
        XCTAssertEqual(ftsMatch.items.first?.toolName, "Bash")

        // Combined filter + resource query
        let fileCreateQuery = store.query(ActivityHistoryQuery(
            agents: [.codex],
            workingDirectory: "/Users/developer/Projects/framecheck",
            fileOperation: .create
        ))
        XCTAssertEqual(fileCreateQuery.totalMatchingCount, 1)

        let fileResources = store.resourceFrequencies(kind: .file)
        XCTAssertEqual(fileResources.count, 2)

        let execResources = store.resourceFrequencies(kind: .executable)
        XCTAssertEqual(execResources.first?.key, "swift")
        XCTAssertEqual(execResources.first?.failedCount, 1)

        // Export formats
        let jsonOut = try ActivityHistoryExporter.exportJSON(allPage1.items)
        XCTAssertTrue(jsonOut.contains("104.18.32.47:443"))
        let csvOut = ActivityHistoryExporter.exportCSV(allPage1.items)
        XCTAssertTrue(csvOut.contains("timestamp,agent,session_id"))
    }

    func testRebuildFromSpoolAndJournalAndClearConsistency() async throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-rebuild-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let spoolDir = SecureStorage.spoolDirectory(root: tmpRoot)
        let journalDir = SecureStorage.journalDirectory(root: tmpRoot)
        try SecureStorage.ensureUserOnlyDirectory(spoolDir)

        let now = Date()
        let env = HookEnvelope(
            receivedAt: now,
            agent: .antigravity,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "ag-replay",
            toolCallID: "ag-1",
            toolName: "edit_file",
            category: .file,
            activeTitle: "Modifying file",
            completedTitle: "Modified file",
            summary: "Sources/App.swift",
            fileOperations: [FileOperationRecord(path: "Sources/App.swift", operation: .edit)]
        )
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        let lineData = try enc.encode(env)
        let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spoolDir)
        try SecureStorage.writeUserOnlyFile(lineData + Data("\n".utf8), to: spoolFile)

        let journal = JournalStore(directoryURL: journalDir)
        let incidentItem = ActivityHistoryItem(
            id: UUID().uuidString,
            idempotencyKey: "inc|test-1",
            recordKind: .securityIncident,
            timestamp: now,
            agent: .antigravity,
            sessionID: "ag-replay",
            category: .other,
            toolName: "agent_guard",
            title: "Sensitive file requested",
            summary: "~/.ssh/id_ed25519",
            status: .completed,
            source: .harnessHook,
            severity: .critical,
            isBlocked: true,
            ruleID: "ssh-creds"
        )
        try journal.append(JournalRecord(item: incidentItem))

        let dbURL = SecureStorage.historyDatabaseURL(root: tmpRoot)
        let store = try HistoryStore(databaseURL: dbURL)
        try await store.rebuildFromDirectories(spoolDirectory: spoolDir, journalDirectory: journalDir, retentionDays: 7)

        let page = store.query(ActivityHistoryQuery(limit: 20))
        XCTAssertEqual(page.totalMatchingCount, 2)
        XCTAssertNotNil(store.checkpoint(for: spoolFile.path))

        try store.clearAllHistory(spoolDirectory: spoolDir, journalDirectory: journalDir)
        XCTAssertEqual(store.query(ActivityHistoryQuery()).totalMatchingCount, 0)
        XCTAssertNil(store.checkpoint(for: spoolFile.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: spoolFile.path))
    }
}
