import XCTest
import SQLite3
@testable import AgentStatsCore

final class StageBHistoryStoreTests: XCTestCase {
    func testUnacknowledgedSpoolSurvivesSizeAndAgePruning() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let pending = root.appendingPathComponent("pending.jsonl")
        let acknowledged = root.appendingPathComponent("acknowledged.jsonl")
        for file in [pending, acknowledged] {
            try Data(repeating: 42, count: 128).write(to: file)
            try FileManager.default.setAttributes([.modificationDate: Date().addingTimeInterval(-72 * 3600)], ofItemAtPath: file.path)
        }
        JournalStore.pruneDirectory(root, maxAge: 48 * 3600, maxTotalBytes: 16,
                                    canRemove: { $0.lastPathComponent == acknowledged.lastPathComponent })
        XCTAssertTrue(FileManager.default.fileExists(atPath: pending.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: acknowledged.path))
    }

    func testCollectorPublishesStartupHistoryAfterJournalRecovery() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let db = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let journal = JournalStore(directoryURL: SecureStorage.journalDirectory(root: root))
        let event = ToolEvent(sessionID: "startup", agent: .codex, toolName: "read_file", category: .file,
            activeTitle: "Reading file", completedTitle: "Read file", summary: "fixture.txt", status: .completed)
        try journal.append(JournalRecord(item: ActivityHistoryItem.fromToolEvent(event)))
        let usage = TokenUsageRecord(inputNonCached: 100, totalOutput: 20)
        try db.upsertSessions([SessionRecord(sessionID: "startup", agent: .codex, lifecycleState: .idle, directTokens: usage)])
        let ready = expectation(description: "Recovered history is queryable at startup completion")
        let collector = EventCollector(eventStore: EventStore(), historyStore: db, journalStore: journal,
            spoolDirectory: SecureStorage.spoolDirectory(root: root), onBatchIngested: {})
        defer { collector.stop() }
        collector.start {
            XCTAssertEqual(db.query(ActivityHistoryQuery()).items.first?.id, event.id.uuidString)
            let session = db.querySessions(agent: .codex).first { $0.sessionID == "startup" }
            XCTAssertEqual(session?.lifecycleState, .historical)
            XCTAssertEqual(session?.directTokens, usage)
            XCTAssertEqual(session?.directCallCount, 1)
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
        let expiredSpoolDate = now.addingTimeInterval(-49 * 3600)
        let recentSpoolDate = now.addingTimeInterval(-24 * 3600)
        let yesterday = now.addingTimeInterval(-86_400)
        let staleSpool = SpoolPaths.spoolFileURL(for: expiredSpoolDate, in: spool)
        let retainedSpool = SpoolPaths.spoolFileURL(for: recentSpoolDate, in: spool)
        let currentSpool = SpoolPaths.spoolFileURL(for: now, in: spool)
        let previousJournal = journal.journalFileURL(for: yesterday)
        let currentJournal = journal.journalFileURL(for: now)
        for (url, modified) in [(staleSpool, expiredSpoolDate), (retainedSpool, recentSpoolDate), (currentSpool, now), (previousJournal, yesterday), (currentJournal, now)] {
            try SecureStorage.writeUserOnlyFile(Data(repeating: 0x20, count: 10), to: url)
            try FileManager.default.setAttributes([.modificationDate: modified], ofItemAtPath: url.path)
        }
        SpoolPaths.pruneOldSpoolFiles(in: spool)
        journal.prune(maxTotalBytes: 10)
        XCTAssertFalse(FileManager.default.fileExists(atPath: staleSpool.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: retainedSpool.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: currentSpool.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: previousJournal.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: currentJournal.path))
        XCTAssertEqual(currentSpool.lastPathComponent, currentJournal.lastPathComponent)
    }

    func testPostIngestion48HourSpoolCleanupAndPruningDoesNotReimportTokens() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("prune-safe-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let dbURL = SecureStorage.historyDatabaseURL(root: root)
        let db = try HistoryStore(databaseURL: dbURL)
        let spool = SecureStorage.spoolDirectory(root: root)
        let journal = JournalStore(directoryURL: SecureStorage.journalDirectory(root: root))

        // 1. Old (>48h, within 30d) un-checkpointed spool file must be ingested BEFORE 48h cleanup deletes it.
        let now = Date()
        let agedSpoolDate = now.addingTimeInterval(-72 * 3600)
        let agedSpoolURL = SpoolPaths.spoolFileURL(for: agedSpoolDate, in: spool)
        let env = HookEnvelope(
            receivedAt: agedSpoolDate,
            agent: .claudeCode,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "offline-spool-s1",
            toolCallID: "offline-call-1",
            toolName: "Read",
            category: .file,
            activeTitle: "Reading file",
            completedTitle: "Read file",
            summary: "README.md",
            source: .harnessHook
        )
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = SpoolPaths.encodeDate
        let line = try enc.encode(env)
        try SecureStorage.writeUserOnlyFile(line + Data([0x0A]), to: agedSpoolURL)
        try FileManager.default.setAttributes([.modificationDate: agedSpoolDate], ofItemAtPath: agedSpoolURL.path)

        let ready = expectation(description: "Collector ingests offline spool before 48h prune")
        let collector = EventCollector(
            eventStore: EventStore(),
            historyStore: db,
            journalStore: journal,
            spoolDirectory: spool,
            retentionDays: 30,
            onBatchIngested: {}
        )
        defer { collector.stop() }
        collector.start {
            ready.fulfill()
        }
        await fulfillment(of: [ready], timeout: 3.0)

        XCTAssertFalse(FileManager.default.fileExists(atPath: agedSpoolURL.path))
        XCTAssertEqual(db.query(ActivityHistoryQuery(searchText: "README.md")).totalMatchingCount, 1)

        // 2. Pruning expired (>90d) invocations preserves token_watermarks & never re-imports original transcript.
        let expiredDate = now.addingTimeInterval(-95 * 86_400)
        let expiredInv = ModelInvocationRecord(
            invocationID: "inv-expired",
            sessionID: "s-old",
            agent: .claudeCode,
            model: ReportedModel("claude-sonnet-4-6", provider: "anthropic"),
            startedAt: expiredDate,
            completedAt: expiredDate.addingTimeInterval(1),
            tokens: TokenUsageRecord(inputNonCached: 500, cachedInput: 0, cacheCreationInput: 0, outputVisible: 100, reasoningOutput: 0)
        )
        try db.upsertModelInvocations([expiredInv])
        let claudeProj = root.appendingPathComponent(".claude/projects/proj", isDirectory: true)
        try FileManager.default.createDirectory(at: claudeProj, withIntermediateDirectories: true)
        let transcriptURL = claudeProj.appendingPathComponent("s-old.jsonl")
        let iso = ISO8601DateFormatter().string(from: expiredDate)
        let claudeLine = #"{"type":"assistant","sessionId":"s-old","timestamp":"\#(iso)","uuid":"u-old","message":{"id":"msg-old","model":"claude-sonnet-4-6","usage":{"input_tokens":500,"cache_read_input_tokens":0,"output_tokens":100}}}"# + "\n"
        try Data(claudeLine.utf8).write(to: transcriptURL)
        try FileManager.default.setAttributes([.modificationDate: expiredDate], ofItemAtPath: transcriptURL.path)

        let wm = TokenFileWatermark(filePath: transcriptURL.path, inode: 1, byteOffset: UInt64(claudeLine.utf8.count))
        try db.saveTokenWatermarks([wm])

        try db.prune(retentionDays: 30)
        XCTAssertEqual(db.queryModelInvocations(agent: .claudeCode, sessionID: "s-old").count, 0)
        XCTAssertNotNil(db.loadTokenWatermark(for: transcriptURL.path))

        let ctxPath = root.appendingPathComponent("codex-ctx.jsonl").path
        let ctxWM = TokenFileWatermark(
            filePath: ctxPath,
            inode: 7,
            byteOffset: 512,
            codexContext: CodexWatermarkContext(sessionID: "codex-s1", cwd: "/tmp/proj", parentSessionID: "parent-1", turnID: "turn-9", modelName: "gpt-5", modelEffort: "high")
        )
        try db.saveTokenWatermarks([ctxWM])
        XCTAssertEqual(db.loadTokenWatermark(for: ctxPath)?.codexContext, ctxWM.codexContext)

        let scanned = ModelTranscriptReader.scanTokenObservationsWithWatermarks(
            in: root,
            loadWatermark: { db.loadTokenWatermark(for: $0) },
            now: now,
            includeCodexSessions: true
        )
        XCTAssertTrue(scanned.observations.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: transcriptURL.path))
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
        // A subsequent replay may still contain the original UUID-based key.
        try history.upsertBatch([legacy])
        XCTAssertEqual(history.query(ActivityHistoryQuery()).totalMatchingCount, 1)
        XCTAssertEqual(history.query(ActivityHistoryQuery()).items.first?.idempotencyKey, "turn|codex|session|turn")
    }

    func testRepeatedObservationIDsPreserveDistinctEventsAndReplay() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let now = Date()
        func observation(key: String, time: Date, path: String) -> ActivityHistoryItem {
            ActivityHistoryItem(
                id: "es-file-codex-10-500", idempotencyKey: key, recordKind: .processObservation,
                timestamp: time, agent: .codex, sessionID: "session", category: .file,
                toolName: "os_file_write", title: "Write", summary: path, status: .completed,
                source: .processObservation,
                fileOperations: [FileOperationRecord(path: path, operation: .edit, isOutsideWorkspace: true)]
            )
        }
        let first = observation(key: "es-file|codex|500|1|10|write|/tmp/a", time: now, path: "/tmp/a")
        let second = observation(key: "es-file|codex|500|2|10|write|/tmp/b",
                                 time: now.addingTimeInterval(30), path: "/tmp/b")
        try history.upsertBatch([first])
        try history.upsertBatch([second, first])
        try history.upsertBatch([second])
        let result = history.query(ActivityHistoryQuery())
        XCTAssertEqual(result.totalMatchingCount, 2)
        XCTAssertEqual(Set(result.items.map(\.id)).count, 2)
        XCTAssertEqual(Set(result.items.map(\.idempotencyKey)), Set([first.idempotencyKey, second.idempotencyKey]))
        XCTAssertTrue(history.verifySearchIntegrity())
    }

    func testTimestampScopedObservationAdoptsLegacyRowWithoutCollapsingLaterEvent() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let key = "es-file|codex|500|1|10|write|/tmp/a"
        let now = Date()
        func event(id: String, time: Date, legacy: Bool) -> ActivityHistoryItem {
            let ms = Int64((time.timeIntervalSince1970 * 1000).rounded())
            return ActivityHistoryItem(
                id: id, idempotencyKey: legacy ? key : "\(key)|ts|\(ms)",
                recordKind: .processObservation, timestamp: time, agent: .codex,
                sessionID: "session", category: .file, toolName: "os_file_write",
                title: "Write", summary: "/tmp/a", status: .completed, source: .processObservation
            )
        }
        let original = event(id: "legacy", time: now, legacy: true)
        try history.upsertBatch([original])
        let replay = event(id: "new-id", time: now, legacy: false)
        let later = event(id: "next-instance", time: now.addingTimeInterval(5), legacy: false)
        try history.upsertBatch([replay, later, replay, original])
        let page = history.query(ActivityHistoryQuery())
        XCTAssertEqual(page.totalMatchingCount, 2)
        XCTAssertEqual(page.items.first { $0.idempotencyKey == replay.idempotencyKey }?.id, "legacy")
    }

    func testSessionAndDailyCountsUseRecordedUniqueToolCalls() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        try history.upsertSessions([
            SessionRecord(sessionID: "main", agent: .codex, directCallCount: 99),
            SessionRecord(sessionID: "child", agent: .codex, rootSessionID: "main", parentSessionID: "main", isSubagent: true),
            SessionRecord(sessionID: "grandchild", agent: .codex, rootSessionID: "main", parentSessionID: "child", isSubagent: true),
            SessionRecord(sessionID: "main", agent: .claudeCode)
        ])
        func call(_ session: String, _ id: String, _ agent: AgentKind = .codex, tool: String = "Bash") -> ActivityHistoryItem {
            ActivityHistoryItem.fromToolEvent(ToolEvent(
                sessionID: session, toolCallID: id, agent: agent, toolName: tool,
                category: .shell, activeTitle: "Run", completedTitle: "Ran", summary: "true", status: .completed
            ))
        }
        try history.upsertBatch([
            call("main", "1"), call("main", "1"), call("child", "2"), call("grandchild", "3"),
            call("main", "4", .claudeCode), call("main", "chat", tool: "model_invocation")
        ])
        let sessions = history.querySessions(agent: .codex)
        XCTAssertEqual(sessions.first { $0.sessionID == "main" }?.directCallCount, 1)
        XCTAssertEqual(sessions.first { $0.sessionID == "main" }?.descendantCallCount, 2)
        XCTAssertEqual(sessions.first { $0.sessionID == "child" }?.descendantCallCount, 1)
        let store = EventStore()
        let counts = try history.queryTodayToolCallCounts(since: Calendar.current.startOfDay(for: Date()))
        await store.reconcileTodayToolCounts(counts)
        let snapshot = await store.snapshot()
        XCTAssertEqual(snapshot.totalCallsToday, 4)
        XCTAssertEqual(snapshot.categoryCountsToday.values.reduce(0, +), 4)
        let filtered = await store.snapshot(excludingAgents: [.claudeCode])
        XCTAssertEqual(filtered.totalCallsToday, 3)
    }

    func testIncidentCountsAndFilteringIncludeRowsBeyondThePreview() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let history = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: root))
        let now = Date()
        let incidents = (0..<205).map { index in
            SecurityIncident(
                incidentID: "filter-\(index)", ruleID: "workspace", policyVersion: 1,
                agent: index == 0 ? .claudeCode : .codex, severity: .warning, category: .filesystem,
                evidenceQuality: .hookPayload, outcome: .requested, actionState: .warned,
                operationLabel: "Write", sourceLabel: "Hook", title: "Outside workspace",
                summary: "Test", firstSeenAt: now.addingTimeInterval(Double(index)),
                lastSeenAt: now.addingTimeInterval(Double(index))
            )
        }
        try history.upsertBatch([], incidents: incidents)
        XCTAssertEqual(history.queryIncidents(limit: 200).count, 200)
        XCTAssertEqual(history.queryIncidents(limit: nil).count, 205)
        XCTAssertEqual(history.unresolvedIncidentCount(), 205)
        XCTAssertEqual(history.unresolvedIncidentCount(excludingAgents: [.codex]), 1)
        XCTAssertEqual(history.queryIncidents(excludingAgents: [.codex], limit: 200).map(\.id), ["filter-0"])

        let denial = SecurityIncident(incidentID: "denied-while-disabled", ruleID: "workspace", policyVersion: 1,
            agent: .codex, severity: .critical, category: .filesystem, evidenceQuality: .observed,
            outcome: .denied, actionState: .blockedByRule, operationLabel: "Write", sourceLabel: "Endpoint Security",
            title: "Blocked", summary: "Test", firstSeenAt: now, lastSeenAt: now)
        try history.upsertIncident(denial)
        try history.updateIncidentStatus(incidentID: "filter-1", status: .dismissed)
        XCTAssertEqual(history.unresolvedIncidentCount(excludingAgents: [.codex]), 2)
        try history.acknowledgeAllIncidents(excludingAgents: [.codex])
        XCTAssertEqual(history.unresolvedIncidentCount(excludingAgents: [.codex]), 0)
        XCTAssertEqual(history.queryIncidents(incidentID: denial.id).first?.status, .acknowledged)
        XCTAssertEqual(history.unresolvedIncidentCount(), 203)

        try history.acknowledgeAllIncidents()
        XCTAssertEqual(history.unresolvedIncidentCount(), 0)
        XCTAssertEqual(history.queryIncidents(limit: nil).count, 206)
        XCTAssertEqual(history.queryIncidents(incidentID: "filter-1").first?.status, .dismissed)
        XCTAssertEqual(history.queryIncidents(incidentID: "filter-204").first?.status, .acknowledged)
        XCTAssertEqual(history.queryIncidents(incidentID: "filter-204").first?.occurrenceCount, incidents[204].occurrenceCount)

        var newOccurrence = denial
        newOccurrence.occurrenceCount += 1
        newOccurrence.lastSeenAt = now.addingTimeInterval(1)
        try history.upsertIncident(newOccurrence)
        XCTAssertEqual(history.unresolvedIncidentCount(), 1)
        XCTAssertEqual(history.queryIncidents(incidentID: denial.id).first?.status, .unresolved)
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
        XCTAssertTrue(store.verifySearchIntegrity())
    }

    func testV2ToV3MigrationPreservesLegacyRowsBackfillsSessionsRebuildsFTSAndIncrementalVacuum() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-migrate-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }
        try SecureStorage.ensureUserOnlyDirectory(tmpRoot)

        let dbURL = SecureStorage.historyDatabaseURL(root: tmpRoot)
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &rawDB), SQLITE_OK)
        let v2SQL = """
            CREATE TABLE events (
                id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                record_kind TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                completed_ms INTEGER,
                duration REAL,
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                working_dir TEXT,
                category TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                arguments_summary TEXT,
                status TEXT NOT NULL,
                source TEXT NOT NULL,
                severity INTEGER NOT NULL,
                is_blocked INTEGER NOT NULL,
                rule_id TEXT,
                incident_id TEXT,
                executable TEXT,
                domain TEXT,
                endpoint TEXT,
                destination_class TEXT,
                mcp_tool TEXT,
                exit_code INTEGER,
                error_message TEXT,
                process_id INTEGER,
                file_ops_json TEXT,
                model_json TEXT
            );
            CREATE VIRTUAL TABLE events_fts USING fts5(event_id UNINDEXED, title, summary, arguments_summary, tool_name, working_dir, executable, domain, endpoint, mcp_tool, file_paths);
            CREATE TABLE security_incidents (
                incident_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, policy_version INTEGER NOT NULL,
                agent TEXT NOT NULL, session_id TEXT NOT NULL, severity INTEGER NOT NULL,
                evidence_quality TEXT NOT NULL, outcome TEXT NOT NULL, action_state TEXT NOT NULL,
                title TEXT NOT NULL, summary TEXT NOT NULL, resource_key TEXT,
                first_seen_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL,
                occurrence_count INTEGER NOT NULL, status TEXT NOT NULL, evidence_event_ids_json TEXT NOT NULL
            );
            INSERT INTO events (id, idempotency_key, record_kind, timestamp_ms, completed_ms, duration, agent, session_id, working_dir, category, tool_name, title, summary, status, source, severity, is_blocked, file_ops_json)
            VALUES ('ev-legacy-1', 'k-legacy-1', 'tool_call', 1785000000000, 1785000001000, 1.0, 'claude_code', 'legacy-sess', '/tmp/proj', 'file', 'edit_file', 'Modified file', 'Sources/Legacy.swift', 'completed', 'harness_hook', 0, 0, '[{"path":"Sources/Legacy.swift","operation":"edit","isOutsideWorkspace":false}]');
            INSERT INTO security_incidents (incident_id, rule_id, policy_version, agent, session_id, severity, evidence_quality, outcome, action_state, title, summary, first_seen_ms, last_seen_ms, occurrence_count, status, evidence_event_ids_json)
            VALUES ('inc-legacy-1', 'ssh-creds', 1, 'claude_code', 'legacy-sess', 3, 'hook_payload', 'denied', 'blocked_by_rule', 'Protected Secrets', '~/.ssh/id_rsa', 1785000000000, 1785000000000, 1, 'unresolved', '[]');
        """
        XCTAssertEqual(sqlite3_exec(rawDB, v2SQL, nil, nil, nil), SQLITE_OK)
        sqlite3_close(rawDB)

        let store = try HistoryStore(databaseURL: dbURL)
        let backupPath = dbURL.deletingLastPathComponent().appendingPathComponent("history.v2.bak").path
        XCTAssertFalse(FileManager.default.fileExists(atPath: backupPath), "Verified migration must retire the temporary safety copy")
        XCTAssertEqual(store.query(ActivityHistoryQuery(searchText: "Legacy")).totalMatchingCount, 1)
        XCTAssertEqual(store.queryIncidents().map(\.incidentID), ["inc-legacy-1"])
        XCTAssertEqual(store.querySessions(agent: .claudeCode).map(\.sessionID), ["legacy-sess"])
        XCTAssertTrue(store.verifySearchIntegrity())

        var checkDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &checkDB), SQLITE_OK)
        defer { sqlite3_close(checkDB) }
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(checkDB, "PRAGMA user_version;", -1, &stmt, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        XCTAssertEqual(sqlite3_column_int(stmt, 0), 3)
        sqlite3_finalize(stmt)
        XCTAssertEqual(sqlite3_prepare_v2(checkDB, "PRAGMA auto_vacuum;", -1, &stmt, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        XCTAssertEqual(sqlite3_column_int(stmt, 0), 2)
        sqlite3_finalize(stmt)
    }

    func testChunkedPruningUsesSameRetentionForEventsIncidentsAndSessions() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-prune-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let store = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: tmpRoot))
        let now = Date()
        let old40d = now.addingTimeInterval(-40 * 86_400)
        let old35d = now.addingTimeInterval(-35 * 86_400)
        let old95d = now.addingTimeInterval(-95 * 86_400)
        let recent5d = now.addingTimeInterval(-5 * 86_400)

        // Insert > 1,000 stale events (2,200 stale + 150 recent) so chunked prune loops multiple 1,000-row chunks.
        var batch: [ActivityHistoryItem] = []
        for idx in 0..<2200 {
            batch.append(ActivityHistoryItem(
                id: "stale-\(idx)",
                idempotencyKey: "k-stale-\(idx)",
                recordKind: .toolCall,
                timestamp: old40d.addingTimeInterval(Double(idx)),
                agent: .codex,
                sessionID: "sess-stale",
                category: .shell,
                toolName: "shell",
                title: "Stale command",
                summary: "echo \(idx)",
                status: .completed,
                source: .sessionLog
            ))
        }
        for idx in 0..<150 {
            batch.append(ActivityHistoryItem(
                id: "recent-\(idx)",
                idempotencyKey: "k-recent-\(idx)",
                recordKind: .toolCall,
                timestamp: recent5d.addingTimeInterval(Double(idx)),
                agent: .codex,
                sessionID: "sess-recent",
                category: .shell,
                toolName: "shell",
                title: "Recent command",
                summary: "swift build \(idx)",
                status: .completed,
                source: .harnessHook
            ))
        }

        let inc35 = SecurityIncident(
            incidentID: "inc-35d",
            ruleID: "ssh-creds",
            policyVersion: 1,
            agent: .claudeCode,
            sessionID: "sess-35d",
            severity: .critical,
            category: .security,
            evidenceQuality: .hookPayload,
            outcome: .denied,
            actionState: .blockedByRule,
            operationLabel: "Read",
            sourceLabel: "Hook",
            title: "Retained 35d incident",
            summary: "~/.ssh/id_ed25519",
            firstSeenAt: old35d,
            lastSeenAt: old35d
        )
        let inc95 = SecurityIncident(
            incidentID: "inc-95d",
            ruleID: "ssh-creds",
            policyVersion: 1,
            agent: .claudeCode,
            sessionID: "sess-95d",
            severity: .critical,
            category: .security,
            evidenceQuality: .hookPayload,
            outcome: .denied,
            actionState: .blockedByRule,
            operationLabel: "Read",
            sourceLabel: "Hook",
            title: "Expired 95d incident",
            summary: "~/.ssh/id_rsa",
            firstSeenAt: old95d,
            lastSeenAt: old95d
        )
        try store.upsertBatch(batch, incidents: [inc35, inc95])
        try store.upsertSessions([
            SessionRecord(sessionID: "sess-35d", agent: .claudeCode, startedAt: old35d, lastActivityAt: old35d),
            SessionRecord(sessionID: "sess-95d", agent: .claudeCode, startedAt: old95d, lastActivityAt: old95d)
        ])

        try store.prune()
        XCTAssertEqual(store.query(ActivityHistoryQuery()).totalMatchingCount, 2350)
        XCTAssertEqual(store.queryIncidents().map(\.incidentID), ["inc-35d"])
        XCTAssertEqual(store.querySessions().map(\.sessionID), ["sess-35d"])
        try store.prune(retentionDays: 30)
        XCTAssertEqual(store.query(ActivityHistoryQuery()).totalMatchingCount, 150)
        XCTAssertTrue(store.queryIncidents().isEmpty)
        XCTAssertTrue(store.querySessions().isEmpty)
        XCTAssertTrue(store.verifySearchIntegrity())
    }

    func testSizePruningReclaimsFreePagesWithoutDeletingRecentHistory() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = SecureStorage.historyDatabaseURL(root: root)
        let store = try HistoryStore(databaseURL: url)
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &connection, SQLITE_OPEN_READONLY, nil), SQLITE_OK)
        defer { sqlite3_close(connection) }
        func pageBytes() throws -> UInt64 {
            var statement: OpaquePointer?
            XCTAssertEqual(sqlite3_prepare_v2(connection, "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size;", -1, &statement, nil), SQLITE_OK)
            defer { sqlite3_finalize(statement) }
            XCTAssertEqual(sqlite3_step(statement), SQLITE_ROW)
            return UInt64(sqlite3_column_int64(statement, 0))
        }
        let now = Date()
        func item(_ index: Int, at timestamp: Date, summary: String) -> ActivityHistoryItem {
            ActivityHistoryItem(id: "prune-\(index)", idempotencyKey: "prune|\(index)", recordKind: .toolCall,
                                timestamp: timestamp, agent: .codex, sessionID: "session", category: .shell,
                                toolName: "Bash", title: "command \(index)", summary: summary, status: .completed, source: .harnessHook)
        }
        try store.upsertBatch([item(0, at: now, summary: "keep this recent activity"), item(1, at: now, summary: "keep this too")])
        let cap = try pageBytes() + 256 * 1024
        let expired = now.addingTimeInterval(-40 * 86_400)
        try store.upsertBatch((2...501).map { item($0, at: expired, summary: String(repeating: "expired command \($0) ", count: 200)) })
        XCTAssertGreaterThan(try pageBytes(), cap)

        try store.prune(retentionDays: 30, maxDatabaseBytes: cap)

        XCTAssertEqual(Set(store.query(ActivityHistoryQuery(limit: 10)).items.map(\.id)), ["prune-0", "prune-1"])
        XCTAssertLessThanOrEqual(try pageBytes(), cap)
        XCTAssertTrue(store.verifySearchIntegrity())
    }

    func testFilterRespectingExportsAndCSVNeutralizationAcrossAllDimensions() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-export-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let store = try HistoryStore(databaseURL: SecureStorage.historyDatabaseURL(root: tmpRoot))
        let baseDate = Date().addingTimeInterval(-3600)
        var items: [ActivityHistoryItem] = []
        // 120 matching rows (> 100 default page limit) + formula prefixes
        for idx in 0..<120 {
            items.append(ActivityHistoryItem(
                id: "match-\(idx)",
                idempotencyKey: "km-\(idx)",
                recordKind: .toolCall,
                timestamp: baseDate.addingTimeInterval(Double(idx)),
                agent: .claudeCode,
                sessionID: "sess-target",
                workingDirectory: "/tmp/ws",
                category: .file,
                toolName: "edit_file",
                title: "Modified file",
                summary: idx == 0 ? "\t+inject targetToken" : (idx == 1 ? "\r-inject targetToken" : (idx == 2 ? "=SUM(1,2) targetToken" : "Sources/File\(idx).swift targetToken")),
                status: .cancelled,
                source: .harnessHook,
                severity: .critical,
                isBlocked: true,
                ruleID: "ssh-creds",
                fileOperations: [FileOperationRecord(path: "/Users/test/.ssh/id_ed25519", operation: .edit)],
                endpoint: "203.0.113.10:443",
                destinationClass: .publicInternet
            ))
        }
        // Decoy failing one of each filter
        items.append(ActivityHistoryItem(
            id: "decoy-session", idempotencyKey: "kd-1", recordKind: .toolCall, timestamp: baseDate,
            agent: .claudeCode, sessionID: "sess-other", category: .file, toolName: "edit_file",
            title: "Modified", summary: "targetToken", status: .cancelled, source: .harnessHook,
            severity: .critical, isBlocked: true, fileOperations: [FileOperationRecord(path: "/Users/test/.ssh/id_ed25519", operation: .edit)],
            destinationClass: .publicInternet
        ))
        items.append(ActivityHistoryItem(
            id: "decoy-date", idempotencyKey: "kd-2", recordKind: .toolCall, timestamp: baseDate.addingTimeInterval(-86_400),
            agent: .claudeCode, sessionID: "sess-target", category: .file, toolName: "edit_file",
            title: "Modified", summary: "targetToken", status: .cancelled, source: .harnessHook,
            severity: .critical, isBlocked: true, fileOperations: [FileOperationRecord(path: "/Users/test/.ssh/id_ed25519", operation: .edit)],
            destinationClass: .publicInternet
        ))
        try store.upsertBatch(items)

        let query = ActivityHistoryQuery(
            agents: [.claudeCode],
            sessionID: "sess-target",
            categories: [.file],
            exactToolName: "edit_file",
            dateFrom: baseDate.addingTimeInterval(-10),
            dateTo: baseDate.addingTimeInterval(500),
            statuses: [.cancelled],
            blockedOnly: true,
            sources: [.harnessHook],
            minimumSeverity: .warning,
            fileOperation: .edit,
            destinationClass: .publicInternet,
            resourceKind: .file,
            resourceKey: "/Users/test/.ssh/id_ed25519",
            searchText: "targetToken",
            sortNewestFirst: false
        )

        let csv = ActivityHistoryExporter.exportCSV(from: store, query: query)
        let jsonStr = try ActivityHistoryExporter.exportJSON(from: store, query: query)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode([ActivityHistoryItem].self, from: Data(jsonStr.utf8))

        XCTAssertEqual(decoded.count, 120)
        XCTAssertEqual(decoded.first?.id, "match-0")
        XCTAssertEqual(decoded.last?.id, "match-119")
        XCTAssertTrue(csv.contains("'=SUM(1,2) targetToken"))
        XCTAssertFalse(csv.contains(",=SUM"))
        XCTAssertTrue(ActivityHistoryExporter.exportCSV([items[0]]).contains(",'\t+inject targetToken,"))
        XCTAssertTrue(ActivityHistoryExporter.exportCSV([items[1]]).contains("\n"))
        XCTAssertTrue(ActivityHistoryExporter.exportCSV([items[1]]).contains("'\r-inject targetToken"))
    }

    func testCrashSafeMigrationPreservesExistingBackupAndRecoversIncompleteUpgrade() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-crashmig-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }
        try SecureStorage.ensureUserOnlyDirectory(tmpRoot)

        let dbURL = SecureStorage.historyDatabaseURL(root: tmpRoot)
        let bakURL = dbURL.deletingLastPathComponent().appendingPathComponent("history.v2.bak")
        // Simulate an untouched v2 backup left by an interrupted prior migration attempt
        let sentinelData = Data("SENTINEL_V2_BACKUP".utf8)
        try SecureStorage.writeUserOnlyFile(sentinelData, to: bakURL)

        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open(dbURL.path, &rawDB), SQLITE_OK)
        let partialSQL = """
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE events (
                id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, record_kind TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL, completed_ms INTEGER, duration REAL,
                agent TEXT NOT NULL, session_id TEXT NOT NULL, working_dir TEXT,
                category TEXT NOT NULL, tool_name TEXT NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL,
                arguments_summary TEXT, status TEXT NOT NULL, source TEXT NOT NULL, severity INTEGER NOT NULL,
                is_blocked INTEGER NOT NULL, rule_id TEXT, incident_id TEXT, executable TEXT,
                domain TEXT, endpoint TEXT, destination_class TEXT, mcp_tool TEXT,
                exit_code INTEGER, error_message TEXT, process_id INTEGER, file_ops_json TEXT, model_json TEXT
            );
            CREATE VIRTUAL TABLE events_fts USING fts5(event_id UNINDEXED, title, summary, arguments_summary, tool_name, working_dir, executable, domain, endpoint, mcp_tool, file_paths);
            INSERT INTO schema_meta(key, value) VALUES ('fts_rowid', '1');
            INSERT INTO events (id, idempotency_key, record_kind, timestamp_ms, agent, session_id, category, tool_name, title, summary, status, source, severity, is_blocked)
            VALUES ('ev-crash-1', 'kc-1', 'tool_call', 1785000000000, 'codex', 'sess-crash', 'shell', 'shell', 'Ran cmd', 'recoveryToken', 'completed', 'session_log', 0, 0);
            PRAGMA user_version = 2;
        """
        XCTAssertEqual(sqlite3_exec(rawDB, partialSQL, nil, nil, nil), SQLITE_OK)
        sqlite3_close(rawDB)

        XCTAssertEqual(sqlite3_open(dbURL.path, &rawDB), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(rawDB, "CREATE TRIGGER fail_migration BEFORE INSERT ON schema_meta WHEN NEW.key = 'fts_external_v3' BEGIN SELECT RAISE(ABORT, 'migration fault'); END;", nil, nil, nil), SQLITE_OK)
        sqlite3_close(rawDB)
        XCTAssertThrowsError(try HistoryStore(databaseURL: dbURL))
        XCTAssertEqual(try Data(contentsOf: bakURL), sentinelData)
        XCTAssertEqual(sqlite3_open(dbURL.path, &rawDB), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(rawDB, "DROP TRIGGER fail_migration;", nil, nil, nil), SQLITE_OK)
        sqlite3_close(rawDB)
        let store = try HistoryStore(databaseURL: dbURL)
        XCTAssertFalse(FileManager.default.fileExists(atPath: bakURL.path), "Temporary migration copy must be removed after verified recovery")
        XCTAssertEqual(store.query(ActivityHistoryQuery(searchText: "recoveryToken")).totalMatchingCount, 1)
        XCTAssertEqual(store.querySessions(agent: .codex).map(\.sessionID), ["sess-crash"])
        XCTAssertTrue(store.verifySearchIntegrity())
    }
}
