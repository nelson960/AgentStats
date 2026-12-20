import XCTest
@testable import AgentStatsCore

final class FileWatcherAndPreferencesTests: XCTestCase {
    func testJSONLTailerDetectsAppendedLinesAndTruncation() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-tail-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let logURL = tmpDir.appendingPathComponent("events.jsonl")
        final class LineBox: @unchecked Sendable {
            private let lock = NSLock()
            private var lines: [String] = []
            func append(_ newLines: [String]) -> Int {
                lock.lock()
                defer { lock.unlock() }
                lines.append(contentsOf: newLines)
                return lines.count
            }
            func snapshot() -> [String] {
                lock.lock()
                defer { lock.unlock() }
                return lines
            }
        }

        let box = LineBox()
        let expectationFirst = expectation(description: "Receive first two lines")
        let expectationAppended = expectation(description: "Receive appended line")
        let expectationReplaced = expectation(description: "Receive line from replaced file")
        let expectationDirectoryReplaced = expectation(description: "Receive line from replaced parent directory")

        let tailer = JSONLTailer(fileURL: logURL, startFromBeginning: true) { lines in
            let count = box.append(lines)
            if count == 2 {
                expectationFirst.fulfill()
            } else if lines.contains("{\"id\":3}") {
                expectationAppended.fulfill()
            } else if lines.contains("{\"id\":4}") {
                expectationReplaced.fulfill()
            } else if lines.contains("{\"id\":5}") {
                expectationDirectoryReplaced.fulfill()
            }
        }
        tailer.start()

        try "{\"id\":1}\n{\"id\":2}\n".write(to: logURL, atomically: true, encoding: .utf8)
        wait(for: [expectationFirst], timeout: 3.0)

        let handle = try FileHandle(forWritingTo: logURL)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("{\"id\":3}\n".utf8))
        try handle.close()
        wait(for: [expectationAppended], timeout: 3.0)

        try "{\"id\":4}\n".write(to: logURL, atomically: true, encoding: .utf8)
        wait(for: [expectationReplaced], timeout: 3.0)

        let retiredDirectory = tmpDir.appendingPathExtension("retired")
        defer { try? FileManager.default.removeItem(at: retiredDirectory) }
        try FileManager.default.moveItem(at: tmpDir, to: retiredDirectory)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        try "{\"id\":5}\n".write(to: logURL, atomically: true, encoding: .utf8)
        wait(for: [expectationDirectoryReplaced], timeout: 3.0)
        tailer.stop()
        XCTAssertEqual(box.snapshot(), ["{\"id\":1}", "{\"id\":2}", "{\"id\":3}", "{\"id\":4}", "{\"id\":5}"])
    }

    func testResumedCodexRolloutOutsideRecentDaysIsDiscoveredAndTailed() throws {
        let root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("agentstats-resumed-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let oldDay = root.appendingPathComponent("2000/01/01", isDirectory: true)
        let today = root.appendingPathComponent("2026/12/17", isDirectory: true)
        try FileManager.default.createDirectory(at: oldDay, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: today, withIntermediateDirectories: true)
        let rollout = oldDay.appendingPathComponent("rollout-2000-01-01-resumed.jsonl")
        try "{\"id\":1}\n".write(to: rollout, atomically: true, encoding: .utf8)
        let now = Date()
        try FileManager.default.setAttributes([.modificationDate: now.addingTimeInterval(-90 * 86_400)], ofItemAtPath: oldDay.path)
        try FileManager.default.setAttributes([.modificationDate: now], ofItemAtPath: rollout.path)
        let files = ModelTranscriptReader.recentCodexSessionFiles(in: root, cutoff: now.addingTimeInterval(-86_400))
        let expectedPath = ProtectedPaths.canonicalize(rollout.path)
        XCTAssertEqual(files.map { ProtectedPaths.canonicalize($0.url.path) }, [expectedPath])
        let initial = expectation(description: "Resumed rollout attached")
        let appended = expectation(description: "New event from old rollout")
        let monitor = DirectoryJSONLMonitor(directoryURL: today) { url, lines, archived in
            XCTAssertEqual(ProtectedPaths.canonicalize(url.path), expectedPath)
            XCTAssertTrue(archived)
            if lines.contains("{\"id\":1}") { initial.fulfill() }
            if lines.contains("{\"id\":2}") { appended.fulfill() }
        }
        defer { monitor.stop() }
        monitor.start()
        monitor.updateResumedFiles(files.map { ($0.url, $0.modified) })
        wait(for: [initial], timeout: 3)
        let handle = try FileHandle(forWritingTo: rollout)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data("{\"id\":2}\n".utf8))
        try handle.close()
        wait(for: [appended], timeout: 3)
    }

    func testActivityPreferencesPersistInUserDefaults() {
        let suiteName = "com.agentstats.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let prefs1 = ActivityPreferences(defaults: defaults)
        XCTAssertEqual(prefs1.detailedRetentionDays, 60)
        defaults.set(90, forKey: "agentstats.detailedRetentionDays")
        XCTAssertEqual(ActivityPreferences(defaults: defaults).detailedRetentionDays, 60)
        prefs1.detailedRetentionDays = 30
        prefs1.recentLimit = .fifty
        prefs1.sortOrder = .failuresFirst
        prefs1.groupBy = .project
        prefs1.density = .compact
        prefs1.showActivityGraph = false
        prefs1.showCPURAM = true
        prefs1.agentFilter = .claudeCode
        prefs1.appearance = .dark
        prefs1.toggleField(.sessionID)

        let prefs2 = ActivityPreferences(defaults: defaults)
        XCTAssertEqual(prefs2.detailedRetentionDays, 30)
        XCTAssertEqual(prefs2.recentLimit, .fifty)
        XCTAssertEqual(prefs2.sortOrder, .failuresFirst)
        XCTAssertEqual(prefs2.groupBy, .project)
        XCTAssertEqual(prefs2.density, .compact)
        XCTAssertFalse(prefs2.showActivityGraph)
        XCTAssertTrue(prefs2.showCPURAM)
        XCTAssertEqual(prefs2.agentFilter, .claudeCode)
        XCTAssertEqual(prefs2.appearance, .dark)
        XCTAssertFalse(prefs2.isVisible(.sessionID))

        prefs2.appearance = .light
        XCTAssertEqual(ActivityPreferences(defaults: defaults).appearance, .light)
    }

    func testEventCollectorIgnoresCodexSessionLogsWhenDisabled() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-collector-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let spoolDir = tmpDir.appendingPathComponent("spool", isDirectory: true)
        let codexRoot = tmpDir.appendingPathComponent("codex-sessions", isDirectory: true)

        let df = DateFormatter()
        df.calendar = Calendar(identifier: .gregorian)
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        let parts = df.string(from: Date()).split(separator: "-")
        let todayCodexDir = codexRoot
            .appendingPathComponent(String(parts[0]), isDirectory: true)
            .appendingPathComponent(String(parts[1]), isDirectory: true)
            .appendingPathComponent(String(parts[2]), isDirectory: true)
        try FileManager.default.createDirectory(at: todayCodexDir, withIntermediateDirectories: true)

        let nowISO = ISO8601DateFormatter().string(from: Date())
        let rolloutFile = todayCodexDir.appendingPathComponent("rollout-test.jsonl")
        let rolloutLine = #"{"timestamp":""# + nowISO + #"","type":"response_item","payload":{"type":"function_call","name":"exec_command","call_id":"call_1","arguments":"{\"cmd\":\"echo hi\"}"}}"#
        try (rolloutLine + "\n").write(to: rolloutFile, atomically: true, encoding: .utf8)

        let store = EventStore()
        let collector = EventCollector(
            eventStore: store,
            spoolDirectory: spoolDir,
            codexSessionsRoot: codexRoot,
            codexSessionMonitoringEnabled: false,
            onBatchIngested: {}
        )
        collector.start()
        try await Task.sleep(nanoseconds: 200_000_000)

        var snap = await store.snapshot()
        XCTAssertNil(snap.lastActivityAtByAgent[.codex])
        XCTAssertEqual(snap.totalCallsToday, 0)

        collector.setCodexSessionMonitoringEnabled(true)
        try await Task.sleep(nanoseconds: 350_000_000)

        snap = await store.snapshot()
        XCTAssertNotNil(snap.lastActivityAtByAgent[.codex])
        XCTAssertEqual(snap.totalCallsToday, 1)

        collector.stop()
    }

    func testSessionLogAvailabilityAndHealthSummariesDistinction() async throws {
        let home = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-health-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }

        XCTAssertTrue(ModelTranscriptReader.availableSessionLogAgents(in: home).isEmpty)

        // Create Claude subagent jsonl + Antigravity transcript + Codex rollout log
        let claudeSub = home.appendingPathComponent(".claude/projects/proj/sess1/subagents", isDirectory: true)
        try FileManager.default.createDirectory(at: claudeSub, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: claudeSub.appendingPathComponent("agent-1.jsonl"))

        let agLogs = home.appendingPathComponent(".gemini/antigravity/brain/conv-1/.system_generated/logs", isDirectory: true)
        try FileManager.default.createDirectory(at: agLogs, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: agLogs.appendingPathComponent("transcript.jsonl"))

        let codexDay = home.appendingPathComponent(".codex/sessions/2026/12/12", isDirectory: true)
        try FileManager.default.createDirectory(at: codexDay, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: codexDay.appendingPathComponent("rollout-1.jsonl"))

        let available = ModelTranscriptReader.availableSessionLogAgents(in: home)
        XCTAssertEqual(available, [.claudeCode, .antigravity, .codex])

        let store = EventStore()
        let t0 = Date()
        await store.ingest(
            HookEnvelope(
                receivedAt: t0,
                agent: .claudeCode,
                hookEvent: "PreToolUse",
                phase: .toolStart,
                sessionID: "s-claude",
                toolCallID: "c1",
                toolName: "Bash",
                source: .harnessHook
            ),
            now: t0
        )
        let snap = await store.snapshot(now: t0)
        let summaries = AgentDiscovery.buildHealthSummaries(
            snapshot: snap,
            processSnapshots: [:],
            integrationStatuses: [.claudeCode: .installed, .codex: .notInstalled, .antigravity: .installed],
            sessionLogAgents: [.claudeCode, .codex]
        )
        let claudeSummary = try XCTUnwrap(summaries.first { $0.agent == .claudeCode })
        XCTAssertEqual(claudeSummary.hookStatus, .installed)
        XCTAssertNotNil(claudeSummary.lastHookEventAt)
        XCTAssertTrue(claudeSummary.sessionLogAvailable)

        let agSummary = try XCTUnwrap(summaries.first { $0.agent == .antigravity })
        XCTAssertEqual(agSummary.hookStatus, .installed)
        XCTAssertNil(agSummary.lastHookEventAt)
        XCTAssertFalse(agSummary.sessionLogAvailable)

        let codexSummary = try XCTUnwrap(summaries.first { $0.agent == .codex })
        XCTAssertEqual(codexSummary.hookStatus, .notInstalled)
        XCTAssertNil(codexSummary.lastHookEventAt)
        XCTAssertTrue(codexSummary.sessionLogAvailable)
    }

    func testLegacyObservationPreferenceMigratesWithoutCouplingExtensions() throws {
        let suite = "agentstats.observation.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        defaults.set(true, forKey: "agentstats.hasEnabledOSProtection")
        let prefs = ActivityPreferences(defaults: defaults)
        XCTAssertTrue(prefs.hasObservedEndpointSecurity)
        XCTAssertTrue(prefs.hasObservedNetworkFilter)
        XCTAssertNil(defaults.object(forKey: "agentstats.hasEnabledOSProtection"))
        prefs.hasObservedNetworkFilter = false
        let restored = ActivityPreferences(defaults: defaults)
        XCTAssertTrue(restored.hasObservedEndpointSecurity)
        XCTAssertFalse(restored.hasObservedNetworkFilter)
    }

    func testOptionBDisabledAgentsHideEverywhereStopIngestionAndPersistObservationFlags() async throws {
        let suite = "agentstats.optionb.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let prefs = ActivityPreferences(defaults: defaults)
        XCTAssertFalse(prefs.hasObservedEndpointSecurity)
        XCTAssertFalse(prefs.hasObservedNetworkFilter)
        prefs.hasObservedEndpointSecurity = true
        XCTAssertTrue(ActivityPreferences(defaults: defaults).hasObservedEndpointSecurity)
        XCTAssertFalse(ActivityPreferences(defaults: defaults).hasObservedNetworkFilter)
        prefs.hasObservedNetworkFilter = true
        prefs.hasObservedEndpointSecurity = false
        XCTAssertFalse(ActivityPreferences(defaults: defaults).hasObservedEndpointSecurity)
        XCTAssertTrue(ActivityPreferences(defaults: defaults).hasObservedNetworkFilter)
        XCTAssertEqual(
            AgentFilterOption.visibleCases(disabledAgents: [.codex]),
            [.all, .claudeCode, .antigravity]
        )

        let now = Date()
        let store = EventStore()
        await store.ingestBatch([
            HookEnvelope(
                receivedAt: now,
                agent: .claudeCode,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "claude-1",
                toolCallID: "t1",
                toolName: "Bash",
                source: .harnessHook
            ),
            HookEnvelope(
                receivedAt: now,
                agent: .codex,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "codex-1",
                toolCallID: "t2",
                toolName: "shell",
                source: .harnessHook
            )
        ], now: now)

        let hiddenSnap = await store.snapshot(now: now, excludingAgents: [.codex])
        XCTAssertEqual(hiddenSnap.totalCallsToday, 1)
        XCTAssertEqual(hiddenSnap.recentEvents.map(\.agent), [.claudeCode])
        XCTAssertNil(hiddenSnap.sessionsByAgent[.codex])

        let restoredSnap = await store.snapshot(now: now, excludingAgents: [])
        XCTAssertEqual(restoredSnap.totalCallsToday, 2)
        XCTAssertEqual(Set(restoredSnap.recentEvents.map(\.agent)), [.claudeCode, .codex])

        let codexProc = AgentProcessSnapshot(
            agent: .codex,
            rootPIDs: [101],
            totalCPUPercent: 12.0,
            totalMemoryBytes: 512_000,
            isRunning: true
        )
        let hiddenCards = AgentDiscovery.buildAgentCards(
            snapshot: hiddenSnap,
            processSnapshots: [.codex: codexProc],
            disabledAgents: [.codex],
            now: now
        )
        XCTAssertFalse(hiddenCards.contains(where: { $0.agent == .codex }))

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-optb-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let spoolDir = tmpDir.appendingPathComponent("spools", isDirectory: true)
        let codexDir = tmpDir.appendingPathComponent("codex", isDirectory: true)
        try FileManager.default.createDirectory(at: spoolDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: codexDir, withIntermediateDirectories: true)

        let ingested = expectation(description: "Claude batch ingested")
        let collectorStore = EventStore()
        let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spoolDir)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = SpoolPaths.encodeDate
        let codexLine = String(data: try encoder.encode(HookEnvelope(
            receivedAt: now,
            agent: .codex,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "cx-ignored",
            toolCallID: "cx-1",
            toolName: "shell",
            source: .harnessHook
        )), encoding: .utf8)!
        let claudeLine = String(data: try encoder.encode(HookEnvelope(
            receivedAt: now,
            agent: .claudeCode,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "cl-seen",
            toolCallID: "cl-1",
            toolName: "Read",
            source: .harnessHook
        )), encoding: .utf8)!
        try Data((codexLine + "\n" + claudeLine + "\n").utf8).write(to: spoolFile)

        let collector = EventCollector(
            eventStore: collectorStore,
            spoolDirectory: spoolDir,
            codexSessionsRoot: codexDir,
            codexSessionMonitoringEnabled: true,
            onBatchIngested: { ingested.fulfill() }
        )
        collector.setDisabledAgents([.codex])
        collector.start()
        defer { collector.stop() }

        await fulfillment(of: [ingested], timeout: 2.0)

        let collected = await collectorStore.snapshot(now: now)
        XCTAssertEqual(collected.totalCallsToday, 1)
        XCTAssertEqual(collected.recentEvents.map(\.agent), [.claudeCode])
    }

    func testOSDropAcknowledgeBaselinePersistsRealertsOnNewDropsAndResetsOnPIDOrCounterRestart() throws {
        let suite = "agentstats.osdrops.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let prefs = ActivityPreferences(defaults: defaults)
        // Before any acknowledgement, full counts are reported
        var visible = prefs.unacknowledgedOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 426,
            esDeltaDrops: 2,
            neDeltaDrops: 1
        )
        XCTAssertEqual(visible.seqDrops, 426)
        XCTAssertEqual(visible.deltaDrops, 3)

        // Acknowledge baseline -> clears warning cleanly
        prefs.acknowledgeOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 426,
            esDeltaDrops: 2,
            neDeltaDrops: 1
        )
        visible = prefs.unacknowledgedOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 426,
            esDeltaDrops: 2,
            neDeltaDrops: 1
        )
        XCTAssertEqual(visible.seqDrops, 0)
        XCTAssertEqual(visible.deltaDrops, 0)

        // Same launch: new ES + delta drops above baseline re-trigger only the delta
        visible = prefs.unacknowledgedOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 439,
            esDeltaDrops: 4,
            neDeltaDrops: 2
        )
        XCTAssertEqual(visible.seqDrops, 13)
        XCTAssertEqual(visible.deltaDrops, 3)

        // Persists ES seq baseline across relaunch while keeping delta drop baseline fresh (0)
        let relaunchedPrefs = ActivityPreferences(defaults: defaults)
        visible = relaunchedPrefs.unacknowledgedOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 426,
            esDeltaDrops: 0,
            neDeltaDrops: 0
        )
        XCTAssertEqual(visible.seqDrops, 0)
        XCTAssertEqual(visible.deltaDrops, 0)

        // New delta drops in new launch (even <= prior launch's acknowledged count) alert immediately
        visible = relaunchedPrefs.unacknowledgedOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 430,
            esDeltaDrops: 1,
            neDeltaDrops: 1
        )
        XCTAssertEqual(visible.seqDrops, 4)
        XCTAssertEqual(visible.deltaDrops, 2)

        // When ES extension PID changes (extension restart/reboot), baseline resets automatically
        visible = relaunchedPrefs.unacknowledgedOSDropCounts(
            esExtensionPID: 99100,
            esSeqDrops: 5,
            esDeltaDrops: 0,
            neDeltaDrops: 0
        )
        XCTAssertEqual(visible.seqDrops, 5)
        XCTAssertEqual(visible.deltaDrops, 0)

        // Same PID with lower counter also resets baseline safely
        visible = relaunchedPrefs.unacknowledgedOSDropCounts(
            esExtensionPID: 98729,
            esSeqDrops: 2,
            esDeltaDrops: 0,
            neDeltaDrops: 0
        )
        XCTAssertEqual(visible.seqDrops, 2)
    }

    func testEventCollectorStopDoesNotDeadlockDuringHeavySpoolIngestion() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-stop-race-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let spoolDir = tmpDir.appendingPathComponent("spool", isDirectory: true)
        let codexDir = tmpDir.appendingPathComponent("codex", isDirectory: true)
        try FileManager.default.createDirectory(at: spoolDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: codexDir, withIntermediateDirectories: true)

        let now = Date()
        let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spoolDir)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = SpoolPaths.encodeDate
        let lines = (0..<40).map { i -> String in
            let env = HookEnvelope(
                receivedAt: now.addingTimeInterval(Double(i) * 0.001),
                agent: .claudeCode,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "stop-race-\(i)",
                toolCallID: "tc-\(i)",
                toolName: "Read",
                category: .file,
                summary: "file-\(i).swift",
                source: .harnessHook
            )
            return String(data: try! encoder.encode(env), encoding: .utf8)!
        }.joined(separator: "\n") + "\n"
        try Data(lines.utf8).write(to: spoolFile)

        // Rapidly start, trigger toggles/writes, and stop to confirm watcherLock / queue.sync / ingestCapacity never deadlock.
        for round in 0..<8 {
            let store = EventStore()
            let collector = EventCollector(
                eventStore: store,
                spoolDirectory: spoolDir,
                codexSessionsRoot: codexDir,
                codexSessionMonitoringEnabled: round % 2 == 0,
                onBatchIngested: {}
            )
            collector.start()
            collector.setDisabledAgents(round % 3 == 0 ? [.codex] : [])
            collector.setCodexSessionMonitoringEnabled(round % 2 != 0)
            collector.stop()
        }
    }
}
