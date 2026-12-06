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

    func testActivityPreferencesPersistInUserDefaults() {
        let suiteName = "com.agentstats.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let prefs1 = ActivityPreferences(defaults: defaults)
        prefs1.recentLimit = .fifty
        prefs1.sortOrder = .failuresFirst
        prefs1.groupBy = .project
        prefs1.density = .compact
        prefs1.showActivityGraph = false
        prefs1.showCPURAM = true
        prefs1.agentFilter = .claudeCode
        prefs1.toggleField(.sessionID)

        let prefs2 = ActivityPreferences(defaults: defaults)
        XCTAssertEqual(prefs2.recentLimit, .fifty)
        XCTAssertEqual(prefs2.sortOrder, .failuresFirst)
        XCTAssertEqual(prefs2.groupBy, .project)
        XCTAssertEqual(prefs2.density, .compact)
        XCTAssertFalse(prefs2.showActivityGraph)
        XCTAssertTrue(prefs2.showCPURAM)
        XCTAssertEqual(prefs2.agentFilter, .claudeCode)
        XCTAssertFalse(prefs2.isVisible(.sessionID))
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
}
