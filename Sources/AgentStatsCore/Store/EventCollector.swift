import Foundation

/// Coordinates live event ingestion from the sanitized JSONL spool and Codex session logs
/// into `EventStore`, rotating cleanly at midnight.
public final class EventCollector: @unchecked Sendable {
    public let eventStore: EventStore
    private let spoolDirectory: URL
    private let codexSessionsRoot: URL
    private let onBatchIngested: @Sendable () -> Void

    private var spoolTailer: JSONLTailer?
    private var codexMonitor: DirectoryJSONLMonitor?
    private var codexContextsByFile: [URL: CodexAdapter.SessionLogContext] = [:]
    private let codexContextLock = NSLock()
    private let watcherLock = NSLock()
    private var codexSessionMonitoringEnabled: Bool
    private var currentDayKey: String = ""
    private var midnightTimer: DispatchSourceTimer?
    private let codexAdapter = CodexAdapter()
    private let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    public init(
        eventStore: EventStore,
        spoolDirectory: URL = SpoolPaths.defaultSpoolDirectory,
        codexSessionsRoot: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".codex/sessions", isDirectory: true),
        codexSessionMonitoringEnabled: Bool = false,
        onBatchIngested: @escaping @Sendable () -> Void
    ) {
        self.eventStore = eventStore
        self.spoolDirectory = spoolDirectory
        self.codexSessionsRoot = codexSessionsRoot
        self.codexSessionMonitoringEnabled = codexSessionMonitoringEnabled
        self.onBatchIngested = onBatchIngested
    }

    public func setCodexSessionMonitoringEnabled(_ enabled: Bool) {
        watcherLock.lock()
        let changed = (codexSessionMonitoringEnabled != enabled)
        codexSessionMonitoringEnabled = enabled
        let hasStarted = !currentDayKey.isEmpty
        watcherLock.unlock()

        if changed && hasStarted {
            attachTodayWatchers()
        }
    }

    public func start() {
        SpoolPaths.pruneOldSpoolFiles(in: spoolDirectory)
        attachTodayWatchers()
        scheduleDayRolloverCheck()
    }

    public func stop() {
        midnightTimer?.cancel()
        midnightTimer = nil
        watcherLock.lock()
        spoolTailer?.stop()
        spoolTailer = nil
        codexMonitor?.stop()
        codexMonitor = nil
        currentDayKey = ""
        watcherLock.unlock()
    }

    public func handleSystemWake() {
        SpoolPaths.pruneOldSpoolFiles(in: spoolDirectory)
        attachTodayWatchers()
    }

    private func attachTodayWatchers() {
        watcherLock.lock()
        defer { watcherLock.unlock() }

        let now = Date()
        let dayKey = Self.dayString(for: now)
        if dayKey != currentDayKey {
            currentDayKey = dayKey

            spoolTailer?.stop()
            let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spoolDirectory)
            let tailer = JSONLTailer(fileURL: spoolFile, startFromBeginning: true) { [weak self] lines in
                self?.handleSpoolLines(lines)
            }
            spoolTailer = tailer
            tailer.start()

            codexMonitor?.stop()
            codexMonitor = nil
        }

        if codexSessionMonitoringEnabled {
            if codexMonitor == nil {
                let parts = dayKey.split(separator: "-")
                if parts.count == 3 {
                    let todayCodexDir = codexSessionsRoot
                        .appendingPathComponent(String(parts[0]), isDirectory: true)
                        .appendingPathComponent(String(parts[1]), isDirectory: true)
                        .appendingPathComponent(String(parts[2]), isDirectory: true)
                    let monitor = DirectoryJSONLMonitor(directoryURL: todayCodexDir) { [weak self] fileURL, lines in
                        self?.handleCodexSessionLines(fileURL: fileURL, lines: lines)
                    }
                    codexMonitor = monitor
                    monitor.start()
                }
            }
        } else {
            codexMonitor?.stop()
            codexMonitor = nil
            codexContextLock.lock()
            codexContextsByFile.removeAll()
            codexContextLock.unlock()
        }
    }

    private func scheduleDayRolloverCheck() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in
            self?.attachTodayWatchers()
        }
        midnightTimer = timer
        timer.resume()
    }

    private func handleSpoolLines(_ lines: [String]) {
        var envelopes: [HookEnvelope] = []
        var parseErrors = 0
        envelopes.reserveCapacity(lines.count)
        for line in lines {
            guard let data = line.data(using: .utf8),
                  let env = try? decoder.decode(HookEnvelope.self, from: data) else {
                parseErrors += 1
                continue
            }
            envelopes.append(env)
        }
        guard !envelopes.isEmpty || parseErrors > 0 else { return }

        let errors = parseErrors
        Task {
            if errors > 0 {
                await eventStore.recordParseError(count: errors)
            }
            if !envelopes.isEmpty {
                await eventStore.ingestBatch(envelopes)
            }
            onBatchIngested()
        }
    }

    private func handleCodexSessionLines(fileURL: URL, lines: [String]) {
        let sessionHint = fileURL.deletingPathExtension().lastPathComponent
        var envelopes: [HookEnvelope] = []
        var parseErrors = 0

        codexContextLock.lock()
        var ctx = codexContextsByFile[fileURL] ?? CodexAdapter.SessionLogContext(sessionID: sessionHint)
        for line in lines {
            switch codexAdapter.parseSessionLogLineWithOutcome(line, context: &ctx) {
            case .envelope(let env):
                envelopes.append(env)
            case .metadataUpdated, .ignored:
                break
            case .parseError:
                parseErrors += 1
            }
        }
        codexContextsByFile[fileURL] = ctx
        codexContextLock.unlock()

        guard !envelopes.isEmpty || parseErrors > 0 else { return }

        let errors = parseErrors
        Task {
            if errors > 0 {
                await eventStore.recordParseError(count: errors)
            }
            if !envelopes.isEmpty {
                await eventStore.ingestBatch(envelopes)
            }
            onBatchIngested()
        }
    }

    private static func dayString(for date: Date) -> String {
        let df = DateFormatter()
        df.calendar = Calendar(identifier: .gregorian)
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        return df.string(from: date)
    }
}
