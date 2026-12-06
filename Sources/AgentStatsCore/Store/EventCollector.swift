import Foundation

/// Coordinates live event ingestion from the sanitized JSONL spool and Codex session logs
/// into `EventStore`, versioned daily journals, and the rebuildable SQLite `HistoryStore`.
public final class EventCollector: @unchecked Sendable {
    public let eventStore: EventStore
    public let historyStore: HistoryStore?
    public let journalStore: JournalStore?
    public let guardPolicyStore: GuardPolicyStore?
    public let correlator: ActivityCorrelator?
    private let spoolDirectory: URL
    private let codexSessionsRoot: URL
    private let retentionDays: Int
    private let onBatchIngested: @Sendable () -> Void
    private let onSecurityIncidents: (@Sendable ([SecurityIncident], Bool) -> Void)?
    private let onHistoryChanged: (@Sendable () -> Void)?
    private let onPersistenceError: (@Sendable (String) -> Void)?

    private enum Work: Sendable {
        case startup(@Sendable () -> Void)
        case ingest([HookEnvelope], Int)
        case expireCalls(Set<AgentKind>)
        case journal([ActivityHistoryItem])
        case incidents([SecurityIncident], EventSource, Bool)
        case clear(CheckedContinuation<Void, Error>)
        case rebuild(CheckedContinuation<Void, Error>)
    }
    private let inbox: AsyncStream<Work>.Continuation
    private let ingestCapacity = DispatchSemaphore(value: 8)
    private var worker: Task<Void, Never>?
    // The session log and hook spool may deliver the same call in either order.
    private var pendingPatchDetails: [String: HookEnvelope] = [:]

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
        d.dateDecodingStrategy = SpoolPaths.decodeDate
        return d
    }()

    public init(
        eventStore: EventStore,
        historyStore: HistoryStore? = nil,
        journalStore: JournalStore? = nil,
        guardPolicyStore: GuardPolicyStore? = nil,
        correlator: ActivityCorrelator? = nil,
        spoolDirectory: URL = SpoolPaths.defaultSpoolDirectory,
        codexSessionsRoot: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".codex/sessions", isDirectory: true),
        codexSessionMonitoringEnabled: Bool = false,
        retentionDays: Int = 7,
        onBatchIngested: @escaping @Sendable () -> Void,
        onSecurityIncidents: (@Sendable ([SecurityIncident], Bool) -> Void)? = nil,
        onHistoryChanged: (@Sendable () -> Void)? = nil,
        onPersistenceError: (@Sendable (String) -> Void)? = nil
    ) {
        self.eventStore = eventStore
        self.historyStore = historyStore
        self.journalStore = journalStore
        self.guardPolicyStore = guardPolicyStore
        self.correlator = correlator
        self.spoolDirectory = spoolDirectory
        self.codexSessionsRoot = codexSessionsRoot
        self.codexSessionMonitoringEnabled = codexSessionMonitoringEnabled
        self.retentionDays = max(1, retentionDays)
        self.onBatchIngested = onBatchIngested
        self.onSecurityIncidents = onSecurityIncidents
        self.onHistoryChanged = onHistoryChanged
        self.onPersistenceError = onPersistenceError
        let (stream, inbox) = AsyncStream.makeStream(of: Work.self)
        self.inbox = inbox
        self.worker = Task(priority: .utility) { [weak self] in
            for await work in stream {
                guard let self else { break }
                await self.process(work)
            }
        }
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

    deinit {
        inbox.finish()
    }

    public func start(onHistoryReady: @escaping @Sendable () -> Void = {}) {
        inbox.yield(.startup(onHistoryReady))
        attachTodayWatchers()
        scheduleDayRolloverCheck()
    }

    public func recordJournalItems(_ items: [ActivityHistoryItem]) {
        if !items.isEmpty { inbox.yield(.journal(items)) }
    }

    public func recordTranscriptModels(_ events: [HookEnvelope]) {
        submitBatch(envelopes: events, parseErrors: 0)
    }

    public func clearAllHistory() async throws {
        try await withCheckedThrowingContinuation { inbox.yield(.clear($0)) }
    }

    public func rebuildHistory() async throws {
        try await withCheckedThrowingContinuation { inbox.yield(.rebuild($0)) }
    }

    public func expireCalls(disabledHooks: Set<AgentKind> = []) {
        inbox.yield(.expireCalls(disabledHooks))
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
        SpoolPaths.pruneOldSpoolFiles(in: spoolDirectory, retentionDays: retentionDays)
        journalStore?.prune(retentionDays: retentionDays)
        historyStore?.prune(retentionDays: retentionDays)
        attachTodayWatchers()
    }

    private func attachTodayWatchers() {
        watcherLock.lock()
        defer { watcherLock.unlock() }

        let now = Date()
        let dayKey = SpoolPaths.dayKey(for: now)
        if dayKey != currentDayKey {
            currentDayKey = dayKey

            spoolTailer?.stop()
            let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spoolDirectory)
            let tailer = JSONLTailer(
                fileURL: spoolFile,
                readCoalescingDelay: .milliseconds(4),
                onDiscardedLines: { [weak self] count in self?.submitBatch(envelopes: [], parseErrors: count) }
            ) { [weak self] lines in
                self?.handleSpoolLines(lines)
            }
            spoolTailer = tailer
            tailer.start()

            codexMonitor?.stop()
            codexMonitor = nil
            codexContextLock.withLock { codexContextsByFile.removeAll() }
        }

        if codexSessionMonitoringEnabled {
            if codexMonitor == nil {
                let parts = dayKey.split(separator: "-")
                if parts.count == 3 {
                    let todayCodexDir = codexSessionsRoot
                        .appendingPathComponent(String(parts[0]), isDirectory: true)
                        .appendingPathComponent(String(parts[1]), isDirectory: true)
                        .appendingPathComponent(String(parts[2]), isDirectory: true)
                    let previousCodexDirs = (1...retentionDays).compactMap {
                        Calendar.current.date(byAdding: .day, value: -$0, to: now)
                    }.map {
                        codexSessionsRoot.appendingPathComponent(SpoolPaths.dayKey(for: $0).replacingOccurrences(of: "-", with: "/"), isDirectory: true)
                    }
                    let dayStart = Calendar.current.startOfDay(for: now)
                    let monitor = DirectoryJSONLMonitor(directoryURL: todayCodexDir, previousDirectories: previousCodexDirs) { [weak self] fileURL, lines, archived in
                        self?.handleCodexSessionLines(fileURL: fileURL, lines: lines, archived: archived, dayStart: dayStart)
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
        submitBatch(envelopes: envelopes, parseErrors: parseErrors)
    }

    private func handleCodexSessionLines(fileURL: URL, lines: [String], archived: Bool, dayStart: Date) {
        let sessionHint = fileURL.deletingPathExtension().lastPathComponent
        var envelopes: [HookEnvelope] = []
        var parseErrors = 0

        codexContextLock.lock()
        var ctx = codexContextsByFile[fileURL] ?? CodexAdapter.SessionLogContext(sessionID: sessionHint)
        let cutoff = Date().addingTimeInterval(-Double(retentionDays) * 86_400)
        // An older rollout file may still receive events from a conversation running today.
        let patchDetailsOnly = archived && (
            ((try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.modificationDate]) as? Date)
                ?? .distantPast
        ) < dayStart
        for line in lines {
            if patchDetailsOnly && !line.contains("\"FileChange\"") && !line.contains("\"session_meta\"") && !line.contains("\"turn_context\"") { continue }
            switch codexAdapter.parseSessionLogLineWithOutcome(line, context: &ctx, codeModeOperationsSince: archived ? dayStart : nil) {
            case .envelope(let env):
                if env.phase == .toolFileDetails ? env.receivedAt > cutoff : !archived || env.receivedAt >= dayStart {
                    envelopes.append(env)
                }
            case .metadataUpdated, .ignored:
                break
            case .parseError:
                parseErrors += 1
            }
        }
        if codexContextsByFile.count >= 256 && codexContextsByFile[fileURL] == nil,
           let oldest = codexContextsByFile.keys.min(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            codexContextsByFile.removeValue(forKey: oldest)
        }
        codexContextsByFile[fileURL] = ctx
        codexContextLock.unlock()

        submitBatch(envelopes: envelopes, parseErrors: parseErrors)
    }

    private func submitBatch(envelopes: [HookEnvelope], parseErrors: Int) {
        guard !envelopes.isEmpty || parseErrors > 0 else { return }
        ingestCapacity.wait()
        if case .terminated = inbox.yield(.ingest(envelopes, parseErrors)) {
            ingestCapacity.signal()
        }
    }

    private func process(_ work: Work) async {
        do {
            switch work {
            case .startup(let onHistoryReady):
                defer { onHistoryReady() }
                SpoolPaths.pruneOldSpoolFiles(in: spoolDirectory, retentionDays: retentionDays)
                journalStore?.prune(retentionDays: retentionDays)
                historyStore?.prune(retentionDays: retentionDays)
                if let cutoff = historyStore?.historyClearedThrough {
                    await eventStore.clearToday(through: cutoff)
                }
                if let historyStore, historyStore.query(ActivityHistoryQuery(limit: 1)).totalMatchingCount == 0 {
                    try await rebuildHistoryIndex()
                }
            case .ingest(let envelopes, let errors):
                defer { ingestCapacity.signal() }
                if errors > 0 { await eventStore.recordParseError(count: errors) }
                let updated = await eventStore.ingestBatch(envelopes)
                onBatchIngested()
                try persistAndCorrelate(updated, correlate: !envelopes.allSatisfy { $0.phase == .modelUpdate })
                try await enrichPatchFiles(envelopes: envelopes, completed: updated)
            case .expireCalls(let disabledHooks):
                let updated = await eventStore.expireRunningCalls(disabledHooks: disabledHooks)
                if !disabledHooks.isEmpty || !updated.isEmpty { onBatchIngested() }
                if !updated.isEmpty {
                    try historyStore?.upsertBatch(updated.map { ActivityHistoryItem.fromToolEvent($0) })
                    onHistoryChanged?()
                }
                try historyStore?.reclaimOversizedWAL()
            case .journal(let items):
                try persistJournal(items.map { JournalRecord(item: $0) })
            case .incidents(let incidents, let source, let notify):
                try persistIncidents(incidents, source: source)
                onSecurityIncidents?(incidents, notify)
            case .clear(let completion):
                let cutoff = Date()
                do {
                    if let historyStore {
                        try historyStore.clearAllHistory(
                            spoolDirectory: spoolDirectory,
                            journalDirectory: journalStore?.directoryURL ?? spoolDirectory,
                            through: cutoff
                        )
                    } else {
                        try journalStore?.clearAll()
                    }
                    await eventStore.clearToday(through: cutoff)
                    pendingPatchDetails.removeAll()
                    correlator?.reset()
                    completion.resume()
                } catch {
                    if historyStore?.historyClearedThrough.map({ abs($0.timeIntervalSince(cutoff)) <= 0.001 }) == true {
                        await eventStore.clearToday(through: cutoff)
                        pendingPatchDetails.removeAll()
                        correlator?.reset()
                    }
                    completion.resume(throwing: error)
                }
            case .rebuild(let completion):
                do {
                    try await rebuildHistoryIndex()
                    completion.resume()
                } catch {
                    completion.resume(throwing: error)
                }
            }
        } catch {
            onPersistenceError?(error.localizedDescription)
        }
    }

    private func rebuildHistoryIndex() async throws {
        try await historyStore?.rebuildFromDirectories(
            spoolDirectory: spoolDirectory,
            journalDirectory: journalStore?.directoryURL ?? spoolDirectory,
            retentionDays: retentionDays
        )
        onHistoryChanged?()
    }

    private func persistJournal(_ records: [JournalRecord]) throws {
        let cutoff = historyStore?.historyClearedThrough ?? .distantPast
        let retained = records.filter { $0.timestamp > cutoff }
        try journalStore?.appendBatch(retained)
        try historyStore?.upsertBatch(retained.map(\.item), incidents: retained.compactMap(\.incident))
        if !retained.isEmpty { onHistoryChanged?() }
    }

    public func recordIncidents(_ incidents: [SecurityIncident], source: EventSource, shouldNotify: Bool) {
        if !incidents.isEmpty { inbox.yield(.incidents(incidents, source, shouldNotify)) }
    }

    private func persistIncidents(_ incidents: [SecurityIncident], source: EventSource) throws {
        let records = incidents.map { inc in
            let isBlocked = inc.actionState == .blockedByRule || inc.actionState == .blockedByEmergencyStop
            let item = ActivityHistoryItem(
                id: "inc-\(inc.incidentID)",
                idempotencyKey: "incident|\(inc.incidentID)",
                recordKind: .securityIncident,
                timestamp: inc.lastSeenAt,
                agent: inc.agent,
                sessionID: inc.sessionID ?? "guard",
                workingDirectory: inc.workspacePath,
                category: .other,
                toolName: inc.ruleID,
                title: inc.title,
                summary: inc.summary,
                status: isBlocked ? .cancelled : .completed,
                source: source,
                severity: inc.severity == .critical ? .critical : (inc.severity == .warning ? .warning : .notice),
                isBlocked: isBlocked,
                ruleID: inc.ruleID,
                incidentID: inc.incidentID
            )
            return JournalRecord(item: item, incident: inc)
        }
        try persistJournal(records)
    }

    private func persistAndCorrelate(_ updated: [ToolEvent], correlate: Bool) throws {
        guard !updated.isEmpty else { return }
        let items = updated.map { ActivityHistoryItem.fromToolEvent($0) }
        let sessionRecords = items.filter { $0.source == .sessionLog || $0.model != nil }.map { JournalRecord(item: $0) }
        try journalStore?.appendBatch(sessionRecords)
        try historyStore?.upsertBatch(items)

        guard correlate, let correlator else {
            onHistoryChanged?()
            return
        }
        let policy = guardPolicyStore?.load() ?? GuardPolicySnapshot.defaultPolicy()
        var emittedIncidents: [SecurityIncident] = []
        var shouldNotify = false

        for event in updated {
            let output = correlator.processToolEvent(
                event,
                policy: policy,
                isPreBlocked: event.securityBlocked,
                preMatchedRuleID: event.securityRuleID
            )
            if !output.incidentsToPersist.isEmpty {
                emittedIncidents.append(contentsOf: output.incidentsToPersist)
            }
            if output.shouldNotifyUser {
                shouldNotify = true
            }
        }

        if !emittedIncidents.isEmpty {
            try persistIncidents(emittedIncidents, source: .harnessHook)
            onSecurityIncidents?(emittedIncidents, shouldNotify)
        } else {
            onHistoryChanged?()
        }
    }

    private func enrichPatchFiles(envelopes: [HookEnvelope], completed: [ToolEvent]) async throws {
        var details: [String: HookEnvelope] = [:]
        for envelope in envelopes where envelope.phase == .toolFileDetails {
            guard let callID = envelope.toolCallID, !callID.isEmpty,
                  envelope.receivedAt > (historyStore?.historyClearedThrough ?? .distantPast) else { continue }
            let key = ActivityHistoryItem.toolKey(agent: envelope.agent, sessionID: envelope.sessionID, callID: callID)
            details[key] = envelope
            pendingPatchDetails[key] = envelope
        }
        for event in completed where event.agent == .codex && event.toolName == "apply_patch" && event.status == .completed {
            guard let callID = event.toolCallID else { continue }
            let key = ActivityHistoryItem.toolKey(agent: event.agent, sessionID: event.sessionID, callID: callID)
            if let detail = pendingPatchDetails.removeValue(forKey: key) { details[key] = detail }
        }
        if pendingPatchDetails.count > 512 {
            for (key, _) in pendingPatchDetails.sorted(by: { $0.value.receivedAt < $1.value.receivedAt })
                .prefix(pendingPatchDetails.count - 512) {
                pendingPatchDetails.removeValue(forKey: key)
            }
        }
        guard !details.isEmpty else { return }
        let updates = Array(details.values)
        await eventStore.enrichPatchFiles(updates)
        onBatchIngested()
        if let enriched = try historyStore?.enrichCodexPatchFiles(updates), !enriched.isEmpty {
            try journalStore?.appendBatch(enriched.map { JournalRecord(item: $0) })
            onHistoryChanged?()
        }
    }
}
