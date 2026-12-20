import Foundation

/// Coordinates live event ingestion from the sanitized JSONL spool and Codex session logs
/// into `EventStore`, versioned daily journals, and the rebuildable SQLite `HistoryStore`.
public final class EventCollector: @unchecked Sendable {
    public let eventStore: EventStore
    public let sessionAggregator: SessionAggregator
    public let historyStore: HistoryStore?
    public let journalStore: JournalStore?
    public let guardPolicyStore: GuardPolicyStore?
    public let correlator: ActivityCorrelator?
    private let spoolDirectory: URL
    private let codexSessionsRoot: URL
    private let retentionLock = NSLock()
    private var configuredRetentionDays: Int
    private var retentionDays: Int { retentionLock.withLock { configuredRetentionDays } }
    private var lastMaintenanceAt = Date.distantPast
    private let onBatchIngested: @Sendable () -> Void
    private let onSecurityIncidents: (@Sendable ([SecurityIncident], Bool) -> Void)?
    private let onHistoryChanged: (@Sendable () -> Void)?
    private let onPersistenceError: (@Sendable (String) -> Void)?

    private struct SpoolCheckpoint: Sendable {
        let filePath: String
        let byteOffset: UInt64
        let inode: UInt64
    }

    private enum Work: Sendable {
        case startup(@Sendable () -> Void)
        case ingest([HookEnvelope], Int, SpoolCheckpoint?)
        case tokenObservations([ParsedTokenObservation])
        case scanTranscripts(URL, Date)
        case expireCalls(Set<AgentKind>)
        case journal([ActivityHistoryItem])
        case incidents([SecurityIncident], EventSource, Bool)
        case clear(CheckedContinuation<Void, Error>)
        case rebuild(CheckedContinuation<Void, Error>)
        case reconcileSessions(Set<AgentKind>, Set<String>?)
        case osObservations(ESObservationBatch?, NEFlowBatch?, [AgentKind: AgentProcessSnapshot], [OSAudioObservation], (@Sendable (Bool) -> Void)?)
        case wakePrune
        case maintenance
    }
    private let inbox: AsyncStream<Work>.Continuation
    private let ingestCapacity = DispatchSemaphore(value: 8)
    private var worker: Task<Void, Never>?
    // The session log and hook spool may deliver the same call in either order.
    private var pendingPatchDetails: [String: HookEnvelope] = [:]

    private struct PendingObservationCommit {
        let result: OSCorrelationOutput
        let sessions: [SessionRecord]
        let cursors: [OSObservationStream: OSObservationCursor]
    }
    private var pendingObservationCommit: PendingObservationCommit?
    private var lastPersistedSessions: [String: SessionRecord] = [:]
    public let osCorrelator = OSObservationCorrelator()

    private var spoolTailer: JSONLTailer?
    private var codexMonitor: DirectoryJSONLMonitor?
    private var codexContextsByFile: [URL: CodexAdapter.SessionLogContext] = [:]
    private var codexTokenWatermarks: [URL: TokenFileWatermark] = [:]
    private var collectorStartedAt: Date = Date()
    private var memoryTokenWatermarks: [String: TokenFileWatermark] = [:]
    private let codexContextLock = NSLock()
    private let watcherLock = NSLock()
    private var failedSpoolFiles: Set<String> = []
    private var codexSessionMonitoringEnabled: Bool
    private var monitoringPaused = false
    private var disabledAgents: Set<AgentKind> = []
    private var currentDayKey: String = ""
    private var isStopping = false
    private var midnightTimer: DispatchSourceTimer?
    private let codexAdapter = CodexAdapter()
    private let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = SpoolPaths.decodeDate
        return d
    }()

    public init(
        eventStore: EventStore,
        sessionAggregator: SessionAggregator = SessionAggregator(),
        historyStore: HistoryStore? = nil,
        journalStore: JournalStore? = nil,
        guardPolicyStore: GuardPolicyStore? = nil,
        correlator: ActivityCorrelator? = nil,
        spoolDirectory: URL = SpoolPaths.defaultSpoolDirectory,
        codexSessionsRoot: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".codex/sessions", isDirectory: true),
        codexSessionMonitoringEnabled: Bool = false,
        retentionDays: Int = HistoryStore.defaultDetailedRetentionDays,
        onBatchIngested: @escaping @Sendable () -> Void,
        onSecurityIncidents: (@Sendable ([SecurityIncident], Bool) -> Void)? = nil,
        onHistoryChanged: (@Sendable () -> Void)? = nil,
        onPersistenceError: (@Sendable (String) -> Void)? = nil
    ) {
        self.eventStore = eventStore
        self.sessionAggregator = sessionAggregator
        self.historyStore = historyStore
        self.journalStore = journalStore
        self.guardPolicyStore = guardPolicyStore
        self.correlator = correlator
        self.spoolDirectory = spoolDirectory
        self.codexSessionsRoot = codexSessionsRoot
        self.codexSessionMonitoringEnabled = codexSessionMonitoringEnabled
        self.configuredRetentionDays = max(1, retentionDays)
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

    public func setMonitoringPaused(_ paused: Bool) {
        watcherLock.lock()
        let changed = (monitoringPaused != paused)
        monitoringPaused = paused
        let hasStarted = !currentDayKey.isEmpty
        watcherLock.unlock()

        if changed && hasStarted {
            attachTodayWatchers()
        }
    }

    public func setDisabledAgents(_ agents: Set<AgentKind>) {
        watcherLock.lock()
        let changed = (disabledAgents != agents)
        disabledAgents = agents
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
        watcherLock.withLock { isStopping = false }
        collectorStartedAt = Date()
        inbox.yield(.startup(onHistoryReady))
        attachTodayWatchers()
        scheduleDayRolloverCheck()
    }

    public func reconcileSessions(inactiveAgents: Set<AgentKind>, liveClaudeSessionIDs: Set<String>?) {
        inbox.yield(.reconcileSessions(inactiveAgents, liveClaudeSessionIDs))
    }

    public func ingestOSObservations(
        esBatch: ESObservationBatch?,
        neBatch: NEFlowBatch?,
        processSnapshots: [AgentKind: AgentProcessSnapshot],
        audioObservations: [OSAudioObservation] = [],
        onCommitted: (@Sendable (Bool) -> Void)? = nil
    ) {
        let hasProcesses = esBatch.map { !$0.processEvents.isEmpty } ?? false
        let hasFiles = esBatch.map { !$0.fileEvents.isEmpty } ?? false
        let hasSecurity = esBatch.map { !$0.securityEvents.isEmpty } ?? false
        let hasFlows = neBatch.map { !$0.flows.isEmpty } ?? false
        let hasAudio = !audioObservations.isEmpty
        guard hasProcesses || hasFiles || hasSecurity || hasFlows || hasAudio else {
            onCommitted?(true)
            return
        }
        if case .terminated = inbox.yield(.osObservations(esBatch, neBatch, processSnapshots, audioObservations, onCommitted)) {
            onCommitted?(false)
        }
    }

    public func recordJournalItems(_ items: [ActivityHistoryItem]) {
        if !items.isEmpty { inbox.yield(.journal(items)) }
    }

    public func recordTranscriptModels(_ events: [HookEnvelope]) {
        submitBatch(envelopes: events, parseErrors: 0)
    }

    public func recordTokenObservations(_ observations: [ParsedTokenObservation]) {
        guard !observations.isEmpty else { return }
        inbox.yield(.tokenObservations(observations))
    }

    public func scanTranscriptTokens(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        now: Date = Date()
    ) {
        inbox.yield(.scanTranscripts(homeDirectory, now))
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
        let (tailer, monitor): (JSONLTailer?, DirectoryJSONLMonitor?) = watcherLock.withLock {
            isStopping = true
            currentDayKey = ""
            let t = spoolTailer
            let m = codexMonitor
            spoolTailer = nil
            codexMonitor = nil
            return (t, m)
        }
        // Stop watchers outside watcherLock so tailer queues waiting on submitBatch / worker
        // cannot AB-BA deadlock with EventCollector.worker acquiring watcherLock.
        tailer?.stop()
        monitor?.stop()
    }

    public func setRetentionDays(_ days: Int) {
        retentionLock.withLock { configuredRetentionDays = max(1, days) }
        inbox.yield(.wakePrune)
    }

    public func handleSystemWake() {
        inbox.yield(.wakePrune)
        attachTodayWatchers()
    }

    private func attachTodayWatchers() {
        var tailersToStop: [JSONLTailer] = []
        var monitorsToStop: [DirectoryJSONLMonitor] = []
        defer {
            // Stop replaced watchers outside watcherLock to avoid AB-BA deadlocks during rollover or toggle.
            for tailer in tailersToStop { tailer.stop() }
            for monitor in monitorsToStop { monitor.stop() }
        }

        watcherLock.lock()
        defer { watcherLock.unlock() }
        guard !isStopping else { return }

        let now = Date()
        let dayKey = SpoolPaths.dayKey(for: now)
        if dayKey != currentDayKey {
            currentDayKey = dayKey

            if let existing = spoolTailer {
                tailersToStop.append(existing)
            }
            let spoolFile = SpoolPaths.spoolFileURL(for: now, in: spoolDirectory)
            let savedCheckpoint = historyStore?.checkpoint(for: spoolFile.path)
            let tailer = JSONLTailer(
                fileURL: spoolFile,
                initialOffset: savedCheckpoint?.byteOffset ?? 0,
                initialInode: savedCheckpoint?.inode,
                readCoalescingDelay: .milliseconds(4),
                onDiscardedLines: { [weak self] count in self?.submitBatch(envelopes: [], parseErrors: count) },
                onBatch: { [weak self] lines, endOffset, inode in
                    let cp = SpoolCheckpoint(filePath: spoolFile.path, byteOffset: endOffset, inode: inode)
                    self?.handleSpoolLines(lines, checkpoint: cp)
                }
            )
            spoolTailer = tailer
            tailer.start()

            if let existingMonitor = codexMonitor {
                monitorsToStop.append(existingMonitor)
            }
            codexMonitor = nil
            codexContextLock.withLock {
                codexContextsByFile.removeAll()
                codexTokenWatermarks.removeAll()
            }
        }

        if codexSessionMonitoringEnabled && !monitoringPaused && !disabledAgents.contains(.codex) {
            if codexMonitor == nil {
                let parts = dayKey.split(separator: "-")
                if parts.count == 3 {
                    let todayCodexDir = codexSessionsRoot
                        .appendingPathComponent(String(parts[0]), isDirectory: true)
                        .appendingPathComponent(String(parts[1]), isDirectory: true)
                        .appendingPathComponent(String(parts[2]), isDirectory: true)
                    let previousCodexDirs = (1...min(retentionDays, 7)).compactMap {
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
            if let existingMonitor = codexMonitor {
                monitorsToStop.append(existingMonitor)
            }
            codexMonitor = nil
            codexContextLock.withLock {
                codexContextsByFile.removeAll()
                codexTokenWatermarks.removeAll()
            }
        }
    }

    private func scheduleDayRolloverCheck() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in
            self?.attachTodayWatchers()
            self?.inbox.yield(.maintenance)
        }
        midnightTimer = timer
        timer.resume()
    }

    private func handleSpoolLines(_ lines: [String], checkpoint: SpoolCheckpoint? = nil) {
        let disabled = watcherLock.withLock { disabledAgents }
        var envelopes: [HookEnvelope] = []
        var parseErrors = 0
        envelopes.reserveCapacity(lines.count)
        for line in lines {
            guard let data = line.data(using: .utf8),
                  let env = try? decoder.decode(HookEnvelope.self, from: data) else {
                parseErrors += 1
                continue
            }
            if !disabled.contains(env.agent) {
                envelopes.append(env)
            }
        }
        submitBatch(envelopes: envelopes, parseErrors: parseErrors, checkpoint: checkpoint)
    }

    private func handleCodexSessionLines(fileURL: URL, lines: [String], archived: Bool, dayStart: Date) {
        guard !watcherLock.withLock({ monitoringPaused }) else { return }
        let sessionHint = AdapterHelpers.canonicalCodexFallbackSessionID(
            fromFilename: fileURL.deletingPathExtension().lastPathComponent
        )
        var envelopes: [HookEnvelope] = []
        var tokenObservations: [ParsedTokenObservation] = []
        var parseErrors = 0

        codexContextLock.lock()
        var ctx = codexContextsByFile[fileURL] ?? CodexAdapter.SessionLogContext(sessionID: sessionHint)
        var tokWM = codexTokenWatermarks[fileURL] ?? TokenFileWatermark(filePath: fileURL.path)
        let cutoff = Date().addingTimeInterval(-Double(retentionDays) * 86_400)
        // An older rollout file may still receive events from a conversation running today.
        let patchDetailsOnly = archived && (
            ((try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.modificationDate]) as? Date)
                ?? .distantPast
        ) < dayStart
        for line in lines {
            autoreleasepool {
                if !patchDetailsOnly && line.contains("\"token_count\""),
                   let data = line.data(using: .utf8),
                   let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   (json["type"] as? String)?.lowercased() == "event_msg",
                   let payload = json["payload"] as? [String: Any],
                   (payload["type"] as? String)?.lowercased() == "token_count" {
                    let ts = AdapterHelpers.parseISO8601(json["timestamp"] as? String) ?? Date()
                    if let obs = TokenNormalizer.parseCodexTokenCount(payload: payload, timestamp: ts, context: ctx, watermark: &tokWM) {
                        tokenObservations.append(obs)
                    }
                }
                if patchDetailsOnly && !line.contains("\"FileChange\"") && !line.contains("\"session_meta\"") && !line.contains("\"turn_context\"") { return }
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
        }
        if codexContextsByFile.count >= 256 && codexContextsByFile[fileURL] == nil,
           let oldest = codexContextsByFile.keys.min(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            codexContextsByFile.removeValue(forKey: oldest)
            codexTokenWatermarks.removeValue(forKey: oldest)
        }
        codexContextsByFile[fileURL] = ctx
        codexTokenWatermarks[fileURL] = tokWM
        codexContextLock.unlock()

        submitBatch(envelopes: envelopes, parseErrors: parseErrors)
        recordTokenObservations(tokenObservations)
    }

    private func submitBatch(envelopes: [HookEnvelope], parseErrors: Int, checkpoint: SpoolCheckpoint? = nil) {
        guard !envelopes.isEmpty || parseErrors > 0 || checkpoint != nil else { return }
        while ingestCapacity.wait(timeout: .now() + .milliseconds(50)) == .timedOut {
            if watcherLock.withLock({ isStopping }) { return }
        }
        if watcherLock.withLock({ isStopping }) {
            ingestCapacity.signal()
            return
        }
        if case .terminated = inbox.yield(.ingest(envelopes, parseErrors, checkpoint)) {
            ingestCapacity.signal()
        }
    }

    private func process(_ work: Work) async {
        do {
            switch work {
            case .startup(let onHistoryReady):
                defer { onHistoryReady() }
                if let cutoff = historyStore?.historyClearedThrough {
                    await eventStore.clearToday(through: cutoff)
                }
                if let historyStore {
                    let journalDir = journalStore?.directoryURL
                        ?? SecureStorage.journalDirectory(root: historyStore.databaseURL.deletingLastPathComponent())
                    if try await historyStore.recoverAndRetireJournalsIfNeeded(journalDirectory: journalDir, retentionDays: retentionDays) > 0 {
                        onHistoryChanged?()
                    }
                }
                await runRetentionAndSpoolSweep()
                if let historyStore {
                    try historyStore.finalizeStaleSessionsOnStartup()
                    if historyStore.query(ActivityHistoryQuery(limit: 1)).totalMatchingCount == 0 {
                        try await rebuildHistoryIndex()
                    }
                    do { try historyStore.removeLegacyHistoryBackups() }
                    catch { onPersistenceError?(error.localizedDescription) }
                    let recentInvs = historyStore.queryModelInvocations(limit: 64)
                    let savedSessions = historyStore.querySessions(limit: 200)
                    let totals = historyStore.queryUntruncatedTokenTotals(now: Date())
                    let startOfDay = Calendar(identifier: .gregorian).startOfDay(for: Date())
                    let maxRecent = eventStore.maxRecentEvents
                    let todayHydration = historyStore.queryTodayToolCallHydration(
                        since: startOfDay,
                        recentLimit: maxRecent
                    )
                    var hydratedAny = false
                    if !recentInvs.isEmpty || !totals.lifetimeByAgent.isEmpty {
                        await sessionAggregator.hydrate(invocations: recentInvs, sessions: savedSessions)
                        await sessionAggregator.applyAuthoritativeDatabaseTotals(totals)
                        let aggSnap = await sessionAggregator.snapshot(sessions: Dictionary(grouping: savedSessions, by: \.agent))
                        let reconciledSessions: [SessionRecord] = savedSessions.compactMap { session in
                            let key = session.id
                            let direct = aggSnap.directTokensBySession[key] ?? session.directTokens
                            let descendant = aggSnap.descendantTokensBySession[key] ?? session.descendantTokens
                            let tree = aggSnap.treeTotalTokensBySession[key] ?? direct ?? session.treeTotalTokens
                            guard direct != session.directTokens ||
                                    descendant != session.descendantTokens ||
                                    tree != session.treeTotalTokens else {
                                return nil
                            }
                            return SessionRecord(
                                sessionID: session.sessionID,
                                agent: session.agent,
                                rootSessionID: session.rootSessionID,
                                parentSessionID: session.parentSessionID,
                                isSubagent: session.isSubagent,
                                forkedFromSessionID: session.forkedFromSessionID,
                                resumedFromSessionID: session.resumedFromSessionID,
                                surface: session.surface,
                                workspacePath: session.workspacePath,
                                gitBranch: session.gitBranch,
                                sandboxPolicy: session.sandboxPolicy,
                                approvalMode: session.approvalMode,
                                lifecycleState: session.lifecycleState,
                                startedAt: session.startedAt,
                                endedAt: session.endedAt,
                                lastActivityAt: session.lastActivityAt,
                                sourceStatuses: session.sourceStatuses,
                                directTokens: direct,
                                descendantTokens: descendant,
                                treeTotalTokens: tree,
                                directCallCount: session.directCallCount,
                                descendantCallCount: session.descendantCallCount
                            )
                        }
                        if !reconciledSessions.isEmpty {
                            try? historyStore.upsertSessions(reconciledSessions)
                        }
                        await eventStore.updateTokenAggregation(aggSnap)
                        hydratedAny = true
                    }
                    if !todayHydration.categoryCountsByAgent.isEmpty
                        || !todayHydration.recentItems.isEmpty
                        || !todayHydration.lastActivityAtByAgent.isEmpty {
                        await eventStore.hydrateTodayFromHistory(todayHydration)
                        hydratedAny = true
                    }
                    if hydratedAny {
                        onBatchIngested()
                    }
                }
            case .ingest(let envelopes, let errors, let checkpoint):
                defer { ingestCapacity.signal() }
                let (disabled, paused) = watcherLock.withLock { (disabledAgents, monitoringPaused) }
                let agentFiltered = disabled.isEmpty ? envelopes : envelopes.filter { !disabled.contains($0.agent) }
                let filteredEnvelopes = paused ? agentFiltered.filter { $0.securityBlocked == true } : agentFiltered
                if errors > 0 && !paused { await eventStore.recordParseError(count: errors) }
                do {
                    if !filteredEnvelopes.isEmpty {
                        let updated = await eventStore.ingestBatch(filteredEnvelopes)
                        try persistSessionsIfChanged(await eventStore.snapshot())
                        try await persistAndCorrelate(updated, correlate: !filteredEnvelopes.allSatisfy { $0.phase == .modelUpdate })
                        try await enrichPatchFiles(envelopes: filteredEnvelopes, completed: updated)
                        onBatchIngested()
                    } else if errors > 0 && !paused {
                        onBatchIngested()
                    }
                    // Durable acknowledgement: save spool byte checkpoint ONLY when every earlier batch
                    // for this file committed contiguously and this batch succeeded.
                    if let checkpoint, !failedSpoolFiles.contains(checkpoint.filePath) {
                        try historyStore?.saveCheckpoint(
                            filePath: checkpoint.filePath,
                            byteOffset: checkpoint.byteOffset,
                            inode: checkpoint.inode
                        )
                    }
                } catch {
                    if let checkpoint {
                        failedSpoolFiles.insert(checkpoint.filePath)
                    }
                    throw error
                }
            case .tokenObservations(let observations):
                let (disabled, paused) = watcherLock.withLock { (disabledAgents, monitoringPaused) }
                guard !paused else { break }
                let filtered = disabled.isEmpty ? observations : observations.filter { !disabled.contains($0.agent) }
                try await applyTokenObservations(filtered)
            case .scanTranscripts(let home, let now):
                let (disabled, paused) = watcherLock.withLock { (disabledAgents, monitoringPaused) }
                guard !paused else { break }
                let includedAgents = Set([AgentKind.claudeCode, .codex, .antigravity]).subtracting(disabled)
                let codexFiles = includedAgents.contains(.codex)
                    ? ModelTranscriptReader.recentCodexSessionFiles(in: codexSessionsRoot, cutoff: now.addingTimeInterval(-Double(retentionDays) * 86_400))
                    : []
                let dayStart = Calendar.current.startOfDay(for: now)
                let resumed = codexFiles.filter { $0.modified >= dayStart }
                let monitor = watcherLock.withLock { codexMonitor }
                let attached = monitor?.updateResumedFiles(resumed.map { ($0.url, $0.modified) }) ?? []
                let excludedCodex = Set(resumed.filter { attached.contains($0.url) }.map { $0.url.resolvingSymlinksInPath().path })
                let scanned = ModelTranscriptReader.scanTokenObservationsWithWatermarks(
                    in: home,
                    loadWatermark: { path in
                        self.historyStore?.loadTokenWatermark(for: path) ?? self.memoryTokenWatermarks[path]
                    },
                    now: now,
                    retentionDays: retentionDays,
                    includeCodexSessions: !disabled.contains(.codex),
                    excludedCodexPaths: excludedCodex,
                    includedAgents: includedAgents,
                    codexSessionFiles: codexFiles
                )
                try await applyTokenObservations(scanned.observations, now: now)
                // Crash-safe ordering: persist token watermarks ONLY AFTER observations & sessions commit.
                for wm in scanned.watermarks {
                    memoryTokenWatermarks[wm.filePath] = wm
                }
                if !scanned.watermarks.isEmpty {
                    try? historyStore?.saveTokenWatermarks(scanned.watermarks)
                }
            case .expireCalls(let disabledHooks):
                let updated = await eventStore.expireRunningCalls(disabledHooks: disabledHooks)
                if !disabledHooks.isEmpty || !updated.isEmpty { onBatchIngested() }
                if !updated.isEmpty {
                    try historyStore?.upsertBatch(updated.map { ActivityHistoryItem.fromToolEvent($0) })
                    onHistoryChanged?()
                }
                try historyStore?.reclaimOversizedWAL()
            case .reconcileSessions(let inactiveAgents, let liveClaudeSessionIDs):
                let changed = await eventStore.reconcileSessionStates(
                    inactiveAgents: inactiveAgents,
                    liveClaudeSessionIDs: liveClaudeSessionIDs,
                    startupCatchUpCutoff: collectorStartedAt
                )
                if !changed.closedCalls.isEmpty {
                    try historyStore?.upsertBatch(changed.closedCalls.map { ActivityHistoryItem.fromToolEvent($0) })
                }
                if !changed.sessions.isEmpty {
                    try historyStore?.upsertSessions(changed.sessions)
                    for session in changed.sessions { lastPersistedSessions[session.id] = session }
                }
                if !changed.sessions.isEmpty || !changed.closedCalls.isEmpty {
                    onBatchIngested()
                    onHistoryChanged?()
                }
            case .osObservations(let esBatch, let neBatch, let processSnapshots, let audioObservations, let onCommitted):
                do {
                    guard let historyStore else {
                        throw CocoaError(.fileWriteUnknown, userInfo: [NSLocalizedDescriptionKey: "Activity history database is unavailable."])
                    }
                    try await commitPendingObservations(to: historyStore)
                    let policy = (try? guardPolicyStore?.loadValidated()) ?? GuardPolicySnapshot.defaultPolicy()
                    let persistedES = esBatch?.snapshot.instanceID != nil ? try historyStore.loadObservationCursor(for: .es) : nil
                    let persistedNE = neBatch?.snapshot.instanceID != nil ? try historyStore.loadObservationCursor(for: .ne) : nil
                    let pendingES = esBatch.map { batch in
                        guard let persistedES, batch.snapshot.instanceID == persistedES.instanceID else { return batch }
                        return ESObservationBatch(snapshot: batch.snapshot, nextSeq: batch.nextSeq, droppedBeforeSeq: batch.droppedBeforeSeq,
                            processEvents: batch.processEvents.filter { $0.seq > persistedES.sequence },
                            fileEvents: batch.fileEvents.filter { $0.seq > persistedES.sequence },
                            securityEvents: batch.securityEvents.filter { $0.seq > persistedES.sequence })
                    }
                    let pendingNE = neBatch.map { batch in
                        guard let persistedNE, batch.snapshot.instanceID == persistedNE.instanceID else { return batch }
                        return NEFlowBatch(snapshot: batch.snapshot, nextSeq: batch.nextSeq, droppedBeforeSeq: batch.droppedBeforeSeq,
                                           flows: batch.flows.filter { $0.seq > persistedNE.sequence })
                    }
                    let securityBatch: ESObservationBatch?
                    let networkBatch: NEFlowBatch?
                    if policy.isMonitoringPaused {
                        if let esBatch = pendingES {
                            let denied = esBatch.securityEvents.filter { $0.kind == "auth_denied" }
                            securityBatch = denied.isEmpty ? nil : ESObservationBatch(
                                snapshot: esBatch.snapshot, nextSeq: esBatch.nextSeq,
                                droppedBeforeSeq: esBatch.droppedBeforeSeq, securityEvents: denied
                            )
                        } else {
                            securityBatch = nil
                        }
                        networkBatch = pendingNE.map { batch in
                            NEFlowBatch(snapshot: batch.snapshot, nextSeq: batch.nextSeq, droppedBeforeSeq: batch.droppedBeforeSeq,
                                        flows: batch.flows.filter { $0.authorizationRuleID != nil })
                        }
                    } else {
                        securityBatch = pendingES
                        networkBatch = pendingNE
                    }
                    let disabled = watcherLock.withLock { disabledAgents }
                    let snapshot = await eventStore.snapshot()
                    let correlatorInstance = correlator ?? ActivityCorrelator()
                    let result = osCorrelator.process(
                        esBatch: securityBatch,
                        neBatch: networkBatch,
                        audioObservations: policy.isMonitoringPaused ? [] : audioObservations,
                        snapshot: snapshot,
                        processSnapshots: processSnapshots,
                        disabledAgents: disabled,
                        policy: policy,
                        correlator: correlatorInstance
                    )
                    let changedSessions = await eventStore.markOSObservationSessions(result.observedSessionIDsByAgent)
                    var cursors: [OSObservationStream: OSObservationCursor] = [:]
                    if let esBatch, let instance = esBatch.snapshot.instanceID {
                        cursors[.es] = OSObservationCursor(instanceID: instance, sequence: esBatch.nextSeq)
                    }
                    if let neBatch, let instance = neBatch.snapshot.instanceID {
                        cursors[.ne] = OSObservationCursor(instanceID: instance, sequence: neBatch.nextSeq)
                    }
                    pendingObservationCommit = PendingObservationCommit(result: result, sessions: changedSessions, cursors: cursors)
                    try await commitPendingObservations(to: historyStore)
                    onCommitted?(true)
                } catch {
                    onCommitted?(false)
                    throw error
                }
            case .wakePrune:
                await runRetentionAndSpoolSweep()
            case .maintenance:
                let fileBytes = historyStore.flatMap {
                    (try? FileManager.default.attributesOfItem(atPath: $0.databaseURL.path)[.size] as? NSNumber)?.uint64Value
                } ?? 0
                if Date().timeIntervalSince(lastMaintenanceAt) >= 300 ||
                    fileBytes >= HistoryStore.defaultMaxDatabaseBytes {
                    await runRetentionAndSpoolSweep()
                }
            case .journal(let items):
                try persistAuthoritativeHistory(items)
            case .incidents(let incidents, let source, let notify):
                try persistIncidents(incidents, source: source)
                onSecurityIncidents?(incidents, notify)
            case .clear(let completion):
                let cutoff = Date()
                do {
                    guard let historyStore else {
                        throw CocoaError(.fileWriteUnknown, userInfo: [NSLocalizedDescriptionKey: "Activity history database is unavailable; history was not cleared."])
                    }
                    try historyStore.clearAllHistory(
                        spoolDirectory: spoolDirectory,
                        journalDirectory: journalStore?.directoryURL ?? spoolDirectory,
                        through: cutoff
                    )
                    failedSpoolFiles.removeAll()
                    await eventStore.clearToday(through: cutoff)
                    await sessionAggregator.clearAll()
                    codexContextLock.withLock {
                        codexContextsByFile.removeAll()
                        codexTokenWatermarks.removeAll()
                    }
                    memoryTokenWatermarks.removeAll()
                    pendingPatchDetails.removeAll()
                    pendingObservationCommit = nil
                    lastPersistedSessions.removeAll()
                    correlator?.reset()
                    osCorrelator.reset()
                    completion.resume()
                } catch {
                    if historyStore?.historyClearedThrough.map({ abs($0.timeIntervalSince(cutoff)) <= 0.001 }) == true {
                        await eventStore.clearToday(through: cutoff)
                        await sessionAggregator.clearAll()
                        codexContextLock.withLock {
                            codexContextsByFile.removeAll()
                            codexTokenWatermarks.removeAll()
                        }
                        memoryTokenWatermarks.removeAll()
                        pendingPatchDetails.removeAll()
                        pendingObservationCommit = nil
                        lastPersistedSessions.removeAll()
                        correlator?.reset()
                        osCorrelator.reset()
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

    private func commitPendingObservations(to historyStore: HistoryStore) async throws {
        guard let pending = pendingObservationCommit else { return }
        // Keep the already-correlated result until its durable cursor and evidence commit together.
        try historyStore.upsertSessions(pending.sessions)
        let changed = try historyStore.upsertIncidentsAndAnchors(pending.result.incidents, source: .processObservation,
            historyItems: pending.result.historyItems, observationCursors: pending.cursors,
            corroboratedToolCallKeys: pending.result.corroboratedToolCallKeys)
        pendingObservationCommit = nil
        if !pending.result.corroboratedToolCallKeys.isEmpty {
            await eventStore.markCorroborated(toolCallKeys: pending.result.corroboratedToolCallKeys)
        }
        if !pending.sessions.isEmpty || !pending.result.corroboratedToolCallKeys.isEmpty { onBatchIngested() }
        if changed { onHistoryChanged?() }
        if !pending.result.incidents.isEmpty { onSecurityIncidents?(pending.result.incidents, pending.result.shouldNotify) }
    }

    private func rebuildHistoryIndex() async throws {
        if let historyStore {
            let journalDir = journalStore?.directoryURL
                ?? SecureStorage.journalDirectory(root: historyStore.databaseURL.deletingLastPathComponent())
            _ = try? await historyStore.recoverAndRetireJournalsIfNeeded(journalDirectory: journalDir, retentionDays: retentionDays)
            await ingestPendingSpoolFilesIfNeeded()
            try historyStore.rebuildSearchIndex()
        }
        onHistoryChanged?()
    }

    private func applyTokenObservations(_ observations: [ParsedTokenObservation], now: Date = Date()) async throws {
        guard !observations.isEmpty else { return }
        let cutoff = max(historyStore?.historyClearedThrough ?? .distantPast,
                         now.addingTimeInterval(-Double(retentionDays) * 86_400))
        let valid = observations.filter { $0.completedAt > cutoff }
        guard !valid.isEmpty else { return }

        let persisted = await sessionAggregator.ingest(valid)
        if !persisted.turns.isEmpty {
            try historyStore?.upsertUserTurns(persisted.turns)
        }
        if !persisted.invocations.isEmpty {
            try historyStore?.upsertModelInvocations(persisted.invocations)
        }
        if let historyStore, !persisted.invocations.isEmpty {
            let totals = historyStore.queryUntruncatedTokenTotals(now: now)
            await sessionAggregator.applyAuthoritativeDatabaseTotals(totals)
        }
        await eventStore.ensureTranscriptSessions(from: valid)
        let currentSnap = await eventStore.snapshot(now: now)
        let aggSnapshot = await sessionAggregator.snapshot(sessions: currentSnap.sessionsByAgent, now: now)
        await eventStore.updateTokenAggregation(aggSnapshot)

        onBatchIngested()
        let updatedSnap = await eventStore.snapshot(now: now)
        try persistSessionsIfChanged(updatedSnap)
        if !persisted.turns.isEmpty || !persisted.invocations.isEmpty {
            onHistoryChanged?()
        }
    }

    private func persistSessionsIfChanged(_ snapshot: EventStoreSnapshot) throws {
        guard let historyStore else { return }
        var dirty: [SessionRecord] = []
        let cutoff = Date().addingTimeInterval(-Double(retentionDays) * 86_400)
        for records in snapshot.sessionsByAgent.values {
            for session in records where session.lastActivityAt >= cutoff {
                if lastPersistedSessions[session.id] != session {
                    dirty.append(session)
                }
            }
        }
        if lastPersistedSessions.count > 2048 {
            let keep = Set(dirty.map(\.id))
            lastPersistedSessions = lastPersistedSessions.filter { keep.contains($0.key) }
        }
        if !dirty.isEmpty {
            try historyStore.upsertSessions(dirty)
            for session in dirty { lastPersistedSessions[session.id] = session }
        }
    }

    private func persistAuthoritativeHistory(_ items: [ActivityHistoryItem]) throws {
        let cutoff = historyStore?.historyClearedThrough ?? .distantPast
        let retained = items.filter { $0.timestamp > cutoff }
        guard !retained.isEmpty else { return }
        try historyStore?.upsertBatch(retained)
        onHistoryChanged?()
    }

    public func recordIncidents(_ incidents: [SecurityIncident], source: EventSource, shouldNotify: Bool) {
        if !incidents.isEmpty { inbox.yield(.incidents(incidents, source, shouldNotify)) }
    }

    private func persistIncidents(_ incidents: [SecurityIncident], source: EventSource) throws {
        let cutoff = historyStore?.historyClearedThrough ?? .distantPast
        let retained = incidents.filter { $0.lastSeenAt > cutoff }
        guard !retained.isEmpty else { return }
        if try historyStore?.upsertIncidentsAndAnchors(retained, source: source) == true {
            onHistoryChanged?()
        }
    }

    private func persistAndCorrelate(_ updated: [ToolEvent], correlate: Bool) async throws {
        guard !updated.isEmpty else { return }
        let items = updated.map { ActivityHistoryItem.fromToolEvent($0) }
        try historyStore?.upsertBatch(items)
        if let historyStore {
            let now = Date()
            let counts = try historyStore.queryTodayToolCallCounts(since: Calendar(identifier: .gregorian).startOfDay(for: now))
            await eventStore.reconcileTodayToolCounts(counts, now: now)
            onBatchIngested()
        }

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
            onHistoryChanged?()
        }
    }

    private func runRetentionAndSpoolSweep(now: Date = Date()) async {
        lastMaintenanceAt = now
        await ingestPendingSpoolFilesIfNeeded(now: now)
        journalStore?.prune(retentionDays: retentionDays)
        do {
            if let historyStore, FileManager.default.fileExists(atPath: spoolDirectory.path) {
                try SecureStorage.withJournalWriteLock(in: spoolDirectory) {
                    JournalStore.pruneDirectory(spoolDirectory, maxAge: TimeInterval(SpoolPaths.defaultSpoolRetentionHours) * 3600,
                        maxTotalBytes: SpoolPaths.defaultMaxSpoolBytes, canRemove: { url in
                            var info = stat()
                            guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                                  info.st_uid == geteuid(), info.st_nlink == 1 else { return false }
                            let modified = Date(timeIntervalSince1970: Double(info.st_mtimespec.tv_sec))
                            if modified < now.addingTimeInterval(-Double(retentionDays) * 86_400) { return true }
                            guard let checkpoint = historyStore.checkpoint(for: url.path) else { return false }
                            return checkpoint.inode == UInt64(info.st_ino) && checkpoint.byteOffset == UInt64(max(0, info.st_size))
                        })
                }
            }
            let cutoff = now.addingTimeInterval(-Double(retentionDays) * 86_400)
            let historyDeleted = try historyStore?.prune(retentionDays: retentionDays) == true
            let memoryChanged = await eventStore.pruneHistory(before: cutoff)
            lastPersistedSessions = lastPersistedSessions.filter { $0.value.lastActivityAt >= cutoff }
            if historyDeleted, let historyStore {
                await sessionAggregator.clearAll()
                let sessions = historyStore.querySessions(limit: 200)
                await sessionAggregator.hydrate(invocations: historyStore.queryModelInvocations(limit: 64), sessions: sessions)
                await sessionAggregator.applyAuthoritativeDatabaseTotals(historyStore.queryUntruncatedTokenTotals(now: now))
                let snapshot = await eventStore.snapshot(now: now)
                let aggregation = await sessionAggregator.snapshot(sessions: snapshot.sessionsByAgent, now: now)
                await eventStore.updateTokenAggregation(aggregation)
            }
            if memoryChanged || historyDeleted { onBatchIngested() }
            if historyDeleted { onHistoryChanged?() }
        } catch {
            onPersistenceError?(error.localizedDescription)
        }
    }

    private func ingestPendingSpoolFilesIfNeeded(now: Date = Date()) async {
        guard let historyStore else { return }
        let todayName = SpoolPaths.spoolFileURL(for: now, in: spoolDirectory).lastPathComponent
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: spoolDirectory,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .contentModificationDateKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else { return }

        let retentionCutoff = max(
            historyStore.historyClearedThrough ?? .distantPast,
            now.addingTimeInterval(-Double(max(1, retentionDays)) * 86_400)
        )
        for url in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent })
        where url.pathExtension == "jsonl" && url.lastPathComponent != todayName {
            guard let vals = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .contentModificationDateKey, .fileSizeKey]),
                  vals.isRegularFile == true,
                  vals.isSymbolicLink == false,
                  let modified = vals.contentModificationDate,
                  modified >= retentionCutoff else { continue }
            let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { continue }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_uid == geteuid(), info.st_nlink == 1 else { continue }
            let fileSize = UInt64(max(0, info.st_size))
            let inode = UInt64(info.st_ino)
            let checkpoint = historyStore.checkpoint(for: url.path)
            let startOffset = checkpoint.flatMap { $0.inode == inode && fileSize >= $0.byteOffset ? $0.byteOffset : nil } ?? 0
            guard startOffset < fileSize, (try? handle.seek(toOffset: startOffset)) != nil else { continue }
            let remaining = min(Int(fileSize - startOffset), 8 * 1024 * 1024)
            guard let data = try? handle.read(upToCount: remaining), !data.isEmpty else { continue }
            // Only acknowledge complete JSONL records; a bounded read can end inside a record.
            guard let newline = data.lastIndex(of: 0x0A) else {
                // A line larger than the read budget is malformed. Scan in bounded chunks
                // until its terminator; never acknowledge bytes of the following record.
                var scanned = startOffset + UInt64(data.count)
                while scanned < fileSize {
                    let length = Int(min(fileSize - scanned, 64 * 1024))
                    guard let more = try? handle.read(upToCount: length), !more.isEmpty else { break }
                    if let delimiter = more.firstIndex(of: 0x0A) {
                        await eventStore.recordParseError(count: 1)
                        do { try historyStore.saveCheckpoint(filePath: url.path, byteOffset: scanned + UInt64(delimiter + 1), inode: inode) }
                        catch { onPersistenceError?(error.localizedDescription) }
                        break
                    }
                    scanned += UInt64(more.count)
                }
                continue
            }
            let complete = data[...newline]
            var envelopes: [HookEnvelope] = []
            var parseErrors = 0
            for line in complete.split(separator: 0x0A) {
                if let env = try? decoder.decode(HookEnvelope.self, from: Data(line)) {
                    envelopes.append(env)
                } else {
                    parseErrors += 1
                }
            }
            if parseErrors > 0 { await eventStore.recordParseError(count: parseErrors) }
            if !envelopes.isEmpty {
                let updated = await eventStore.ingestBatch(envelopes, now: now)
                try? persistSessionsIfChanged(await eventStore.snapshot(now: now))
                do {
                    try await persistAndCorrelate(updated, correlate: !envelopes.allSatisfy { $0.phase == .modelUpdate })
                    try historyStore.saveCheckpoint(filePath: url.path, byteOffset: startOffset + UInt64(complete.count), inode: inode)
                } catch {
                    onPersistenceError?(error.localizedDescription)
                }
            } else {
                try? historyStore.saveCheckpoint(filePath: url.path, byteOffset: startOffset + UInt64(complete.count), inode: inode)
            }
        }
    }
}
