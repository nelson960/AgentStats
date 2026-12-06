import Foundation
import AppKit
import Combine
@preconcurrency import UserNotifications
import AgentStatsCore

@MainActor
public final class AgentStatsModel: ObservableObject {
    @Published public private(set) var snapshot = EventStoreSnapshot()
    @Published public private(set) var agentCards: [AgentCardState] = []
    @Published public private(set) var healthSummaries: [AgentHealthSummary] = []
    @Published public private(set) var processSnapshots: [AgentKind: AgentProcessSnapshot] = [:]
    @Published public private(set) var integrations: [DiscoveredIntegration] = []
    @Published public private(set) var guardPolicy: GuardPolicySnapshot
    @Published public private(set) var securityIncidents: [SecurityIncident] = []
    @Published public private(set) var unresolvedAlertCount: Int = 0
    @Published public private(set) var activeExceptions: [ScopedExceptionRecord] = []
    @Published var guardTab: GuardWindowTab = .incidents
    @Published var guardIncidentTarget: String?
    @Published var guardActivityTarget: String?
    @Published private(set) var historyRevision: UInt = 0
    @Published public var pendingStopPlan: ProcessStopPlan?
    @Published public var lastStopResult: ProcessStopResult?
    @Published public var expandedInspectorAgent: AgentKind?
    @Published public var searchText: String = ""
    @Published public var lastErrorMessage: String?
    @Published private(set) var hookErrorMessage: String?
    @Published public var nowTick: Date = Date()

    public let preferences: ActivityPreferences
    public let historyStore: HistoryStore?
    public let journalStore: JournalStore
    public let guardPolicyStore: GuardPolicyStore
    public let exceptionStore: ExceptionStore
    public let correlator: ActivityCorrelator

    private let eventStore: EventStore
    private let collector: EventCollector
    private let processMonitor: ProcessMonitor
    private let installer: IntegrationInstaller
    private let integrationQueue = DispatchQueue(label: "com.agentstats.integrations", qos: .utility)
    private var activePublicSockets: Set<String> = []
    private var isSamplingProcesses = false
    private var lastTranscriptModelScan = Date.distantPast
    private var isScanningTranscriptModels = false
    private let transcriptQueue = DispatchQueue(label: "com.agentstats.transcript-models", qos: .utility)
    private var lastMonitoringHealthCheck: Date = .distantPast
    private var pendingIntegrationRefreshes = 0
    private var needsLaunchLease = true

    private var processTimer: Timer?
    private var uiTickTimer: Timer?
    private var wakeObserver: NSObjectProtocol?
    private var willTerminateObserver: NSObjectProtocol?
    private var livenessLease: AppLivenessLease?
    private var hasPreparedTermination = false
    private var knownInstalledHooks: Set<AgentKind> = []
    private var excludedFromHookRestore: Set<AgentKind> = []
    private var isStarted = false
    private var isPopoverOpen = false

    public init(preferences: ActivityPreferences = ActivityPreferences()) {
        self.preferences = preferences
        self.eventStore = EventStore()
        self.processMonitor = ProcessMonitor()
        self.installer = IntegrationInstaller()
        self.journalStore = JournalStore()
        do {
            self.historyStore = try HistoryStore()
        } catch {
            self.historyStore = nil
            self.lastErrorMessage = error.localizedDescription
        }
        self.guardPolicyStore = GuardPolicyStore()
        self.exceptionStore = ExceptionStore()
        self.guardPolicy = self.guardPolicyStore.load()
        self.correlator = ActivityCorrelator()

        let store = self.eventStore
        let weakSelfBox = WeakBox<AgentStatsModel>()
        self.collector = EventCollector(
            eventStore: store,
            historyStore: self.historyStore,
            journalStore: self.journalStore,
            guardPolicyStore: self.guardPolicyStore,
            correlator: self.correlator,
            onBatchIngested: {
                Task { @MainActor in
                    weakSelfBox.value?.scheduleSnapshotRefresh()
                }
            },
            onSecurityIncidents: { incidents, shouldNotify in
                Task { @MainActor in
                    weakSelfBox.value?.handleIncomingSecurityIncidents(incidents, shouldNotify: shouldNotify)
                }
            },
            onHistoryChanged: {
                Task { @MainActor in weakSelfBox.value?.scheduleHistoryRefresh() }
            },
            onPersistenceError: { error in
                Task { @MainActor in weakSelfBox.value?.lastErrorMessage = error }
            }
        )
        weakSelfBox.value = self

        startIfNeeded()
    }

    public func startIfNeeded() {
        guard !isStarted else { return }
        isStarted = true
        do {
            for agent in HookLifecycleCoordinator.supportedAgents {
                let status = installer.status(for: agent)
                if status == .notInstalled || status == .needsRepair("Disabled in Antigravity") {
                    try guardPolicyStore.setHooksDisabled(true, for: agent)
                }
            }
            livenessLease = try HookLifecycleCoordinator.acquireLaunchLease(guardPolicyStore: guardPolicyStore)
            needsLaunchLease = false
        } catch {
            lastErrorMessage = "Guard could not start hook enforcement. \(error.localizedDescription)"
        }
        do {
            try HookLifecycleCoordinator.restoreSuspendedHooks(installer: installer, guardPolicyStore: guardPolicyStore, preferences: preferences)
        } catch {
            hookErrorMessage = [preferences.hookCleanupError, error.localizedDescription].compactMap { $0 }.joined(separator: "\n")
        }
        refreshIntegrations()
        collector.start { [weak self] in
            Task { @MainActor in self?.refreshSecurityState() }
        }
        refreshProcessSnapshots()
        scheduleSnapshotRefresh()
        restartTimers()
        registerWakeObserver()
        registerTerminateObserver()
    }

    /// Suspends installed hooks, clears transient emergency blocks, and releases the liveness lock on quit.
    @discardableResult
    public func prepareForTermination() -> String? {
        guard !hasPreparedTermination else { return nil }
        hasPreparedTermination = true
        livenessLease?.release()
        collector.stop()
        processTimer?.invalidate()
        processTimer = nil
        uiTickTimer?.invalidate()
        uiTickTimer = nil
        defer { livenessLease = nil }
        do {
            try integrationQueue.sync {
                try HookLifecycleCoordinator.suspendOnQuit(
                    installer: installer,
                    guardPolicyStore: guardPolicyStore,
                    preferences: preferences,
                    knownInstalled: knownInstalledHooks,
                    excludedFromRestore: excludedFromHookRestore,
                    livenessLease: nil
                )
            }
            preferences.hookCleanupError = nil
            return nil
        } catch {
            let message = "The last quit left hook cleanup incomplete.\n\(error.localizedDescription)"
            preferences.hookCleanupError = message
            return message
        }
    }

    deinit {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
        if let willTerminateObserver {
            NotificationCenter.default.removeObserver(willTerminateObserver)
        }
        livenessLease?.release()
    }

    private func registerTerminateObserver() {
        guard willTerminateObserver == nil else { return }
        willTerminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.prepareForTermination()
            }
        }
    }

    private func registerWakeObserver() {
        guard wakeObserver == nil else { return }
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleSystemWake()
            }
        }
    }

    private func handleSystemWake() {
        collector.handleSystemWake()
        refreshIntegrations()
        refreshProcessSnapshots()
        scheduleSnapshotRefresh()
    }

    public func setPopoverOpen(_ open: Bool) {
        guard isPopoverOpen != open else { return }
        isPopoverOpen = open
        if open { scheduleSnapshotRefresh() }
        restartTimers()
    }

    public func refreshIntegrations() {
        guard pendingIntegrationRefreshes == 0 else { return }
        enqueueIntegrationRefresh()
    }

    private func enqueueIntegrationRefresh(
        errorPrefix: String? = nil,
        operation: (@Sendable () throws -> Void)? = nil
    ) {
        guard !hasPreparedTermination else { return }
        pendingIntegrationRefreshes += 1
        let installer = self.installer
        let policyStore = guardPolicyStore
        integrationQueue.async { [weak self] in
            var errors: [String] = []
            do {
                try operation?()
            } catch {
                errors.append([errorPrefix, error.localizedDescription].compactMap { $0 }.joined(separator: "\n"))
            }
            var suppressionFailed = false
            let integrations = AgentDiscovery.discoverIntegrations(installer: installer, policy: policyStore.load()).map { integration in
                if integration.hookStatus.isInstalled, policyStore.areHooksDisabled(for: integration.agent) {
                    return DiscoveredIntegration(agent: integration.agent, isInstalledOnSystem: integration.isInstalledOnSystem,
                        hookStatus: .needsRepair("Hook forwarding disabled"), configPath: integration.configPath)
                }
                guard integration.hookStatus == .notInstalled || integration.hookStatus == .needsRepair("Disabled in Antigravity") else {
                    return integration
                }
                do {
                    try policyStore.setHooksDisabled(true, for: integration.agent)
                } catch {
                    suppressionFailed = true
                    errors.append("Could not suspend cached \(integration.agent.displayName) hooks. \(error.localizedDescription)")
                }
                return integration
            }
            let errorMessage = errors.isEmpty ? nil : errors.joined(separator: "\n")
            let canAcquireLease = !suppressionFailed
            DispatchQueue.main.async { [weak self] in
                guard let self, !self.hasPreparedTermination else { return }
                self.pendingIntegrationRefreshes -= 1
                if let errorMessage {
                    self.hookErrorMessage = [self.preferences.hookCleanupError, errorMessage]
                        .compactMap { $0 }.joined(separator: "\n")
                } else if operation != nil {
                    self.hookErrorMessage = self.preferences.hookCleanupError
                }
                self.applyIntegrationStatus(integrations)
                if self.needsLaunchLease, self.pendingIntegrationRefreshes == 0, canAcquireLease {
                    do {
                        self.livenessLease = try HookLifecycleCoordinator.acquireLaunchLease(guardPolicyStore: policyStore)
                        self.needsLaunchLease = false
                    } catch {
                        self.lastErrorMessage = "Guard could not start hook enforcement. \(error.localizedDescription)"
                    }
                    self.refreshPolicyHealth()
                }
            }
        }
    }

    private func applyIntegrationStatus(_ discovered: [DiscoveredIntegration]) {
        integrations = discovered
        for integration in integrations {
            if integration.hookStatus.isInstalled {
                knownInstalledHooks.insert(integration.agent)
            } else if integration.hookStatus == .notInstalled || integration.hookStatus == .needsRepair("Disabled in Antigravity") {
                knownInstalledHooks.remove(integration.agent)
            }
        }
        lastMonitoringHealthCheck = Date()
        let canMonitorCodexSessions = integrations.first(where: { $0.agent == .codex })?.isInstalledOnSystem ?? false
        collector.setCodexSessionMonitoringEnabled(canMonitorCodexSessions)
        rebuildDerivedState(now: Date())
    }

    public func refreshStatus() {
        restoreSuspendedHooks()
        refreshProcessSnapshots()
        Task { @MainActor [weak self] in
            await self?.refreshSnapshotNow()
        }
    }

    private func restoreSuspendedHooks() {
        let installer = self.installer
        let policyStore = guardPolicyStore
        let preferences = self.preferences
        enqueueIntegrationRefresh(errorPrefix: "Could not restore hooks. Repair the listed configs and click Refresh.") {
            try HookLifecycleCoordinator.restoreSuspendedHooks(installer: installer, guardPolicyStore: policyStore, preferences: preferences)
        }
    }

    public func toggleInspector(for agent: AgentKind) {
        if expandedInspectorAgent == agent {
            expandedInspectorAgent = nil
        } else {
            expandedInspectorAgent = agent
            refreshProcessSnapshots()
        }
    }

    public func toggleIntegration(_ agent: AgentKind, enable: Bool) {
        if enable {
            excludedFromHookRestore.remove(agent)
        } else {
            excludedFromHookRestore.insert(agent)
        }
        let installer = self.installer
        let policyStore = guardPolicyStore
        let collector = self.collector
        let preferences = self.preferences
        enqueueIntegrationRefresh {
            if enable {
                try installer.install(for: agent)
                try policyStore.setHooksDisabled(false, for: agent)
            } else {
                preferences.saveSuspendedHookAgents(preferences.suspendedHookAgents.filter { $0 != agent })
                try policyStore.setHooksDisabled(true, for: agent)
                collector.expireCalls(disabledHooks: [agent])
                try installer.uninstall(for: agent)
            }
            preferences.saveSuspendedHookAgents(preferences.suspendedHookAgents.filter { $0 != agent })
        }
    }

    public func disableAllIntegrations() {
        // Remove All cancels automatic restoration even if a config needs manual repair.
        let agents = Set(HookLifecycleCoordinator.supportedAgents)
        excludedFromHookRestore.formUnion(agents)
        let installer = self.installer
        let policyStore = guardPolicyStore
        let collector = self.collector
        let preferences = self.preferences
        enqueueIntegrationRefresh(errorPrefix: "Some hooks could not be removed.") {
            preferences.saveSuspendedHookAgents([])
            for agent in agents {
                try policyStore.setHooksDisabled(true, for: agent)
            }
            collector.expireCalls(disabledHooks: agents)
            try installer.uninstallAll()
            preferences.hookCleanupError = nil
        }
    }

    public func clearToday() {
        Task {
            await eventStore.clearToday()
            await refreshSnapshotNow()
        }
    }

    public func clearAllHistory() {
        Task {
            do {
                try await collector.clearAllHistory()
            } catch {
                lastErrorMessage = error.localizedDescription
            }
            await refreshSnapshotNow()
            refreshSecurityState()
            historyRevision &+= 1
        }
    }

    // MARK: - Agent Guard Policy & Incident Management

    public func refreshSecurityState() {
        guardPolicy = guardPolicyStore.load()
        securityIncidents = historyStore?.queryIncidents(limit: 200) ?? []
        unresolvedAlertCount = historyStore?.unresolvedIncidentCount() ?? securityIncidents.filter { $0.status == .unresolved }.count
        activeExceptions = exceptionStore.listActive()
    }

    public func grantException(for incident: SecurityIncident, oneTimeUse: Bool) {
        guard incident.canGrantException, let resource = incident.resourceKey,
              let operation = incident.exceptionOperation else { return }
        let ttl: TimeInterval = oneTimeUse ? 300 : 14_400
        let record = ScopedExceptionRecord(
            agent: incident.agent,
            sessionID: incident.sessionID,
            operation: operation,
            resourcePath: resource,
            ruleID: incident.ruleID,
            expiresAt: Date().addingTimeInterval(ttl),
            oneTimeUse: oneTimeUse
        )
        do {
            try exceptionStore.add(record)
            recordUserControlAudit(
                agent: incident.agent,
                title: oneTimeUse ? "Granted one-time exception" : "Granted session exception",
                summary: "\(incident.ruleID) · \(resource)"
            )
            try historyStore?.updateIncidentStatus(incidentID: incident.incidentID, status: .resolved)
            refreshSecurityState()
        } catch {
            refreshSecurityState()
            lastErrorMessage = error.localizedDescription
        }
    }

    public func removeException(id: String) {
        exceptionStore.remove(id: id)
        refreshSecurityState()
    }

    // MARK: - Verified Process Control & Emergency Stop

    public func prepareStopPlan(
        scope: StopScope,
        agent: AgentKind? = nil,
        singleProcess: ObservedProcess? = nil
    ) {
        pendingStopPlan = ProcessControl.buildPlan(
            scope: scope,
            agent: agent,
            snapshots: processSnapshots,
            singleProcess: singleProcess
        )
    }

    public func executePendingStopPlan(forceKill: Bool = false) {
        guard let plan = pendingStopPlan else { return }
        let policyStore = self.guardPolicyStore
        let livenessLease = self.livenessLease
        let installer = self.installer
        let collectorRef = self.collector
        let monitor = processMonitor
        pendingStopPlan = nil

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = ProcessControl.executePlan(
                plan,
                forceKill: forceKill,
                policyStore: policyStore,
                livenessLease: livenessLease,
                installer: installer,
                currentSnapshots: monitor.sampleAgents()
            )
            let summary = "Stopped \(result.terminatedPIDs.count) process(es), remaining \(result.stillRunning.count), skipped \(result.failedOrSkipped.count)"
            let auditItem = ActivityHistoryItem(
                id: "ctrl-\(UUID().uuidString)",
                idempotencyKey: "ctrl|\(UUID().uuidString)",
                recordKind: .userControl,
                timestamp: Date(),
                agent: result.agent ?? .other,
                sessionID: "user-control",
                category: .other,
                toolName: result.scope.rawValue,
                title: result.scope.displayName,
                summary: summary,
                status: result.isFullyStopped ? .completed : .failed,
                source: .processObservation,
                severity: result.emergencyPolicySaved && result.blockCoverageMessage == nil ? .critical : .warning
            )
            collectorRef.recordJournalItems([auditItem])

            Task { @MainActor [weak self] in
                guard let self else { return }
                self.lastStopResult = result
                self.refreshSecurityState()
                self.refreshIntegrations()
                self.refreshProcessSnapshots()
            }
        }
    }

    public func clearEmergencyBlock(agent: AgentKind? = nil) {
        updateGuardPolicy { policy in
            if let agent {
                policy.blockedNewToolsAgents.removeAll { $0 == agent }
            } else {
                policy.blockNewTools = false
                policy.blockedNewToolsAgents.removeAll()
            }
        }
        recordUserControlAudit(
            agent: agent ?? .other,
            title: "Cleared emergency block on new tools",
            summary: agent.map { $0.displayName } ?? "All agents"
        )
    }

    private func recordUserControlAudit(agent: AgentKind, title: String, summary: String) {
        let item = ActivityHistoryItem(
            id: "ctrl-\(UUID().uuidString)",
            idempotencyKey: "ctrl|\(UUID().uuidString)",
            recordKind: .userControl,
            timestamp: Date(),
            agent: agent,
            sessionID: "user-control",
            category: .other,
            toolName: "user_control",
            title: title,
            summary: summary,
            status: .completed,
            source: .harnessHook,
            severity: .warning
        )
        collector.recordJournalItems([item])
    }

    public var latestUnresolvedIncident: SecurityIncident? {
        securityIncidents.first { $0.status == .unresolved }
    }

    public func updateGuardPolicy(_ transform: (inout GuardPolicySnapshot) -> Void) {
        do {
            guardPolicy = try guardPolicyStore.update(transform)
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = error.localizedDescription
        }
        refreshIntegrations()
    }

    var hookEnforcementAvailable: Bool { livenessLease != nil }

    var configuredBlockingAgents: [AgentKind] {
        guard hookEnforcementAvailable else { return [] }
        return integrations.compactMap { integration in
            guard integration.hookStatus.isInstalled,
                  HarnessDecisionEncoder.supportsPreToolBlocking(for: integration.agent) else { return nil }
            return integration.agent
        }
    }

    public func setGuardMode(_ mode: GuardMode) {
        updateGuardPolicy { $0.mode = mode }
    }

    public func setProtectionFailMode(_ failMode: ProtectionFailMode) {
        updateGuardPolicy { $0.protectionFailMode = failMode }
    }

    public func setMonitoringPaused(_ paused: Bool) {
        updateGuardPolicy { $0.isMonitoringPaused = paused }
    }

    public func setNotificationsMuted(_ muted: Bool) {
        updateGuardPolicy { $0.areNotificationsMuted = muted }
    }

    public func setRuleEnabled(id: String, enabled: Bool) {
        updateGuardPolicy { policy in
            guard let idx = policy.rules.firstIndex(where: { $0.id == id }) else { return }
            policy.rules[idx].isEnabled = enabled
        }
    }

    public func setRuleAction(id: String, action: RuleAction) {
        updateGuardPolicy { policy in
            guard let idx = policy.rules.firstIndex(where: { $0.id == id }) else { return }
            policy.rules[idx].action = action
        }
    }

    public func addApprovedWorkspace(path: String, label: String? = nil) {
        let canonical = ProtectedPaths.canonicalize(path)
        guard !canonical.isEmpty else { return }
        updateGuardPolicy { policy in
            if !policy.approvedWorkspaces.contains(where: { ProtectedPaths.canonicalize($0.path) == canonical }) {
                policy.approvedWorkspaces.append(WorkspaceException(path: canonical, label: label))
            }
        }
    }

    public func removeApprovedWorkspace(id: UUID) {
        updateGuardPolicy { policy in
            policy.approvedWorkspaces.removeAll { $0.id == id }
        }
    }

    public func addTrustedDestination(destination: String, port: Int? = nil, note: String = "") {
        let trimmed = destination.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        updateGuardPolicy { policy in
            policy.trustedDestinations.append(TrustedDestinationRule(destination: trimmed, port: port, note: note))
        }
    }

    public func removeTrustedDestination(id: UUID) {
        updateGuardPolicy { policy in
            policy.trustedDestinations.removeAll { $0.id == id }
        }
    }

    public func updateIncidentStatus(incidentID: String, status: IncidentStatus) {
        do {
            try historyStore?.updateIncidentStatus(incidentID: incidentID, status: status)
            refreshSecurityState()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    private func handleIncomingSecurityIncidents(_ incidents: [SecurityIncident], shouldNotify: Bool) {
        refreshSecurityState()
        if shouldNotify, let first = incidents.last(where: { $0.severity >= .warning }) {
            postSecurityNotification(for: first)
        }
    }

    private func postSecurityNotification(for incident: SecurityIncident) {
        guard !guardPolicy.areNotificationsMuted,
              Bundle.main.bundleIdentifier != nil,
              Bundle.main.bundleURL.pathExtension == "app" else {
            return
        }
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = "Agent Guard · \(incident.severity.displayName)"
            content.subtitle = "\(incident.agent.displayName) — \(incident.title)"
            if let resource = incident.resourceKey, !resource.isEmpty, !incident.summary.contains(resource) {
                content.body = "\(incident.summary)\nTarget: \(resource)"
            } else {
                content.body = incident.summary
            }
            let req = UNNotificationRequest(
                identifier: "agentstats-guard-\(incident.incidentID)",
                content: content,
                trigger: nil
            )
            center.add(req)
        }
    }

    public func rebuildHistoryIndex() async throws {
        try await collector.rebuildHistory()
        refreshSecurityState()
    }

    public func queryHistory(_ query: ActivityHistoryQuery) -> ActivityQueryPage {
        historyStore?.query(query) ?? ActivityQueryPage(items: [], totalMatchingCount: 0, nextCursor: nil)
    }

    public func resourceFrequencies(
        kind: ResourceKind,
        agent: AgentKind? = nil,
        since: Date? = nil,
        limit: Int = 30
    ) -> [ResourceFrequencyEntry] {
        historyStore?.resourceFrequencies(kind: kind, agent: agent, since: since, limit: limit) ?? []
    }

    public func historyFacets() -> HistoryFacets {
        historyStore?.facets() ?? HistoryFacets()
    }

    public func copyToPasteboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }

    public var activeAgentCount: Int {
        agentCards.count
    }

    /// Subset of agent cards that are currently open/running on the OS or actively executing an operation.
    public var runningAgentCards: [AgentCardState] {
        agentCards.filter {
            ($0.processSnapshot?.isRunning == true)
                || !$0.inFlightTools.isEmpty
                || $0.status == .executingTools
                || $0.status == .generating
                || $0.status == .waitingForPermission
        }
    }

    /// Number of agents currently open and running on the OS or actively executing an operation.
    public var runningAgentCount: Int {
        runningAgentCards.count
    }

    public var workingAgentCount: Int {
        runningAgentCards.filter { $0.activeInFlightCount > 0 }.count
    }

    public var generatingAgentCount: Int {
        agentCards.filter { $0.status == .generating }.count
    }

    public var waitingPermissionCount: Int {
        agentCards.filter { $0.status == .waitingForPermission }.count
    }

    public var inFlightCount: Int {
        runningAgentCards.reduce(0) { $0 + $1.activeInFlightCount }
    }

    private var integrationStatusMap: [AgentKind: IntegrationInstallStatus] {
        Dictionary(uniqueKeysWithValues: integrations.map { ($0.agent, $0.hookStatus) })
    }

    private func rebuildDerivedState(now: Date) {
        let statuses = integrationStatusMap
        let hookDates = Dictionary(uniqueKeysWithValues: integrations.compactMap { integration in
            integration.hookConfigurationModifiedAt.map { (integration.agent, $0) }
        })
        self.agentCards = AgentDiscovery.buildAgentCards(
            snapshot: snapshot,
            processSnapshots: processSnapshots,
            integrationStatuses: statuses,
            hookConfigurationDates: hookDates,
            now: now
        )

        self.healthSummaries = AgentDiscovery.buildHealthSummaries(
            snapshot: snapshot,
            processSnapshots: processSnapshots,
            integrationStatuses: statuses,
            hookConfigurationDates: hookDates
        )
    }

    // MARK: - Internal Scheduling & Batching

    private var isRefreshingSnapshot = false
    private var needsTrailingRefresh = false

    private func scheduleSnapshotRefresh() {
        if isRefreshingSnapshot {
            needsTrailingRefresh = true
            return
        }
        isRefreshingSnapshot = true
        Task { @MainActor [weak self] in
            guard let self else { return }
            await self.refreshSnapshotNow()
            while self.needsTrailingRefresh {
                self.needsTrailingRefresh = false
                try? await Task.sleep(for: .milliseconds(100))
                await self.refreshSnapshotNow()
            }
            self.isRefreshingSnapshot = false
        }
    }

    private func refreshSnapshotNow() async {
        let now = Date()
        let nextSnapshot = await eventStore.snapshot(now: now)
        self.nowTick = now
        self.snapshot = nextSnapshot
        rebuildDerivedState(now: now)
    }

    private var historyRefreshTask: Task<Void, Never>?

    private func scheduleHistoryRefresh() {
        guard historyRefreshTask == nil else { return }
        historyRefreshTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(100))
            self?.historyRevision &+= 1
            self?.historyRefreshTask = nil
        }
    }

    private func refreshPolicyHealth() {
        do {
            let snapshot = try guardPolicyStore.loadValidated()
            if guardPolicy != snapshot { guardPolicy = snapshot }
        } catch {
            if guardPolicyStore.isProtectMarkerPresent() || guardPolicy.mode == .protect ||
                guardPolicy.blockNewTools || !guardPolicy.blockedNewToolsAgents.isEmpty {
                lastErrorMessage = "Agent Guard policy could not be read. Hook enforcement follows the saved failure mode."
            }
        }
    }

    private func refreshProcessSnapshots() {
        guard !isSamplingProcesses, !hasPreparedTermination else { return }
        isSamplingProcesses = true
        let monitor = processMonitor
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let sampled = monitor.sampleAgents(networkAgents: [.claudeCode, .codex, .antigravity])
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isSamplingProcesses = false
                self.processSnapshots = sampled
                self.refreshTranscriptModels(in: sampled)
                self.evaluateSocketAlerts(in: sampled)
                self.rebuildDerivedState(now: Date())
            }
        }
    }

    private func refreshTranscriptModels(in snapshots: [AgentKind: AgentProcessSnapshot]) {
        let now = Date()
        guard !isScanningTranscriptModels, now.timeIntervalSince(lastTranscriptModelScan) >= 20 else { return }
        let agents = [AgentKind.claudeCode, .antigravity].filter {
            snapshots[$0]?.isRunning == true && ($0 == .claudeCode || integrationStatusMap[$0]?.isInstalled != true)
        }
        guard !agents.isEmpty else { return }
        isScanningTranscriptModels = true
        lastTranscriptModelScan = now
        let home = installer.homeDirectory
        let collector = self.collector
        transcriptQueue.async { [weak self] in
            collector.recordTranscriptModels(agents.compactMap { ModelTranscriptReader.latest(in: home, for: $0, now: now) })
            DispatchQueue.main.async { [weak self] in self?.isScanningTranscriptModels = false }
        }
    }

    private func evaluateSocketAlerts(in snapshots: [AgentKind: AgentProcessSnapshot]) {
        guard !guardPolicy.isMonitoringPaused else {
            activePublicSockets.removeAll()
            return
        }
        let policy = guardPolicy
        var emitted: [SecurityIncident] = []
        var notify = false
        var current: Set<String> = []

        for (agent, snap) in snapshots {
            var processes: [Int32: ObservedProcess]?
            for conn in snap.networkConnections where conn.destinationClass == .publicInternet &&
                conn.direction == .outbound && conn.isActive {
                let key = "\(agent.rawValue)|\(conn.id)"
                current.insert(key)
                if !activePublicSockets.contains(key) {
                    if processes == nil {
                        processes = Dictionary(uniqueKeysWithValues: snap.allObservedProcesses.map { ($0.pid, $0) })
                    }
                    var starts: [Int32: Date] = [:]
                    var visited: Set<Int32> = []
                    var process = processes?[conn.pid]
                    while let observed = process, visited.insert(observed.pid).inserted {
                        if observed.startTimeSeconds > 0 {
                            starts[observed.pid] = Date(timeIntervalSince1970: Double(observed.startTimeSeconds)
                                + Double(observed.startTimeMicroseconds) / 1_000_000)
                        }
                        process = processes?[observed.parentPID]
                    }
                    let result = correlator.processNewPublicSocket(conn, agent: agent, policy: policy, processStarts: starts)
                    emitted.append(contentsOf: result.incidentsToPersist)
                    notify = notify || result.shouldNotifyUser
                }
            }
        }
        activePublicSockets = current
        collector.recordIncidents(emitted, source: .processObservation, shouldNotify: notify)
    }

    private func restartTimers() {
        if processTimer == nil {
            let procInterval: TimeInterval = 1.2
            let nextProcTimer = Timer(timeInterval: procInterval, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.refreshProcessSnapshots()
                    self.collector.expireCalls()
                    if self.pendingIntegrationRefreshes == 0, Date().timeIntervalSince(self.lastMonitoringHealthCheck) >= 10 {
                        self.refreshIntegrations()
                        self.refreshPolicyHealth()
                    }
                }
            }
            nextProcTimer.tolerance = 0.12
            RunLoop.main.add(nextProcTimer, forMode: .common)
            processTimer = nextProcTimer
        }

        uiTickTimer?.invalidate()
        if isPopoverOpen {
            let nextUITimer = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.nowTick = Date()
                    if self.preferences.showActivityGraph {
                        await self.refreshSnapshotNow()
                    }
                }
            }
            RunLoop.main.add(nextUITimer, forMode: .common)
            uiTickTimer = nextUITimer
        } else {
            uiTickTimer = nil
        }
    }
}

private final class WeakBox<T: AnyObject>: @unchecked Sendable {
    weak var value: T?
}
