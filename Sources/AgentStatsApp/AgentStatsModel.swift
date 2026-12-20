import Foundation
import SwiftUI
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
    @Published public private(set) var guardPolicy: GuardPolicySnapshot {
        didSet {
            if oldValue.isMonitoringPaused != guardPolicy.isMonitoringPaused {
                collector.setMonitoringPaused(guardPolicy.isMonitoringPaused)
            }
        }
    }
    @Published public private(set) var securityIncidents: [SecurityIncident] = []
    @Published public private(set) var unresolvedAlertCount: Int = 0
    @Published public private(set) var latestUnresolvedIncident: SecurityIncident?
    @Published public private(set) var incidentRevision: UInt64 = 0
    @Published public private(set) var activeExceptions: [ScopedExceptionRecord] = []
    @Published public private(set) var historicalSessions: [SessionRecord] = []
    @Published public private(set) var recentOSObservationsByAgent: [AgentKind: [ActivityHistoryItem]] = [:]
    @Published public private(set) var sessionLogAgents: Set<AgentKind> = []
    @Published public private(set) var codexHookReadiness: CodexHookReadiness = .unavailable
    @Published public private(set) var systemColorScheme: ColorScheme = AgentStatsModel.detectSystemColorScheme()
    @Published var guardTab: GuardWindowTab = .sessions {
        didSet { if guardTab == .sessions && isGuardWindowOpen { scheduleHistoryRefresh() } }
    }
    @Published var guardSessionTarget: GuardSessionLink?
    @Published var guardIncidentTarget: String?
    @Published var guardActivityTarget: String?
    @Published public var selectedInspectorTabs: [AgentKind: InspectorTab] = [
        .claudeCode: .processes,
        .codex: .processes,
        .antigravity: .processes,
        .other: .processes
    ]
    @Published private(set) var historyRevision: UInt = 0
    public enum StopPresentationTarget: Equatable, Sendable {
        case popover
        case guardWindow
    }

    @Published public var pendingStopPlan: ProcessStopPlan?
    @Published public var pendingStopTarget: StopPresentationTarget?
    @Published public var lastStopResult: ProcessStopResult?
    @Published public var expandedInspectorAgent: AgentKind?
    @Published public var searchText: String = ""
    @Published public var lastErrorMessage: String?
    @Published private(set) var hookErrorMessage: String?
    @Published public var nowTick: Date = Date()
    public let menuBarIndicator = MenuBarIndicatorModel()
    public let extensionController = SystemExtensionController()

    public let preferences: ActivityPreferences
    public let historyStore: HistoryStore?
    public let journalStore: JournalStore
    public let guardPolicyStore: GuardPolicyStore
    public let exceptionStore: ExceptionStore
    public let policyManager: PolicyManager
    public let correlator: ActivityCorrelator

    private let eventStore: EventStore
    private let collector: EventCollector
    private let processMonitor: ProcessMonitor
    private let coreAudioMonitor = CoreAudioMonitor()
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
    private var themeObserver: NSObjectProtocol?
    private var appearanceCancellable: AnyCancellable?
    private var retentionCancellable: AnyCancellable?
    private var observationIssueCancellable: AnyCancellable?
    private var extensionStatusCancellable: AnyCancellable?
    private var lastNotifiedObservationIssues: Set<OSObservationIssue> = []
    private var livenessLease: AppLivenessLease?
    private var hasPreparedTermination = false
    private var knownInstalledHooks: Set<AgentKind> = []
    private var excludedFromHookRestore: Set<AgentKind> = []
    private var isStarted = false
    private var isPopoverOpen = false
    private var isGuardWindowOpen = false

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
        _ = try? self.guardPolicyStore.migrateIfNeeded()
        self.policyManager = PolicyManager(
            policyStore: self.guardPolicyStore,
            exceptionStore: self.exceptionStore,
            authenticator: SystemAuthorizationChallengeProvider(),
            authority: self.extensionController
        )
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
            retentionDays: preferences.detailedRetentionDays,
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

        extensionController.configurePreferences(self.preferences)
        do { try extensionController.restoreObservationCursors(from: historyStore) }
        catch { lastErrorMessage = error.localizedDescription }
        setupAppearanceBindings()
        retentionCancellable = preferences.$detailedRetentionDays.dropFirst().sink { [weak self] days in
            self?.collector.setRetentionDays(days)
        }
        setupExtensionObservation()
        startIfNeeded()
    }

    public var effectiveColorScheme: ColorScheme {
        switch preferences.appearance {
        case .system: return systemColorScheme
        case .light: return .light
        case .dark: return .dark
        }
    }

    public func refreshSystemAppearance() {
        let next = Self.detectSystemColorScheme()
        if systemColorScheme != next {
            systemColorScheme = next
        }
        AppDelegate.applyAppearance(preferences.appearance, forceRedraw: false)
    }

    public var unacknowledgedOSDropCounts: (seqDrops: UInt64, deltaDrops: UInt64) {
        preferences.unacknowledgedOSDropCounts(
            esExtensionPID: extensionController.esSnapshot?.extensionPID,
            esSeqDrops: extensionController.esSnapshot?.sequenceDropCount ?? 0,
            esDeltaDrops: extensionController.esDroppedDeltaCount,
            neDeltaDrops: extensionController.neDroppedDeltaCount
        )
    }

    public func acknowledgeOSDropWarnings() {
        preferences.acknowledgeOSDropCounts(
            esExtensionPID: extensionController.esSnapshot?.extensionPID,
            esSeqDrops: extensionController.esSnapshot?.sequenceDropCount ?? 0,
            esDeltaDrops: extensionController.esDroppedDeltaCount,
            neDeltaDrops: extensionController.neDroppedDeltaCount
        )
        updateMenuBarIndicator()
        objectWillChange.send()
    }

    public var monitoringDegradationNotice: (title: String, detail: String, opensSettings: Bool, canDismissDrops: Bool)? {
        if guardPolicy.isMonitoringPaused {
            return ("Monitoring is paused", "Passive observation is paused. Enabled blocking and its denial evidence continue.", false, false)
        }
        if snapshot.parseErrorsCount > 0 || snapshot.droppedEventsCount > 0 {
            return (
                "Collector degraded",
                "\(snapshot.droppedEventsCount) dropped · \(snapshot.parseErrorsCount) parse errors",
                true,
                false
            )
        }
        let drops = unacknowledgedOSDropCounts
        if drops.seqDrops > 0 || drops.deltaDrops > 0 {
            return (
                "OS telemetry event loss detected",
                "ES seq drops: \(drops.seqDrops) · ring buffer drops: \(drops.deltaDrops)",
                true,
                true
            )
        }
        if let issue = extensionController.observationIssues.first {
            return (issue.bannerTitle, "macOS observation coverage is reduced until resolved.", true, false)
        }
        if let esErr = extensionController.esXPCError, extensionController.esActivationPhase == .enabled {
            return ("Endpoint Security XPC interrupted", esErr, true, false)
        }
        if let neErr = extensionController.neXPCError, extensionController.neActivationPhase == .enabled, extensionController.neManagerEnabled {
            return ("Network Filter XPC interrupted", neErr, true, false)
        }
        if extensionController.isNetworkFilterActive, extensionController.neSnapshot?.policyVersion != guardPolicy.policyVersion,
           networkDestinationBlockingExpected || extensionController.neSnapshot?.destinationBlockingActive == true {
            return ("Network policy synchronization pending", "The Network Filter has a different policy version. Review Guard status before relying on destination blocking.", true, false)
        }
        let repairCount = integrations.filter {
            if case .needsRepair = $0.hookStatus { return true }
            return false
        }.count
        if repairCount > 0 {
            return ("Hook configuration needs repair", "\(repairCount) agent integration config(s) degraded.", true, false)
        }
        return nil
    }

    private func setupExtensionObservation() {
        extensionStatusCancellable = extensionController.objectWillChange
            .throttle(for: .milliseconds(200), scheduler: RunLoop.main, latest: true)
            .sink { [weak self] _ in self?.objectWillChange.send() }
        observationIssueCancellable = extensionController.$observationIssues
            .receive(on: RunLoop.main)
            .sink { [weak self] issues in
                guard let self else { return }
                for issue in issues where !self.lastNotifiedObservationIssues.contains(issue) {
                    self.postObservationIssueNotification(issue)
                }
                self.lastNotifiedObservationIssues = Set(issues)
                self.updateMenuBarIndicator()
            }
    }

    private func postObservationIssueNotification(_ issue: OSObservationIssue) {
        guard !guardPolicy.areNotificationsMuted,
              Bundle.main.bundleIdentifier != nil,
              Bundle.main.bundleURL.pathExtension == "app" else {
            return
        }
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = "AgentStats Observation Needs Attention"
            content.body = issue.bannerTitle
            let req = UNNotificationRequest(
                identifier: "agentstats-protection-issue-\(String(describing: issue))",
                content: content,
                trigger: nil
            )
            center.add(req)
        }
    }

    private func setupAppearanceBindings() {
        AppDelegate.applyAppearance(preferences.appearance, forceRedraw: false)
        appearanceCancellable = preferences.$appearance
            .dropFirst()
            .receive(on: RunLoop.main)
            .sink { [weak self] next in
                guard let self else { return }
                self.systemColorScheme = Self.detectSystemColorScheme()
                AppDelegate.applyAppearance(next, forceRedraw: true)
            }
        themeObserver = DistributedNotificationCenter.default().addObserver(
            forName: NSNotification.Name("AppleInterfaceThemeChangedNotification"),
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refreshSystemAppearance()
            }
        }
    }

    private static func detectSystemColorScheme() -> ColorScheme {
        let style = UserDefaults.standard.persistentDomain(forName: UserDefaults.globalDomain)?["AppleInterfaceStyle"] as? String
        return style?.caseInsensitiveCompare("Dark") == .orderedSame ? .dark : .light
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
            try HookLifecycleCoordinator.ensureDetectedHooksInstalled(installer: installer, guardPolicyStore: guardPolicyStore, preferences: preferences)
        } catch {
            hookErrorMessage = [preferences.hookCleanupError, error.localizedDescription].compactMap { $0 }.joined(separator: "\n")
        }
        collector.setDisabledAgents(preferences.disabledHookAgents)
        collector.setMonitoringPaused(guardPolicy.isMonitoringPaused)
        refreshIntegrations()
        extensionController.refreshStatus()
        collector.start { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.refreshSecurityState()
                self.collector.scanTranscriptTokens(homeDirectory: self.installer.homeDirectory)
            }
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
        if let themeObserver {
            DistributedNotificationCenter.default().removeObserver(themeObserver)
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
        collector.setDisabledAgents(preferences.disabledHookAgents)
        collector.setMonitoringPaused(guardPolicy.isMonitoringPaused)
        refreshIntegrations()
        extensionController.refreshStatus()
        refreshProcessSnapshots()
        scheduleSnapshotRefresh()
    }

    public func setPopoverOpen(_ open: Bool) {
        guard isPopoverOpen != open else { return }
        isPopoverOpen = open
        if open {
            scheduleSnapshotRefresh()
            scheduleHistoryRefresh()
        }
        restartTimers()
    }

    func setGuardWindowOpen(_ open: Bool) {
        guard isGuardWindowOpen != open else { return }
        isGuardWindowOpen = open
        if open { refreshSecurityState() }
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
            let availableLogs = ModelTranscriptReader.availableSessionLogAgents()
            let codexReadiness = installer.codexHookReadiness()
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
                self.sessionLogAgents = availableLogs
                self.codexHookReadiness = codexReadiness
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
        let disabled = preferences.disabledHookAgents
        let canMonitorCodexSessions = !disabled.contains(.codex)
            && (integrations.first(where: { $0.agent == .codex })?.isInstalledOnSystem ?? false)
        collector.setDisabledAgents(disabled)
        collector.setCodexSessionMonitoringEnabled(canMonitorCodexSessions)
        rebuildDerivedState(now: Date())
    }

    public func refreshStatus() {
        restoreSuspendedHooks()
        extensionController.refreshStatus()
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

    public func inspectorTab(for agent: AgentKind) -> InspectorTab {
        selectedInspectorTabs[agent] ?? .processes
    }

    public func setInspectorTab(_ tab: InspectorTab, for agent: AgentKind) {
        selectedInspectorTabs[agent] = tab
    }

    public func openSessionInGuard(
        agent: AgentKind,
        sessionID: String,
        detailTab: SessionDetailTab = .overview,
        filterAgent: AgentKind? = nil
    ) {
        guardSessionTarget = GuardSessionLink(
            agent: agent,
            sessionID: sessionID,
            detailTab: detailTab,
            filterAgent: filterAgent
        )
        guardTab = .sessions
    }

    public func toggleIntegration(_ agent: AgentKind, enable: Bool) {
        if enable {
            excludedFromHookRestore.remove(agent)
            var optedOut = preferences.disabledHookAgents
            optedOut.remove(agent)
            preferences.saveDisabledHookAgents(optedOut)
            collector.setDisabledAgents(optedOut)
            let installer = self.installer
            let policyStore = guardPolicyStore
            let preferences = self.preferences
            let collector = self.collector
            enqueueIntegrationRefresh {
                try installer.install(for: agent)
                try policyStore.setHooksDisabled(false, for: agent)
                preferences.saveSuspendedHookAgents(preferences.suspendedHookAgents.filter { $0 != agent })
                collector.scanTranscriptTokens(homeDirectory: installer.homeDirectory)
            }
            refreshProcessSnapshots()
            refreshSecurityState()
            scheduleSnapshotRefresh()
            return
        }

        let mgr = self.policyManager
        let hasOS = coverageTruth.osEnforcementAvailable
        let installer = self.installer
        let policyStore = guardPolicyStore
        let collector = self.collector
        let preferences = self.preferences
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                try await mgr.setHooksDisabled(true, for: agent, hasOSLevelEnforcement: hasOS)
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshIntegrations()
                return
            }
            self.excludedFromHookRestore.insert(agent)
            var optedOut = preferences.disabledHookAgents
            optedOut.insert(agent)
            preferences.saveDisabledHookAgents(optedOut)
            if preferences.agentFilter.agentKind == agent {
                preferences.agentFilter = .all
            }
            collector.setDisabledAgents(optedOut)
            self.processSnapshots.removeValue(forKey: agent)
            self.activePublicSockets = self.activePublicSockets.filter { !$0.hasPrefix("\(agent.rawValue)|") }
            self.enqueueIntegrationRefresh {
                preferences.saveSuspendedHookAgents(preferences.suspendedHookAgents.filter { $0 != agent })
                try policyStore.setHooksDisabled(true, for: agent)
                collector.expireCalls(disabledHooks: [agent])
                try installer.uninstall(for: agent)
                preferences.saveSuspendedHookAgents(preferences.suspendedHookAgents.filter { $0 != agent })
            }
            await self.refreshSnapshotNow()
            self.refreshSecurityState()
        }
    }

    public func disableAllIntegrations() {
        let agents = Set(HookLifecycleCoordinator.supportedAgents)
        let mgr = self.policyManager
        let hasOS = coverageTruth.osEnforcementAvailable
        let installer = self.installer
        let policyStore = guardPolicyStore
        let collector = self.collector
        let preferences = self.preferences
        Task { @MainActor [weak self] in
            guard let self else { return }
            let installedAgents = agents.filter { agent in
                self.integrations.first(where: { $0.agent == agent })?.hookStatus.isInstalled == true
            }
            do {
                try await mgr.setAllHooksDisabled(true, for: Array(installedAgents), hasOSLevelEnforcement: hasOS)
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshIntegrations()
                return
            }
            self.excludedFromHookRestore.formUnion(agents)
            preferences.saveDisabledHookAgents(agents)
            if preferences.agentFilter != .all {
                preferences.agentFilter = .all
            }
            collector.setDisabledAgents(agents)
            for agent in agents {
                self.processSnapshots.removeValue(forKey: agent)
            }
            self.activePublicSockets = self.activePublicSockets.filter { key in
                !agents.contains(where: { key.hasPrefix("\($0.rawValue)|") })
            }
            self.enqueueIntegrationRefresh(errorPrefix: "Some hooks could not be removed.") {
                preferences.saveSuspendedHookAgents([])
                for agent in agents {
                    try policyStore.setHooksDisabled(true, for: agent)
                }
                collector.expireCalls(disabledHooks: agents)
                try installer.uninstallAll()
                preferences.hookCleanupError = nil
            }
            await self.refreshSnapshotNow()
            self.refreshSecurityState()
        }
    }

    public func enableAllDetectedIntegrations() {
        excludedFromHookRestore.removeAll()
        preferences.saveDisabledHookAgents([])
        collector.setDisabledAgents([])
        let installer = self.installer
        let policyStore = guardPolicyStore
        let preferences = self.preferences
        let collector = self.collector
        enqueueIntegrationRefresh(errorPrefix: "Some hooks could not be installed.") {
            try HookLifecycleCoordinator.ensureDetectedHooksInstalled(
                installer: installer,
                guardPolicyStore: policyStore,
                preferences: preferences
            )
            collector.scanTranscriptTokens(homeDirectory: installer.homeDirectory)
        }
        refreshProcessSnapshots()
        refreshSecurityState()
        scheduleSnapshotRefresh()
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
        refreshPolicyHealth()
        scheduleIncidentRefresh()
        scheduleHistoryRefresh()
    }

    private var incidentRefreshTask: Task<Void, Never>?
    private var needsTrailingIncidentRefresh = false

    private func scheduleIncidentRefresh() {
        guard incidentRefreshTask == nil else { needsTrailingIncidentRefresh = true; return }
        incidentRefreshTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(300))
            guard let self else { return }
            let store = self.historyStore
            let disabled = self.preferences.disabledHookAgents
            let exceptions = self.exceptionStore
            let includeDetails = self.isGuardWindowOpen
            let fetched = await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    let incidents = includeDetails ? (store?.queryIncidents(excludingAgents: disabled, limit: 200) ?? []) : []
                    let count = store?.unresolvedIncidentCount(excludingAgents: disabled) ?? 0
                    let latest = store?.queryIncidents(status: .unresolved, excludingAgents: disabled, limit: 1).first
                    continuation.resume(returning: (incidents, count, latest, includeDetails ? exceptions.listActive() : []))
                }
            }
            if disabled == self.preferences.disabledHookAgents {
                if includeDetails && self.securityIncidents != fetched.0 { self.securityIncidents = fetched.0 }
                if self.unresolvedAlertCount != fetched.1 { self.unresolvedAlertCount = fetched.1 }
                if self.latestUnresolvedIncident != fetched.2 { self.latestUnresolvedIncident = fetched.2 }
                if includeDetails && self.activeExceptions != fetched.3 { self.activeExceptions = fetched.3 }
                if self.isGuardWindowOpen { self.incidentRevision &+= 1 }
                self.updateMenuBarIndicator()
            }
            self.incidentRefreshTask = nil
            if self.needsTrailingIncidentRefresh || disabled != self.preferences.disabledHookAgents {
                self.needsTrailingIncidentRefresh = false
                self.scheduleIncidentRefresh()
            }
        }
    }

    public func allSessions(for agent: AgentKind? = nil) -> [SessionRecord] {
        var byKey: [String: SessionRecord] = [:]
        let cutoff = nowTick.addingTimeInterval(-Double(preferences.detailedRetentionDays) * 86_400)
        for rec in historicalSessions where (agent == nil || rec.agent == agent) && rec.lastActivityAt >= cutoff {
            byKey[rec.id] = rec
        }
        for (k, recs) in snapshot.sessionsByAgent where agent == nil || k == agent {
            for rec in recs where rec.lastActivityAt >= cutoff {
                byKey[rec.id] = byKey[rec.id].map { rec.withRecordedCallCounts(from: $0) } ?? rec
            }
        }
        return byKey.values.sorted { lhs, rhs in
            if lhs.lifecycleState.isInProgress != rhs.lifecycleState.isInProgress {
                return lhs.lifecycleState.isInProgress
            }
            if lhs.lifecycleState.isOpen != rhs.lifecycleState.isOpen { return lhs.lifecycleState.isOpen }
            return lhs.lastActivityAt > rhs.lastActivityAt
        }
    }

    public func descendantSessions(of sessionID: String, agent: AgentKind, in all: [SessionRecord]) -> [SessionRecord] {
        let children = Dictionary(grouping: all.filter { $0.agent == agent }, by: \.parentSessionID)
        var visited: Set<String> = [sessionID]
        var pending = Array((children[sessionID] ?? []).reversed())
        var out: [SessionRecord] = []
        while let child = pending.popLast() {
            guard visited.insert(child.sessionID).inserted else { continue }
            out.append(child)
            pending.append(contentsOf: (children[child.sessionID] ?? []).reversed())
        }
        return out
    }

    public func todayTokens(for session: SessionRecord) -> TokenUsageRecord? {
        snapshot.todayTreeTokensBySession[session.id] ?? snapshot.todayDirectTokensBySession[session.id]
    }

    public func todayDirectTokens(for session: SessionRecord) -> TokenUsageRecord? {
        snapshot.todayDirectTokensBySession[session.id]
    }

    public func agentTokenSummary(for agent: AgentKind) -> (today: TokenUsageRecord, lifetime: TokenUsageRecord) {
        (
            snapshot.todayTokensByAgent[agent] ?? TokenUsageRecord(completeness: .unavailable),
            snapshot.lifetimeTokensByAgent[agent] ?? TokenUsageRecord(completeness: .unavailable)
        )
    }

    public func sessionEvidenceCounts(for session: SessionRecord) async -> HistoryStore.SessionEvidenceCounts {
        let store = historyStore
        return await Task.detached(priority: .utility) {
            store?.querySessionEvidenceCounts(agent: session.agent, sessionID: session.sessionID)
                ?? HistoryStore.SessionEvidenceCounts()
        }.value
    }

    public func sessionModelUsage(for session: SessionRecord) async -> (models: [HistoryStore.SessionModelUsageSummary], totalInvocations: Int) {
        let store = historyStore
        let persisted = await Task.detached(priority: .utility) {
            store?.querySessionModelUsage(agent: session.agent, sessionID: session.sessionID)
        }.value
        if let dbUsage = persisted,
           dbUsage.totalInvocations > 0 || !dbUsage.models.isEmpty {
            let liveCount = snapshot.invocationCountsBySession[session.id] ?? 0
            return (dbUsage.models, max(dbUsage.totalInvocations, liveCount))
        }
        let liveList = snapshot.invocationsBySession[session.id] ?? snapshot.invocationsBySession[session.sessionID] ?? []
        guard !liveList.isEmpty else { return ([], 0) }
        var grouped: [String: (name: String, provider: String?, count: Int, usages: [TokenUsageRecord])] = [:]
        for inv in liveList where inv.agent == session.agent {
            let name = inv.model?.name ?? "Unknown model"
            let prov = inv.model?.provider
            let key = "\(name)|\(prov ?? "")"
            var entry = grouped[key] ?? (name, prov, 0, [])
            entry.count += 1
            if inv.tokens.completeness != .unavailable { entry.usages.append(inv.tokens) }
            grouped[key] = entry
        }
        let models = grouped.values.map {
            HistoryStore.SessionModelUsageSummary(
                modelName: $0.name,
                provider: $0.provider,
                invocationCount: $0.count,
                usage: TokenUsageRecord.combine($0.usages)
            )
        }.sorted { ($0.usage.knownTotalTokens ?? -1) > ($1.usage.knownTotalTokens ?? -1) }
        return (models, liveList.count)
    }

    public func invocations(for sessionID: String, agent: AgentKind) async -> [ModelInvocationRecord] {
        var byID: [String: ModelInvocationRecord] = [:]
        let store = historyStore
        let rows = await Task.detached(priority: .utility) {
            store?.queryModelInvocations(agent: agent, sessionID: sessionID, limit: 250)
        }.value
        if let persisted = rows {
            for rec in persisted { byID[rec.invocationID] = rec }
        }
        let sKey = SessionAggregator.sessionKey(agent: agent, sessionID: sessionID)
        let liveList = snapshot.invocationsBySession[sKey] ?? snapshot.invocationsBySession[sessionID] ?? []
        for rec in liveList where rec.agent == agent {
            byID[rec.invocationID] = rec
        }
        return byID.values.sorted { $0.startedAt < $1.startedAt }
    }

    public func turns(for sessionID: String, agent: AgentKind) async -> [UserTurnRecord] {
        var byID: [String: UserTurnRecord] = [:]
        let store = historyStore
        let rows = await Task.detached(priority: .utility) {
            store?.queryUserTurns(agent: agent, sessionID: sessionID, limit: 250)
        }.value
        if let persisted = rows {
            for rec in persisted { byID[rec.turnID] = rec }
        }
        let sKey = SessionAggregator.sessionKey(agent: agent, sessionID: sessionID)
        let liveList = snapshot.turnsBySession[sKey] ?? snapshot.turnsBySession[sessionID] ?? []
        for rec in liveList where rec.agent == agent && byID[rec.turnID] == nil {
            byID[rec.turnID] = rec
        }
        return byID.values.sorted { $0.startedAt < $1.startedAt }
    }

    public func grantException(for incident: SecurityIncident, oneTimeUse: Bool) {
        guard incident.canGrantException, let resource = incident.resourceKey,
              let operation = incident.exceptionOperation,
              let sessionID = incident.sessionID else { return }
        let ttl: TimeInterval = oneTimeUse ? 300 : 14_400
        let mgr = self.policyManager
        let expiresAt = Date().addingTimeInterval(ttl)
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                let granted = try await mgr.grantException(
                    agent: incident.agent,
                    sessionID: sessionID,
                    operation: operation,
                    resourcePath: resource,
                    ruleID: incident.ruleID,
                    oneTimeUse: oneTimeUse,
                    expiresAt: expiresAt
                )
                var updated = incident
                updated.permissionState = oneTimeUse ? .grantedOneTime : .grantedSession
                updated.appendRetry(
                    IncidentRetryRecord(
                        actionState: .allowedByException,
                        outcome: .requested,
                        exceptionID: granted.exceptionID,
                        detail: oneTimeUse ? "Granted one-time permission (awaiting retry)" : "Granted session permission"
                    ),
                    newPermissionState: oneTimeUse ? .grantedOneTime : .grantedSession
                )
                try self.historyStore?.upsertIncident(updated)
                self.recordUserControlAudit(
                    agent: incident.agent,
                    title: oneTimeUse ? "Granted one-time exception" : "Granted session exception",
                    summary: "\(incident.ruleID) · \(resource)"
                )
                self.lastErrorMessage = nil
                self.refreshSecurityState()
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshSecurityState()
            }
        }
    }

    public func removeException(id: String) {
        do {
            try policyManager.revokeException(id: id)
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "Could not revoke exception: \(error.localizedDescription)"
        }
        refreshSecurityState()
    }

    public func invalidateSessionExceptions(sessionID: String, agent: AgentKind? = nil) {
        do {
            try policyManager.invalidateSessionExceptions(sessionID: sessionID, agent: agent)
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "Could not revoke session exceptions: \(error.localizedDescription)"
        }
        refreshSecurityState()
    }

    // MARK: - Verified Process Control

    public func prepareStopPlan(
        scope: StopScope,
        agent: AgentKind? = nil,
        singleProcess: ObservedProcess? = nil,
        target: StopPresentationTarget = .guardWindow
    ) {
        pendingStopTarget = target
        pendingStopPlan = ProcessControl.buildPlan(
            scope: scope,
            agent: agent,
            snapshots: processSnapshots,
            singleProcess: singleProcess
        )
    }

    public func cancelPendingStopPlan() {
        pendingStopPlan = nil
        pendingStopTarget = nil
    }

    public func executePendingStopPlan(forceKill: Bool = false) {
        guard let plan = pendingStopPlan else { return }
        let collectorRef = self.collector
        let monitor = processMonitor
        pendingStopPlan = nil
        pendingStopTarget = nil

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = ProcessControl.executePlan(
                plan,
                forceKill: forceKill,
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
                severity: result.isFullyStopped ? .normal : .warning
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

    public func setSessionEmergencyBlocked(_ sessionID: String, blocked: Bool, agent: AgentKind) {
        guard !blocked || configuredBlockingAgents.contains(agent) else {
            lastErrorMessage = "This agent does not have a supported, ready blocking hook."
            return
        }
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.setSessionBlocked(sessionID, blocked: blocked)
                self.lastErrorMessage = nil
                self.recordUserControlAudit(
                    agent: agent,
                    title: blocked ? "Locked session tools" : "Unlocked session tools",
                    summary: sessionID
                )
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
            self.refreshIntegrations()
        }
    }

    public func setSessionReadOnly(_ sessionID: String, readOnly: Bool, agent: AgentKind) {
        guard !readOnly || configuredBlockingAgents.contains(agent) else {
            lastErrorMessage = "This agent does not have a supported, ready blocking hook."
            return
        }
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.setSessionReadOnly(sessionID, readOnly: readOnly)
                self.lastErrorMessage = nil
                self.recordUserControlAudit(
                    agent: agent,
                    title: readOnly ? "Set session read-only" : "Unlocked session read-only",
                    summary: sessionID
                )
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
        }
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

    var hookEnforcementAvailable: Bool { livenessLease != nil }

    var configuredBlockingAgents: [AgentKind] {
        guard hookEnforcementAvailable else { return [] }
        return integrations.compactMap { integration in
            guard integration.hookStatus.isInstalled,
                  !preferences.disabledHookAgents.contains(integration.agent),
                  integration.agent != .codex || codexHookReadiness == .ready,
                  HarnessDecisionEncoder.supportsPreToolBlocking(for: integration.agent) else { return nil }
            return integration.agent
        }
    }

    var coverageTruth: SecurityCoverageTruth {
        guardPolicy.coverageTruth(hooksEnabledForSomeAgent: !configuredBlockingAgents.isEmpty,
                                  osCoreFileProtectionActive: extensionController.isEndpointSecurityActive && extensionController.esSnapshot?.authorizationActive == true)
    }

    var networkDestinationBlockingExpected: Bool {
        guardPolicy.globalProtectionActive && guardPolicy.trustedDestinations.contains { $0.isEnabled && $0.action == .block }
    }

    var networkDestinationBlockingActive: Bool {
        extensionController.isNetworkFilterActive && extensionController.neSnapshot?.destinationBlockingActive == true &&
            extensionController.neSnapshot?.policyVersion == guardPolicy.policyVersion
    }

    private var pendingPolicyMutation: Task<Void, Never>?

    private func enqueuePolicyMutation(_ action: @escaping @MainActor () async -> Void) {
        let previous = pendingPolicyMutation
        pendingPolicyMutation = Task { @MainActor in
            await previous?.value
            await action()
        }
    }

    public func setGuardMode(_ mode: GuardMode) {
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.setMode(mode)
                self.lastErrorMessage = nil
                self.refreshIntegrations()
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
        }
    }

    public func setProtectionFailMode(_ failMode: ProtectionFailMode) {
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await self.policyManager.setProtectionFailMode(failMode)
                self.lastErrorMessage = nil
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
        }
    }

    public func setMonitoringPaused(_ paused: Bool) {
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await self.policyManager.setMonitoringPaused(paused)
                self.lastErrorMessage = nil
            } catch { self.lastErrorMessage = error.localizedDescription }
        }
    }

    public func setProtectionPaused(_ paused: Bool) {
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.setProtectionPaused(paused)
                self.lastErrorMessage = nil
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
            self.refreshIntegrations()
        }
    }

    public func setNotificationsMuted(_ muted: Bool) {
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await self.policyManager.setNotificationsMuted(muted)
                self.lastErrorMessage = nil
            } catch { self.lastErrorMessage = error.localizedDescription }
        }
    }

    public func upsertRule(_ rule: GuardRule) {
        enqueuePolicyMutation { [weak self] in await self?.applyRuleUpdate(rule) }
    }

    private func applyRuleUpdate(_ rule: GuardRule) async {
        do {
            guardPolicy = try await policyManager.upsertRule(rule)
            lastErrorMessage = nil
            refreshIntegrations()
        } catch {
            lastErrorMessage = error.localizedDescription
            refreshPolicyHealth()
        }
    }

    public func deleteRule(id: String) {
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.deleteRule(id: id)
                self.lastErrorMessage = nil
                self.refreshIntegrations()
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
        }
    }

    public func setRuleEnabled(id: String, enabled: Bool) {
        enqueuePolicyMutation { [weak self] in
            guard let self, var rule = self.guardPolicy.rule(withID: id) else { return }
            rule.isEnabled = enabled
            await self.applyRuleUpdate(rule)
        }
    }

    public func setRuleAction(id: String, action: RuleAction) {
        enqueuePolicyMutation { [weak self] in
            guard let self, var rule = self.guardPolicy.rule(withID: id) else { return }
            rule.action = action
            await self.applyRuleUpdate(rule)
        }
    }

    public func addApprovedWorkspace(path: String, label: String? = nil) {
        let canonical = ProtectedPaths.canonicalize(path)
        guard !canonical.isEmpty else { return }
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await self.policyManager.addApprovedWorkspace(WorkspaceException(path: canonical, label: label))
                self.lastErrorMessage = nil
                self.refreshIntegrations()
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
        }
    }

    public func setNotifyOnNewPublicEndpoint(_ enabled: Bool) {
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await self.policyManager.setNotifyOnNewPublicEndpoint(enabled)
                self.lastErrorMessage = nil
            } catch { self.lastErrorMessage = error.localizedDescription }
        }
    }

    public func removeApprovedWorkspace(id: UUID) {
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await self.policyManager.removeApprovedWorkspace(id: id)
                self.lastErrorMessage = nil
            } catch { self.lastErrorMessage = error.localizedDescription }
        }
    }

    public func addTrustedDestination(destination: String, port: Int? = nil, note: String = "", action: RuleAction = .monitor) {
        let trimmed = destination.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let rule = TrustedDestinationRule(destination: trimmed, port: port, note: note, action: action)
        upsertDestination(rule)
    }

    public func upsertDestination(_ rule: TrustedDestinationRule) {
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.upsertDestination(rule)
                self.lastErrorMessage = nil
                self.refreshIntegrations()
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
        }
    }

    public func removeTrustedDestination(id: UUID) {
        let mgr = self.policyManager
        enqueuePolicyMutation { [weak self] in
            guard let self else { return }
            do {
                self.guardPolicy = try await mgr.deleteDestination(id: id)
                self.lastErrorMessage = nil
                self.refreshIntegrations()
            } catch {
                self.lastErrorMessage = error.localizedDescription
                self.refreshPolicyHealth()
            }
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

    public func acknowledgeAllAlerts() {
        guard let historyStore else {
            lastErrorMessage = "Activity history database is unavailable."
            return
        }
        let disabled = preferences.disabledHookAgents
        Task { @MainActor [weak self] in
            do {
                try await Task.detached(priority: .utility) {
                    try historyStore.acknowledgeAllIncidents(excludingAgents: disabled)
                }.value
                self?.scheduleIncidentRefresh()
            } catch {
                self?.lastErrorMessage = error.localizedDescription
            }
        }
    }

    private func handleIncomingSecurityIncidents(_ incidents: [SecurityIncident], shouldNotify: Bool) {
        scheduleIncidentRefresh()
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

    func visibleHistoryQuery(_ query: ActivityHistoryQuery) -> ActivityHistoryQuery {
        var filtered = query
        filtered.excludingAgents.formUnion(preferences.disabledHookAgents)
        return filtered
    }

    public func queryHistory(_ query: ActivityHistoryQuery) -> ActivityQueryPage {
        historyStore?.query(visibleHistoryQuery(query)) ?? ActivityQueryPage(items: [], totalMatchingCount: 0, nextCursor: nil)
    }

    public func resourceFrequencies(
        kind: ResourceKind,
        agent: AgentKind? = nil,
        since: Date? = nil,
        limit: Int = 30
    ) -> [ResourceFrequencyEntry] {
        historyStore?.resourceFrequencies(kind: kind, agent: agent, excludingAgents: preferences.disabledHookAgents, since: since, limit: limit) ?? []
    }

    public func historyFacets() -> HistoryFacets {
        historyStore?.facets(excludingAgents: preferences.disabledHookAgents) ?? HistoryFacets()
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
        let nextCards = AgentDiscovery.buildAgentCards(
            snapshot: snapshot,
            processSnapshots: processSnapshots,
            integrationStatuses: statuses,
            hookConfigurationDates: hookDates,
            disabledAgents: preferences.disabledHookAgents,
            now: now
        )
        if agentCards != nextCards {
            agentCards = nextCards
        }

        let nextHealth = AgentDiscovery.buildHealthSummaries(
            snapshot: snapshot,
            processSnapshots: processSnapshots,
            integrationStatuses: statuses,
            hookConfigurationDates: hookDates,
            sessionLogAgents: sessionLogAgents
        )
        if healthSummaries != nextHealth {
            healthSummaries = nextHealth
        }
        updateMenuBarIndicator()
    }

    private func updateMenuBarIndicator() {
        let tint: MenuBarTint
        if latestUnresolvedIncident?.severity == .critical {
            tint = .red
        } else if unresolvedAlertCount > 0 {
            tint = .orange
        } else if runningAgentCards.contains(where: { !$0.inFlightTools.isEmpty }) {
            tint = .green
        } else if waitingPermissionCount > 0 {
            tint = .orange
        } else if generatingAgentCount > 0 {
            tint = .blue
        } else if inFlightCount > 0 {
            tint = .purple
        } else {
            tint = .primary
        }
        menuBarIndicator.updateIfChanged(
            MenuBarIndicatorState(
                runningAgentCount: runningAgentCount,
                inFlightCount: inFlightCount,
                tint: tint
            )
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
        let nextSnapshot = await eventStore.snapshot(now: now, excludingAgents: preferences.disabledHookAgents)
        if isPopoverOpen || isGuardWindowOpen {
            self.nowTick = now
        }
        if self.snapshot != nextSnapshot {
            self.snapshot = nextSnapshot
        }
        rebuildDerivedState(now: now)
    }

    private var historyRefreshTask: Task<Void, Never>?
    private var needsTrailingHistoryRefresh = false

    private func scheduleHistoryRefresh() {
        guard isPopoverOpen || isGuardWindowOpen else { return }
        guard historyRefreshTask == nil else {
            needsTrailingHistoryRefresh = true
            return
        }
        historyRefreshTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard let self else { return }
            guard self.isPopoverOpen || self.isGuardWindowOpen else {
                self.historyRefreshTask = nil
                self.needsTrailingHistoryRefresh = false
                return
            }
            let store = self.historyStore
            let disabled = self.preferences.disabledHookAgents
            let dayStart = Calendar.current.startOfDay(for: Date())
            let sessionLimit: Int? = self.isGuardWindowOpen && self.guardTab == .sessions ? nil : 250
            let fetchPopupObservations = self.isPopoverOpen
            let fetched: (sessions: [SessionRecord], osByAgent: [AgentKind: [ActivityHistoryItem]]) = await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    let filteredSessions = store?.querySessions(excludingAgents: disabled, limit: sessionLimit) ?? []
                    var grouped: [AgentKind: [ActivityHistoryItem]] = [:]
                    if fetchPopupObservations, let store {
                        let osPage = store.query(ActivityHistoryQuery(
                            agents: Set(AgentKind.allCases).subtracting(disabled),
                            recordKinds: [.processObservation, .socketObservation],
                            dateFrom: dayStart,
                            sortNewestFirst: true,
                            limit: 160,
                            includeTotalCount: false
                        ))
                        for item in osPage.items where !disabled.contains(item.agent) {
                            if (grouped[item.agent]?.count ?? 0) < 40 {
                                grouped[item.agent, default: []].append(item)
                            }
                        }
                    }
                    continuation.resume(returning: (filteredSessions, grouped))
                }
            }
            if self.historicalSessions != fetched.sessions { self.historicalSessions = fetched.sessions }
            if fetchPopupObservations && self.recentOSObservationsByAgent != fetched.osByAgent { self.recentOSObservationsByAgent = fetched.osByAgent }
            self.historyRevision &+= 1
            self.historyRefreshTask = nil
            if self.needsTrailingHistoryRefresh {
                self.needsTrailingHistoryRefresh = false
                self.scheduleHistoryRefresh()
            }
        }
    }

    private var isRefreshingPolicy = false

    private func refreshPolicyHealth() {
        guard !isRefreshingPolicy else { return }
        isRefreshingPolicy = true
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isRefreshingPolicy = false }
            do {
                let policy = try await self.policyManager.refreshPolicy()
                if self.guardPolicy != policy { self.guardPolicy = policy }
                if self.policyManager.consumeProjectionRestorationNotice() {
                    self.lastErrorMessage = "Agent Guard restored the local hook policy from the verified system policy. Review recent policy changes."
                }
            } catch {
                if self.guardPolicyStore.isProtectMarkerPresent() || self.guardPolicy.mode == .protect || self.guardPolicy.hasBlockedSessions {
                    self.lastErrorMessage = "Agent Guard policy could not be verified: \(error.localizedDescription)"
                }
            }
        }
    }

    private var lastLifecycleReconcile = Date.distantPast

    private func refreshProcessSnapshots() {
        guard !isSamplingProcesses, !hasPreparedTermination else { return }
        if guardPolicy.isMonitoringPaused {
            activePublicSockets.removeAll()
            if extensionController.esSnapshot?.authorizationActive == true ||
                extensionController.neSnapshot?.destinationBlockingActive == true {
                pollOSExtensionDeltas(from: processSnapshots, audioObservations: [])
            }
            return
        }
        isSamplingProcesses = true
        let monitor = processMonitor
        let home = installer.homeDirectory
        let disabled = preferences.disabledHookAgents
        let audioMonitor = coreAudioMonitor
        let monitorAudio = !guardPolicy.isMonitoringPaused
        let enabledNetworkAgents = Set([AgentKind.claudeCode, .codex, .antigravity]).subtracting(disabled)
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let sampled = monitor.sampleAgents(networkAgents: enabledNetworkAgents) { proc in
                guard let kind = ProcessMonitor.classifyAgent(proc), !disabled.contains(kind) else { return nil }
                return kind
            }
            var audioAgentByPID: [Int32: AgentKind] = [:]
            if monitorAudio {
                for (agent, snapshot) in sampled where !disabled.contains(agent) {
                    for process in snapshot.allObservedProcesses {
                        audioAgentByPID[process.pid] = agent
                    }
                }
            }
            let sampledAudio = audioMonitor.sampleTransitions(agentByPID: audioAgentByPID)
            let liveClaude = disabled.contains(.claudeCode) ? [] : ModelTranscriptReader.liveClaudeSessionIDs(in: home)
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isSamplingProcesses = false
                self.processSnapshots = sampled
                self.reconcileSessionLifecyclesIfNeeded(sampled: sampled, liveClaudeSessionIDs: liveClaude)
                self.refreshTranscriptModels(in: sampled)
                self.evaluateSocketAlerts(in: sampled)
                self.rebuildDerivedState(now: Date())
                self.pollOSExtensionDeltas(from: sampled, audioObservations: sampledAudio)
            }
        }
    }

    private func pollOSExtensionDeltas(from sampled: [AgentKind: AgentProcessSnapshot], audioObservations: [OSAudioObservation]) {
        guard !hasPreparedTermination,
              !guardPolicy.isMonitoringPaused || extensionController.esSnapshot?.authorizationActive == true || extensionController.neSnapshot?.destinationBlockingActive == true else { return }
        let disabled = preferences.disabledHookAgents

        var esSeeds: [ESTrackedProcessSeed] = []
        var neSeeds: [NETrackedAgentSeed] = []
        for (agent, snap) in sampled where !disabled.contains(agent) {
            for proc in snap.allObservedProcesses {
                esSeeds.append(ESTrackedProcessSeed(
                    pid: proc.pid,
                    startTimeSeconds: proc.startTimeSeconds,
                    startTimeMicroseconds: proc.startTimeMicroseconds,
                    agent: agent.rawValue
                ))
                neSeeds.append(NETrackedAgentSeed(
                    pid: proc.pid,
                    pidVersion: 0,
                    startTimeSeconds: proc.startTimeSeconds,
                    startTimeMicroseconds: proc.startTimeMicroseconds,
                    agent: agent.rawValue
                ))
            }
        }

        let sensitivePatterns = Array(Set(
            guardPolicy.rules
                .filter { $0.isEnabled }
                .flatMap(\.pathPatterns)
        )).sorted()
        let seedBundle = ESObservationSeedBundle(
            seeds: esSeeds,
            userHomeDirectory: installer.homeDirectory.path,
            sensitivePatterns: sensitivePatterns
        )
        if !guardPolicy.isMonitoringPaused && !audioObservations.isEmpty {
            collector.ingestOSObservations(
                esBatch: nil, neBatch: nil, processSnapshots: sampled, audioObservations: audioObservations
            )
        }

        Task { @MainActor [weak self] in
            guard let self else { return }
            let (esBatch, neBatch) = await self.extensionController.fetchObservationDeltas(
                esSeedBundle: seedBundle,
                neSeeds: neSeeds
            )
            if !self.guardPolicy.isMonitoringPaused, let neBatch, !neBatch.flows.isEmpty {
                let currentDisabled = self.preferences.disabledHookAgents
                var flowsByAgent: [AgentKind: [NEFlowObservation]] = [:]
                for flow in neBatch.flows {
                    guard let raw = flow.agent, let agent = AgentKind(rawValue: raw), !currentDisabled.contains(agent) else { continue }
                    flowsByAgent[agent, default: []].append(flow)
                }
                if !flowsByAgent.isEmpty {
                    self.processSnapshots = self.processMonitor.mergeNEFlows(flowsByAgent, into: self.processSnapshots, now: Date())
                    self.rebuildDerivedState(now: Date())
                }
            }
            if esBatch != nil || neBatch != nil {
                self.collector.ingestOSObservations(
                    esBatch: esBatch,
                    neBatch: neBatch,
                    processSnapshots: self.processSnapshots
                ) { [weak self] committed in
                    Task { @MainActor [weak self] in
                        self?.extensionController.completeObservationDeltas(esBatch: esBatch, neBatch: neBatch, committed: committed)
                    }
                }
            }
        }
    }

    private func reconcileSessionLifecyclesIfNeeded(
        sampled: [AgentKind: AgentProcessSnapshot],
        liveClaudeSessionIDs: Set<String>?
    ) {
        let now = Date()
        guard now.timeIntervalSince(lastLifecycleReconcile) >= 4.0 else { return }
        lastLifecycleReconcile = now
        let trackedAgents: [AgentKind] = [.claudeCode, .codex, .antigravity].filter { !preferences.disabledHookAgents.contains($0) }
        guard !trackedAgents.isEmpty else { return }
        let inactive = Set(trackedAgents.filter { sampled[$0]?.isRunning != true })
        collector.reconcileSessions(inactiveAgents: inactive, liveClaudeSessionIDs: liveClaudeSessionIDs)
    }

    private func refreshTranscriptModels(in snapshots: [AgentKind: AgentProcessSnapshot]) {
        let now = Date()
        guard !isScanningTranscriptModels, now.timeIntervalSince(lastTranscriptModelScan) >= 20 else { return }
        let disabled = preferences.disabledHookAgents
        let agents = [AgentKind.claudeCode, .antigravity].filter {
            !disabled.contains($0) && snapshots[$0]?.isRunning == true && ($0 == .claudeCode || integrationStatusMap[$0]?.isInstalled != true)
        }
        let hasRunningUsageAgent = [AgentKind.claudeCode, .codex, .antigravity].contains { !disabled.contains($0) && snapshots[$0]?.isRunning == true }
        guard !agents.isEmpty || hasRunningUsageAgent else { return }
        isScanningTranscriptModels = true
        lastTranscriptModelScan = now
        let home = installer.homeDirectory
        let collector = self.collector
        let scanTokens = hasRunningUsageAgent
        transcriptQueue.async { [weak self] in
            if !agents.isEmpty {
                collector.recordTranscriptModels(agents.compactMap { ModelTranscriptReader.latest(in: home, for: $0, now: now) })
            }
            if scanTokens {
                collector.scanTranscriptTokens(homeDirectory: home, now: now)
            }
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

        let disabled = preferences.disabledHookAgents
        for (agent, snap) in snapshots where !disabled.contains(agent) {
            var processes: [Int32: ObservedProcess]?
            for conn in snap.networkConnections where conn.destinationClass == .publicInternet &&
                (conn.direction == .outbound || conn.direction == .unknown) && conn.isConnectionActive {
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
                    self.extensionController.refreshStatusIfNeeded()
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
        if isPopoverOpen || isGuardWindowOpen {
            let nextUITimer = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.nowTick = Date()
                    if self.isPopoverOpen && self.preferences.showActivityGraph {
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
