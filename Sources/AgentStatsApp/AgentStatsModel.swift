import Foundation
import AppKit
import Combine
import AgentStatsCore

@MainActor
public final class AgentStatsModel: ObservableObject {
    @Published public private(set) var snapshot = EventStoreSnapshot()
    @Published public private(set) var agentCards: [AgentCardState] = []
    @Published public private(set) var healthSummaries: [AgentHealthSummary] = []
    @Published public private(set) var processSnapshots: [AgentKind: AgentProcessSnapshot] = [:]
    @Published public private(set) var integrations: [DiscoveredIntegration] = []
    @Published public var expandedInspectorAgent: AgentKind?
    @Published public var searchText: String = ""
    @Published public var lastErrorMessage: String?
    @Published public var nowTick: Date = Date()

    public let preferences: ActivityPreferences

    private let eventStore: EventStore
    private let collector: EventCollector
    private let processMonitor: ProcessMonitor
    private let installer: IntegrationInstaller

    private var refreshPending = false
    private var processTimer: Timer?
    private var uiTickTimer: Timer?
    private var wakeObserver: NSObjectProtocol?
    private var isStarted = false
    private var isPopoverOpen = false

    public init(preferences: ActivityPreferences = ActivityPreferences()) {
        self.preferences = preferences
        self.eventStore = EventStore()
        self.processMonitor = ProcessMonitor()
        self.installer = IntegrationInstaller()

        var collectorRef: EventCollector?
        let store = self.eventStore
        let weakSelfBox = WeakBox<AgentStatsModel>()
        collectorRef = EventCollector(eventStore: store) {
            Task { @MainActor in
                weakSelfBox.value?.scheduleSnapshotRefresh()
            }
        }
        self.collector = collectorRef!
        weakSelfBox.value = self

        startIfNeeded()
    }

    public func startIfNeeded() {
        guard !isStarted else { return }
        isStarted = true
        refreshIntegrations()
        collector.start()
        refreshProcessSnapshots()
        scheduleSnapshotRefresh()
        restartTimers()
        registerWakeObserver()
    }

    deinit {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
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
        if open {
            refreshProcessSnapshots()
            scheduleSnapshotRefresh()
        }
        restartTimers()
    }

    public func refreshIntegrations() {
        integrations = AgentDiscovery.discoverIntegrations(installer: installer)
        let codexEnabled = integrations.first(where: { $0.agent == .codex })?.hookStatus.isInstalled ?? false
        collector.setCodexSessionMonitoringEnabled(codexEnabled)
        rebuildDerivedState(now: Date())
    }

    public func refreshStatus() {
        refreshIntegrations()
        refreshProcessSnapshots()
        Task { @MainActor [weak self] in
            await self?.refreshSnapshotNow()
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
        do {
            if enable {
                try installer.install(for: agent)
            } else {
                try installer.uninstall(for: agent)
            }
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = error.localizedDescription
        }
        refreshIntegrations()
        if !enable {
            Task { @MainActor [weak self] in
                guard let self else { return }
                await self.eventStore.clearAgent(agent)
                await self.refreshSnapshotNow()
            }
        }
    }

    public func disableAllIntegrations() {
        do {
            try installer.uninstallAll()
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = error.localizedDescription
        }
        refreshIntegrations()
        Task { @MainActor [weak self] in
            guard let self else { return }
            for agent in [AgentKind.claudeCode, .codex, .antigravity] {
                await self.eventStore.clearAgent(agent)
            }
            await self.refreshSnapshotNow()
        }
    }

    public func clearToday() {
        Task {
            await eventStore.clearToday()
            await refreshSnapshotNow()
        }
    }

    public func copyToPasteboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }

    public var activeAgentCount: Int {
        agentCards.count
    }

    public var workingAgentCount: Int {
        agentCards.filter {
            $0.status == .executingTools ||
            $0.status == .generating ||
            $0.status == .waitingForPermission ||
            $0.status == .backgroundActivity
        }.count
    }

    public var generatingAgentCount: Int {
        agentCards.filter { $0.status == .generating }.count
    }

    public var waitingPermissionCount: Int {
        agentCards.filter { $0.status == .waitingForPermission }.count
    }

    public var inFlightCount: Int {
        snapshot.activeCalls.count
    }

    private var integrationStatusMap: [AgentKind: IntegrationInstallStatus] {
        Dictionary(uniqueKeysWithValues: integrations.map { ($0.agent, $0.hookStatus) })
    }

    private func rebuildDerivedState(now: Date) {
        let statuses = integrationStatusMap
        let enabledAgents = Set(statuses.filter { $0.value.isInstalled }.map(\.key)).union([.other])
        let scopedProcessSnapshots = processSnapshots.filter { enabledAgents.contains($0.key) }

        self.agentCards = AgentDiscovery.buildAgentCards(
            snapshot: snapshot,
            processSnapshots: scopedProcessSnapshots,
            integrationStatuses: statuses,
            now: now
        ).filter { enabledAgents.contains($0.agent) }

        self.healthSummaries = AgentDiscovery.buildHealthSummaries(
            snapshot: snapshot,
            processSnapshots: scopedProcessSnapshots,
            integrationStatuses: statuses
        )
    }

    // MARK: - Internal Scheduling & Batching

    private func scheduleSnapshotRefresh() {
        guard !refreshPending else { return }
        refreshPending = true
        Task { @MainActor [weak self] in
            // Coalesce bursty events into <= ~6-7 UI updates/sec (<150ms latency)
            try? await Task.sleep(nanoseconds: 120_000_000)
            guard let self else { return }
            self.refreshPending = false
            await self.refreshSnapshotNow()
        }
    }

    private func refreshSnapshotNow() async {
        let now = Date()
        let nextSnapshot = await eventStore.snapshot(now: now)
        self.nowTick = now
        self.snapshot = nextSnapshot
        rebuildDerivedState(now: now)
    }

    private func refreshProcessSnapshots() {
        let monitor = processMonitor
        let networkTargets: Set<AgentKind> = (isPopoverOpen && expandedInspectorAgent != nil)
            ? [expandedInspectorAgent!]
            : []
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let sampled = monitor.sampleAgents(networkAgents: networkTargets)
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.processSnapshots = sampled
                self.rebuildDerivedState(now: Date())
            }
        }
    }

    private func restartTimers() {
        processTimer?.invalidate()
        let procInterval: TimeInterval = isPopoverOpen ? 1.5 : 3.5
        processTimer = Timer.scheduledTimer(withTimeInterval: procInterval, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshProcessSnapshots()
            }
        }

        uiTickTimer?.invalidate()
        if isPopoverOpen {
            uiTickTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.nowTick = Date()
                    if self.preferences.showActivityGraph {
                        await self.refreshSnapshotNow()
                    }
                }
            }
        }
    }
}

private final class WeakBox<T: AnyObject>: @unchecked Sendable {
    weak var value: T?
}
