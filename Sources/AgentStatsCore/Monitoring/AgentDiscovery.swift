import Foundation

public struct DiscoveredIntegration: Identifiable, Equatable, Sendable {
    public var id: String { agent.rawValue }
    public let agent: AgentKind
    public let isInstalledOnSystem: Bool
    public let hookStatus: IntegrationInstallStatus
    public let configPath: String
    public let hookConfigurationModifiedAt: Date?

    public init(
        agent: AgentKind,
        isInstalledOnSystem: Bool,
        hookStatus: IntegrationInstallStatus,
        configPath: String,
        hookConfigurationModifiedAt: Date? = nil
    ) {
        self.agent = agent
        self.isInstalledOnSystem = isInstalledOnSystem
        self.hookStatus = hookStatus
        self.configPath = configPath
        self.hookConfigurationModifiedAt = hookConfigurationModifiedAt
    }
}

public enum AgentDiscovery {
    public static func discoverIntegrations(
        installer: IntegrationInstaller = IntegrationInstaller(),
        policy: GuardPolicySnapshot? = nil
    ) -> [DiscoveredIntegration] {
        lazy var bundleIssue = installer.bundledForwarderIssue()
        return HookLifecycleCoordinator.supportedAgents.map { agent in
            let configPath = installer.configURL(for: agent)?.path ?? ""
            let dirExists = installer.agentDirectoryExists(for: agent)
            let gating = policy.map { $0.mode == .protect || $0.hasBlockedSessions } ?? false
            let hookStatus = installer.status(for: agent, requiresPreToolHook: gating, checkBundle: { bundleIssue })
            return DiscoveredIntegration(
                agent: agent,
                isInstalledOnSystem: dirExists || hookStatus.isInstalled,
                hookStatus: hookStatus,
                configPath: configPath,
                hookConfigurationModifiedAt: hookStatus.isInstalled ? installer.configurationModifiedAt(for: agent) : nil
            )
        }
    }

    /// Combines `EventStoreSnapshot`, `ProcessMonitor` snapshots, and integration status
    /// into ordered `AgentCardState` items across all 7 lifecycle/coverage states.
    public static func buildAgentCards(
        snapshot: EventStoreSnapshot,
        processSnapshots: [AgentKind: AgentProcessSnapshot],
        integrationStatuses: [AgentKind: IntegrationInstallStatus] = [:],
        hookConfigurationDates: [AgentKind: Date] = [:],
        disabledAgents: Set<AgentKind> = [],
        now: Date = Date()
    ) -> [AgentCardState] {
        let agents: [AgentKind] = [.claudeCode, .codex, .antigravity, .other]
        var cards: [AgentCardState] = []

        for agent in agents {
            if disabledAgents.contains(agent) { continue }
            let inFlight = snapshot.activeCalls
                .filter { $0.agent == agent }
                .sorted { $0.timestamp > $1.timestamp }
            let proc = processSnapshots[agent]
            let lastCompleted = snapshot.lastCompletedByAgent[agent]
            let lastActivity = snapshot.lastActivityAtByAgent[agent]
            let sessionCount = snapshot.activeSessionIDsByAgent[agent]?.count ?? 0
            let hasActiveSession = sessionCount > 0
            let recentWindowActive = lastActivity.map { now.timeIntervalSince($0) < 300 } ?? false

            let generatingStartedAt = snapshot.activeInvocationsByAgent[agent]
            let waiting = snapshot.waitingForPermissionByAgent[agent]
            let hookStatus = integrationStatuses[agent] ?? .notInstalled
            let hasWorkChildren = proc?.hasActiveWorkload ?? false
            let isRunningProc = proc?.isRunning ?? false

            let health = buildHealthSummary(
                agent: agent,
                snapshot: snapshot,
                hookStatus: hookStatus,
                isProcessRunning: isRunningProc,
                hookConfigurationModifiedAt: hookConfigurationDates[agent],
                sessionLogAvailable: hasSessionLogs(for: agent, snapshot: snapshot, diskAgents: [])
            )

            let shouldInclude = !inFlight.isEmpty
                || waiting != nil
                || generatingStartedAt != nil
                || isRunningProc
                || lastCompleted != nil
                || hasActiveSession
                || recentWindowActive

            guard shouldInclude else { continue }

            let status: AgentRuntimeStatus
            if !inFlight.isEmpty {
                status = .executingTools
            } else if waiting != nil {
                status = .waitingForPermission
            } else if generatingStartedAt != nil {
                status = .generating
            } else if hasWorkChildren {
                status = .backgroundActivity
            } else if case .needsRepair = hookStatus {
                status = .disconnected
            } else if health.badge == .partialCoverage {
                status = .monitoringIncomplete
            } else {
                status = .idle
            }

            cards.append(
                AgentCardState(
                    agent: agent,
                    status: status,
                    activeSessionCount: max(sessionCount, (isRunningProc && !inFlight.isEmpty) ? 1 : sessionCount),
                    inFlightTools: inFlight,
                    pendingTurnCount: snapshot.pendingTurnCountsByAgent[agent] ?? 0,
                    generatingStartedAt: generatingStartedAt,
                    activeModels: snapshot.activeModelsByAgent[agent] ?? [],
                    latestModel: snapshot.latestModelsByAgent[agent],
                    waitingReason: waiting?.reason,
                    waitingSince: waiting?.since,
                    lastCompletedTool: lastCompleted,
                    lastActivityAt: lastActivity,
                    processSnapshot: proc,
                    health: health
                )
            )
        }

        // Sort: active execution/permission/generating/background first, then incomplete/idle/disconnected
        return cards.sorted { lhs, rhs in
            let lRank = statusRank(lhs.status)
            let rRank = statusRank(rhs.status)
            if lRank != rRank { return lRank < rRank }
            let lDate = lhs.inFlightTools.first?.timestamp ?? lhs.waitingSince ?? lhs.generatingStartedAt ?? lhs.lastActivityAt ?? .distantPast
            let rDate = rhs.inFlightTools.first?.timestamp ?? rhs.waitingSince ?? rhs.generatingStartedAt ?? rhs.lastActivityAt ?? .distantPast
            return lDate > rDate
        }
    }

    public static func buildHealthSummaries(
        snapshot: EventStoreSnapshot,
        processSnapshots: [AgentKind: AgentProcessSnapshot],
        integrationStatuses: [AgentKind: IntegrationInstallStatus],
        hookConfigurationDates: [AgentKind: Date] = [:],
        sessionLogAgents: Set<AgentKind> = []
    ) -> [AgentHealthSummary] {
        [AgentKind.antigravity, .codex, .claudeCode].map { agent in
            buildHealthSummary(
                agent: agent,
                snapshot: snapshot,
                hookStatus: integrationStatuses[agent] ?? .notInstalled,
                isProcessRunning: processSnapshots[agent]?.isRunning ?? false,
                hookConfigurationModifiedAt: hookConfigurationDates[agent],
                sessionLogAvailable: hasSessionLogs(for: agent, snapshot: snapshot, diskAgents: sessionLogAgents)
            )
        }
    }

    private static func hasSessionLogs(
        for agent: AgentKind,
        snapshot: EventStoreSnapshot,
        diskAgents: Set<AgentKind>
    ) -> Bool {
        diskAgents.contains(agent)
            || snapshot.lastEventSourceByAgent[agent] == .sessionLog
            || (snapshot.sessionsByAgent[agent]?.contains(where: { $0.sourceStatuses[.sessionLog] == .active }) ?? false)
    }

    private static func buildHealthSummary(
        agent: AgentKind,
        snapshot: EventStoreSnapshot,
        hookStatus: IntegrationInstallStatus,
        isProcessRunning: Bool,
        hookConfigurationModifiedAt: Date?,
        sessionLogAvailable: Bool
    ) -> AgentHealthSummary {
        let lastHook = snapshot.lastHookEventAtByAgent[agent].flatMap {
            hookStatus.isInstalled && $0 >= (hookConfigurationModifiedAt ?? .distantPast) ? $0 : nil
        }
        let lastEventSource = snapshot.lastEventSourceByAgent[agent]
        let badge: IntegrationHealthBadge
        switch hookStatus {
        case .needsRepair:
            badge = .disconnected
        case .installed:
            badge = lastHook == nil ? .hooksInstalled : .hooksConnected
        case .notInstalled:
            if isProcessRunning || lastEventSource == .sessionLog {
                badge = .partialCoverage
            } else {
                badge = .ready
            }
        }

        return AgentHealthSummary(
            agent: agent,
            badge: badge,
            hookStatus: hookStatus,
            isProcessRunning: isProcessRunning,
            activeSessionCount: snapshot.activeSessionIDsByAgent[agent]?.count ?? 0,
            lastEventAt: snapshot.lastActivityAtByAgent[agent],
            lastEventSource: lastEventSource,
            lastHookEventAt: lastHook,
            sessionLogAvailable: sessionLogAvailable
        )
    }

    private static func statusRank(_ status: AgentRuntimeStatus) -> Int {
        switch status {
        case .executingTools: return 0
        case .waitingForPermission: return 1
        case .generating: return 2
        case .backgroundActivity: return 3
        case .monitoringIncomplete: return 4
        case .idle: return 5
        case .disconnected: return 6
        }
    }
}
