import Foundation

public struct DiscoveredIntegration: Identifiable, Equatable, Sendable {
    public var id: String { agent.rawValue }
    public let agent: AgentKind
    public let isInstalledOnSystem: Bool
    public let hookStatus: IntegrationInstallStatus
    public let configPath: String

    public init(
        agent: AgentKind,
        isInstalledOnSystem: Bool,
        hookStatus: IntegrationInstallStatus,
        configPath: String
    ) {
        self.agent = agent
        self.isInstalledOnSystem = isInstalledOnSystem
        self.hookStatus = hookStatus
        self.configPath = configPath
    }
}

public enum AgentDiscovery {
    public static func discoverIntegrations(
        installer: IntegrationInstaller = IntegrationInstaller()
    ) -> [DiscoveredIntegration] {
        let supported: [AgentKind] = [.claudeCode, .codex, .antigravity]
        return supported.map { agent in
            let configPath = installer.configURL(for: agent)?.path ?? ""
            let dirExists = installer.agentDirectoryExists(for: agent)
            let hookStatus = installer.status(for: agent)
            return DiscoveredIntegration(
                agent: agent,
                isInstalledOnSystem: dirExists || hookStatus.isInstalled,
                hookStatus: hookStatus,
                configPath: configPath
            )
        }
    }

    /// Combines `EventStoreSnapshot`, `ProcessMonitor` snapshots, and integration status
    /// into ordered `AgentCardState` items across all 7 lifecycle/coverage states.
    public static func buildAgentCards(
        snapshot: EventStoreSnapshot,
        processSnapshots: [AgentKind: AgentProcessSnapshot],
        integrationStatuses: [AgentKind: IntegrationInstallStatus] = [:],
        now: Date = Date()
    ) -> [AgentCardState] {
        let agents: [AgentKind] = [.claudeCode, .codex, .antigravity, .other]
        var cards: [AgentCardState] = []

        for agent in agents {
            let inFlight = snapshot.activeCalls.filter { $0.agent == agent }
            let proc = processSnapshots[agent]
            let lastCompleted = snapshot.lastCompletedByAgent[agent]
            let lastActivity = snapshot.lastActivityAtByAgent[agent]
            let lastSource = snapshot.lastEventSourceByAgent[agent]
            let sessionCount = snapshot.activeSessionIDsByAgent[agent]?.count ?? 0
            let hasActiveSession = sessionCount > 0
            let recentWindowActive = lastActivity.map { now.timeIntervalSince($0) < 300 } ?? false

            let generatingStartedAt = snapshot.activeInvocationsByAgent[agent]
            let generatingModel = snapshot.generatingModelByAgent[agent]
            let waiting = snapshot.waitingForPermissionByAgent[agent]
            let hookStatus = integrationStatuses[agent] ?? .notInstalled
            let hasWorkChildren = !(proc?.workChildProcesses.isEmpty ?? true)
            let isRunningProc = proc?.isRunning ?? false

            let health = buildHealthSummary(
                agent: agent,
                hookStatus: hookStatus,
                isProcessRunning: isRunningProc,
                activeSessionCount: sessionCount,
                lastEventAt: lastActivity,
                lastEventSource: lastSource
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
            } else if isRunningProc && !hookStatus.isInstalled && (lastActivity == nil || agent == .codex) {
                // Never infer idle solely from missing telemetry!
                status = .monitoringIncomplete
            } else if isRunningProc || hasActiveSession || recentWindowActive {
                status = .idle
            } else if hookStatus == .notInstalled && lastCompleted != nil {
                status = .disconnected
            } else {
                status = .idle
            }

            cards.append(
                AgentCardState(
                    agent: agent,
                    status: status,
                    activeSessionCount: max(sessionCount, (isRunningProc && !inFlight.isEmpty) ? 1 : sessionCount),
                    inFlightTools: inFlight,
                    generatingStartedAt: generatingStartedAt,
                    generatingModel: generatingModel,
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
        integrationStatuses: [AgentKind: IntegrationInstallStatus]
    ) -> [AgentHealthSummary] {
        [AgentKind.antigravity, .codex, .claudeCode].map { agent in
            buildHealthSummary(
                agent: agent,
                hookStatus: integrationStatuses[agent] ?? .notInstalled,
                isProcessRunning: processSnapshots[agent]?.isRunning ?? false,
                activeSessionCount: snapshot.activeSessionIDsByAgent[agent]?.count ?? 0,
                lastEventAt: snapshot.lastActivityAtByAgent[agent],
                lastEventSource: snapshot.lastEventSourceByAgent[agent]
            )
        }
    }

    private static func buildHealthSummary(
        agent: AgentKind,
        hookStatus: IntegrationInstallStatus,
        isProcessRunning: Bool,
        activeSessionCount: Int,
        lastEventAt: Date?,
        lastEventSource: EventSource?
    ) -> AgentHealthSummary {
        let badge: IntegrationHealthBadge
        switch hookStatus {
        case .needsRepair:
            badge = .disconnected
        case .installed:
            if isProcessRunning || lastEventAt != nil || activeSessionCount > 0 {
                badge = .hooksConnected
            } else {
                badge = .ready
            }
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
            activeSessionCount: activeSessionCount,
            lastEventAt: lastEventAt,
            lastEventSource: lastEventSource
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
