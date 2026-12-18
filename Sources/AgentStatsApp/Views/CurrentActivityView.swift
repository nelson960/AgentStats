import SwiftUI
import AgentStatsCore

struct CurrentActivityView: View {
    let cards: [AgentCardState]
    let recentEvents: [ToolEvent]
    let osObservationsForAgent: (AgentKind) -> [ActivityHistoryItem]
    let sessionsForAgent: (AgentKind) -> [SessionRecord]
    let todayTokensForAgent: (AgentKind) -> TokenUsageRecord?
    let selectedTabForAgent: (AgentKind) -> Binding<InspectorTab>
    let workingCount: Int
    let hasConfiguredIntegrations: Bool
    let expandedAgent: AgentKind?
    let now: Date
    @ObservedObject var preferences: ActivityPreferences
    let onToggleInspector: (AgentKind) -> Void
    let onOpenSettings: () -> Void
    let onOpenActivity: (ToolEvent) -> Void
    let onOpenHistoryItem: (ActivityHistoryItem) -> Void
    let onInspectSession: (SessionRecord, SessionDetailTab) -> Void
    let onInspectTodayUsage: (AgentKind, SessionRecord?) -> Void
    var onStopProcess: ((AgentKind, ObservedProcess) -> Void)?
    var onStopWorkers: ((AgentKind) -> Void)?
    var onStopAgent: ((AgentKind) -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Current activity")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if workingCount > 0 {
                    Text("\(workingCount) \(workingCount == 1 ? "agent" : "agents") active")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(Color.green)
                }
            }

            if cards.isEmpty {
                HStack(spacing: 8) {
                    Text("No active AI agents detected.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if !hasConfiguredIntegrations {
                        Button("Enable Agents") {
                            onOpenSettings()
                        }
                        .buttonStyle(.link)
                        .font(.caption2)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.04)))
            } else {
                ForEach(cards) { card in
                    AgentActivityCard(
                        card: card,
                        recentEvents: recentEvents,
                        osObservations: osObservationsForAgent(card.agent),
                        sessions: sessionsForAgent(card.agent),
                        todayTokens: todayTokensForAgent(card.agent),
                        selectedTab: selectedTabForAgent(card.agent),
                        isExpanded: expandedAgent == card.agent,
                        now: now,
                        preferences: preferences,
                        onToggleExpand: { onToggleInspector(card.agent) },
                        onStopProcess: { proc in onStopProcess?(card.agent, proc) },
                        onStopWorkers: { onStopWorkers?(card.agent) },
                        onStopAgent: { onStopAgent?(card.agent) },
                        onOpenActivity: onOpenActivity,
                        onOpenHistoryItem: onOpenHistoryItem,
                        onInspectSession: onInspectSession,
                        onInspectTodayUsage: onInspectTodayUsage
                    )
                }
            }
        }
    }
}

private struct AgentActivityCard: View {
    let card: AgentCardState
    let recentEvents: [ToolEvent]
    let osObservations: [ActivityHistoryItem]
    let sessions: [SessionRecord]
    let todayTokens: TokenUsageRecord?
    @Binding var selectedTab: InspectorTab
    let isExpanded: Bool
    let now: Date
    @ObservedObject var preferences: ActivityPreferences
    let onToggleExpand: () -> Void
    var onStopProcess: ((ObservedProcess) -> Void)?
    var onStopWorkers: (() -> Void)?
    var onStopAgent: (() -> Void)?
    let onOpenActivity: (ToolEvent) -> Void
    let onOpenHistoryItem: (ActivityHistoryItem) -> Void
    let onInspectSession: (SessionRecord, SessionDetailTab) -> Void
    let onInspectTodayUsage: (AgentKind, SessionRecord?) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button(action: onToggleExpand) {
                headerContent
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                AgentInspectorView(
                    card: card,
                    recentEvents: recentEvents,
                    osObservations: osObservations,
                    sessions: sessions,
                    todayTokens: todayTokens,
                    now: now,
                    selectedTab: $selectedTab,
                    preferences: preferences,
                    onStopProcess: onStopProcess,
                    onStopWorkers: onStopWorkers,
                    onStopAgent: onStopAgent,
                    onOpenActivity: onOpenActivity,
                    onOpenHistoryItem: onOpenHistoryItem,
                    onInspectSession: onInspectSession,
                    onInspectTodayUsage: onInspectTodayUsage
                )
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, isCompactIdle ? 6 : 8)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(cardBackgroundColor)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(cardBorderColor, lineWidth: 0.75)
        )
    }

    private var isCompactIdle: Bool {
        !isExpanded && (card.status == .idle || card.status == .monitoringIncomplete || card.status == .disconnected)
    }

    @ViewBuilder
    private var headerContent: some View {
        switch card.status {
        case .executingTools:
            executingContent
        case .waitingForPermission:
            statusCardContent(
                dotColor: .orange,
                statusText: "Waiting",
                subtitle: card.waitingReason ?? "Requested permission",
                trailingText: card.waitingSince.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) }
            )
        case .generating:
            statusCardContent(
                dotColor: .blue,
                statusText: "Generating",
                subtitle: activeModelLabel ?? "Active model turn",
                trailingText: card.generatingStartedAt.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) }
            )
        case .backgroundActivity:
            statusCardContent(
                dotColor: .purple,
                statusText: "Background",
                subtitle: backgroundSubtitle,
                trailingText: card.lastActivityAt.map { FormatHelpers.relativeTime(from: $0, to: now) }
            )
        case .monitoringIncomplete:
            inactiveCardContent(
                dotColor: .secondary,
                statusBadge: "Partial",
                detailText: latestModelLabel.map { "Hooks off · \($0)" } ??
                    (card.agent == .codex ? "Hooks off · Session logs and macOS" : "Hooks off · macOS observation"),
                trailingTime: nil
            )
        case .disconnected:
            inactiveCardContent(
                dotColor: .orange,
                statusBadge: "Repair hooks",
                detailText: nil,
                trailingTime: nil
            )
        case .idle:
            inactiveCardContent(
                dotColor: .secondary.opacity(0.65),
                statusBadge: "Idle",
                detailText: latestModelLabel ?? card.lastCompletedTool?.completedTitle,
                trailingTime: card.lastActivityAt.map { FormatHelpers.relativeTime(from: $0, to: now) }
            )
        }
    }

    private var activeModelLabel: String? {
        let active = card.activeModels
        let modelCount = Set(active.map { $0.model.name }).count
        if modelCount > 1 { return "\(modelCount) models active" }
        guard let session = active.first else { return nil }
        if session.model.isAuxiliary { return "Background session · \(session.model.name)" }
        return session.isSelection ? "Selected · \(session.model.name)" : session.model.name
    }

    private var latestModelLabel: String? {
        guard let session = card.latestModel else { return nil }
        return session.isSelection ? "Selected · \(session.model.name)" : "Last used · \(session.model.name)"
    }

    private var executingContent: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                AgentBadgeIcon(agent: card.agent)
                Text(card.agent.displayName)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)

                Spacer(minLength: 8)

                if let firstTool = card.inFlightTools.first {
                    let elapsed = max(0, Int(now.timeIntervalSince(firstTool.timestamp)))
                    statusPill(dotColor: .green, text: "Running · \(FormatHelpers.durationSeconds(elapsed))")
                }

                disclosureChevron
            }

            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(card.inFlightTools.enumerated()), id: \.element.id) { index, tool in
                    HStack(alignment: .center, spacing: 8) {
                        VStack(alignment: .leading, spacing: 1) {
                            if preferences.isVisible(.operation) {
                                Text(tool.summary.isEmpty ? tool.displayTitle : tool.summary)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            HStack(spacing: 4) {
                                if let dir = tool.shortenedWorkingDirectory {
                                    Text(URL(fileURLWithPath: dir).lastPathComponent)
                                    Text("·")
                                }
                                Text(tool.category.displayName)
                                if let model = tool.model?.name {
                                    Text("·")
                                    Text(model).lineLimit(1)
                                }
                            }
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        }

                        Spacer(minLength: 6)

                        if index == 0, let metricsText = compactResourceText {
                            resourceChip(metricsText)
                        }
                    }
                }

                if card.inFlightTools.isEmpty, let metricsText = compactResourceText {
                    HStack {
                        Spacer()
                        resourceChip(metricsText)
                    }
                }

                if let snap = card.processSnapshot {
                    activeChildRow(for: snap)
                }
            }
            .padding(.leading, 31)
        }
    }

    private func statusCardContent(
        dotColor: Color,
        statusText: String,
        subtitle: String,
        trailingText: String?
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                AgentBadgeIcon(agent: card.agent)

                Text(card.agent.displayName)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)

                Spacer(minLength: 8)

                let pillText = trailingText.map { "\(statusText) · \($0)" } ?? statusText
                statusPill(dotColor: dotColor, text: pillText)

                disclosureChevron
            }

            HStack(spacing: 8) {
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 6)

                if let metricsText = compactResourceText {
                    resourceChip(metricsText)
                }
            }
            .padding(.leading, 31)

            if let snap = card.processSnapshot {
                activeChildRow(for: snap)
                    .padding(.leading, 31)
            }
        }
    }

    @ViewBuilder
    private func activeChildRow(for snapshot: AgentProcessSnapshot) -> some View {
        let workers = snapshot.activeWorkerProcesses
        if preferences.isVisible(.childProcesses), let firstChild = workers.first {
            HStack(spacing: 4) {
                Text("↳ \(workerSummaryLabel(firstChild))")
                    .lineLimit(1)
                    .truncationMode(.middle)
                if preferences.isVisible(.processID) {
                    Text("· PID \(firstChild.pid)")
                }
                if workers.count > 1 {
                    Text("(+\(workers.count - 1))")
                }
            }
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
    }

    private func workerSummaryLabel(_ proc: ObservedProcess) -> String {
        let rawCmd = (proc.commandLine ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        for prefix in ["zsh -c ", "/bin/zsh -c ", "sh -c ", "/bin/sh -c ", "bash -c ", "/bin/bash -c "] {
            if rawCmd.hasPrefix(prefix) {
                let inner = String(rawCmd.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !inner.isEmpty {
                    return inner
                }
            }
        }
        return proc.name
    }

    private func inactiveCardContent(
        dotColor: Color,
        statusBadge: String,
        detailText: String?,
        trailingTime: String?
    ) -> some View {
        let metricsText = compactResourceText
        return VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                AgentBadgeIcon(agent: card.agent, compact: true)
                Text(card.agent.displayName)
                    .font(.caption.weight(.medium))
                    .lineLimit(1)

                Spacer(minLength: 8)

                HStack(spacing: 5) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 5, height: 5)
                    Text(trailingTime.map { "\(statusBadge) · \($0)" } ?? statusBadge)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                }

                disclosureChevron
            }

            if detailText != nil || metricsText != nil {
                HStack(spacing: 8) {
                    if let detailText, !detailText.isEmpty {
                        Text(detailText)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }

                    Spacer(minLength: 6)

                    if let metricsText {
                        resourceChip(metricsText)
                    }
                }
                .padding(.leading, 27)
            }
        }
    }

    private var compactResourceText: String? {
        guard !isExpanded,
              preferences.showCPURAM,
              let proc = card.processSnapshot,
              proc.isRunning else {
            return nil
        }
        return formatResources(proc)
    }

    private func statusPill(dotColor: Color, text: String) -> some View {
        HStack(spacing: 4) {
            Circle()
                .fill(dotColor)
                .frame(width: 5, height: 5)
            Text(text)
                .font(.caption2.weight(.medium).monospacedDigit())
                .foregroundStyle(dotColor)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
    }

    private func resourceChip(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 10, design: .monospaced).monospacedDigit())
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .fill(Color.primary.opacity(0.055))
            )
    }

    private var disclosureChevron: some View {
        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
            .font(.system(size: 9, weight: .semibold))
            .foregroundStyle(.tertiary)
    }

    private var backgroundSubtitle: String {
        let workers = card.processSnapshot?.activeWorkerProcesses ?? []
        if let first = workers.first {
            let label = workerSummaryLabel(first)
            return workers.count > 1 ? "\(label) (+\(workers.count - 1) child)" : "\(label) (PID \(first.pid))"
        }
        return "Background worker activity"
    }

    private var cardBackgroundColor: Color {
        switch card.status {
        case .executingTools: return Color.green.opacity(0.05)
        case .waitingForPermission: return Color.orange.opacity(0.07)
        case .generating: return Color.blue.opacity(0.06)
        case .backgroundActivity: return Color.purple.opacity(0.05)
        case .idle, .monitoringIncomplete, .disconnected: return Color.primary.opacity(0.03)
        }
    }

    private var cardBorderColor: Color {
        switch card.status {
        case .executingTools: return Color.green.opacity(0.18)
        case .waitingForPermission: return Color.orange.opacity(0.24)
        case .generating: return Color.blue.opacity(0.18)
        case .backgroundActivity: return Color.purple.opacity(0.18)
        case .idle, .monitoringIncomplete, .disconnected: return Color.primary.opacity(0.06)
        }
    }

    private func formatResources(_ proc: AgentProcessSnapshot) -> String {
        let cpuPart = proc.isCPUSampled ? String(format: "%.1f%%", proc.totalCPUPercent) : "—"
        let memPart = proc.isMemoryAvailable ? FormatHelpers.byteCount(proc.totalMemoryBytes, zero: "0 MB") : "—"
        return "\(cpuPart) · \(memPart)"
    }
}
