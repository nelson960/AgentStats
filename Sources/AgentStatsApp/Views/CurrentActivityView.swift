import SwiftUI
import AgentStatsCore

struct CurrentActivityView: View {
    let cards: [AgentCardState]
    let recentEvents: [ToolEvent]
    let workingCount: Int
    let expandedAgent: AgentKind?
    let now: Date
    @ObservedObject var preferences: ActivityPreferences
    let onToggleInspector: (AgentKind) -> Void
    let onOpenSettings: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Current activity")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(workingCount > 0 ? "\(workingCount) \(workingCount == 1 ? "agent" : "agents") working" : "\(cards.count) detected")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(workingCount > 0 ? Color.green : .secondary)
            }

            if cards.isEmpty {
                HStack(spacing: 8) {
                    Text("No active AI agents detected.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Configure Hooks") {
                        onOpenSettings()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.04)))
            } else {
                ForEach(cards) { card in
                    AgentActivityCard(
                        card: card,
                        recentEvents: recentEvents,
                        isExpanded: expandedAgent == card.agent,
                        now: now,
                        preferences: preferences,
                        onToggleExpand: { onToggleInspector(card.agent) }
                    )
                }
            }
        }
    }
}

private struct AgentActivityCard: View {
    let card: AgentCardState
    let recentEvents: [ToolEvent]
    let isExpanded: Bool
    let now: Date
    @ObservedObject var preferences: ActivityPreferences
    let onToggleExpand: () -> Void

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
                    now: now,
                    preferences: preferences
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
            compactStatusContent(
                dotColor: .orange,
                statusText: "Waiting for permission",
                subtitle: card.waitingReason ?? "Harness requested user approval",
                trailingText: card.waitingSince.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) }
            )
        case .generating:
            compactStatusContent(
                dotColor: .blue,
                statusText: "Generating",
                subtitle: (card.generatingModel.flatMap { $0 == "auto" ? nil : $0 }) ?? "Active model turn",
                trailingText: card.generatingStartedAt.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) }
            )
        case .backgroundActivity:
            compactStatusContent(
                dotColor: .purple,
                statusText: "Background activity",
                subtitle: backgroundSubtitle,
                trailingText: card.lastActivityAt.map { FormatHelpers.relativeTime(from: $0, to: now) }
            )
        case .monitoringIncomplete:
            compactSingleLineRow(
                dotColor: .orange,
                label: "Monitoring incomplete",
                trailing: "Partial coverage"
            )
        case .disconnected:
            compactSingleLineRow(
                dotColor: .red,
                label: "Disconnected",
                trailing: "Needs repair"
            )
        case .idle:
            compactSingleLineRow(
                dotColor: .secondary.opacity(0.6),
                label: idleSummaryText,
                trailing: card.lastActivityAt.map { FormatHelpers.relativeTime(from: $0, to: now) } ?? ""
            )
        }
    }

    private var executingContent: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 7) {
                AgentBadgeIcon(agent: card.agent)
                Text(card.agent.displayName)
                    .font(.caption.weight(.semibold))

                if preferences.showCPURAM, let proc = card.processSnapshot, proc.isRunning {
                    Text(formatResources(proc))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if let firstTool = card.inFlightTools.first {
                    let elapsed = max(0, Int(now.timeIntervalSince(firstTool.timestamp)))
                    HStack(spacing: 4) {
                        Circle().fill(Color.green).frame(width: 5, height: 5)
                        Text("Running · \(FormatHelpers.durationSeconds(elapsed))")
                            .font(.caption2.weight(.medium).monospacedDigit())
                            .foregroundStyle(.green)
                    }
                }
            }

            ForEach(card.inFlightTools) { tool in
                VStack(alignment: .leading, spacing: 2) {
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
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
            }

            if preferences.isVisible(.childProcesses),
               let firstChild = card.processSnapshot?.workChildProcesses.first {
                HStack(spacing: 4) {
                    Text("↳ \(firstChild.name)")
                    if preferences.isVisible(.processID) {
                        Text("· PID \(firstChild.pid)")
                    }
                    if let extraCount = card.processSnapshot?.workChildProcesses.count, extraCount > 1 {
                        Text("(+\(extraCount - 1))")
                    }
                }
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }
        }
    }

    private func compactStatusContent(
        dotColor: Color,
        statusText: String,
        subtitle: String,
        trailingText: String?
    ) -> some View {
        HStack(spacing: 8) {
            AgentBadgeIcon(agent: card.agent)

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    Text(card.agent.displayName)
                        .font(.caption.weight(.semibold))
                    if preferences.showCPURAM, let proc = card.processSnapshot, proc.isRunning {
                        Text(formatResources(proc))
                            .font(.system(size: 10).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                HStack(spacing: 4) {
                    Circle().fill(dotColor).frame(width: 5, height: 5)
                    Text("\(statusText) · \(subtitle)")
                        .font(.caption2)
                        .foregroundStyle(dotColor)
                        .lineLimit(1)
                }
            }

            Spacer()

            if let trailingText {
                Text(trailingText)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(dotColor)
            }
        }
    }

    private func compactSingleLineRow(dotColor: Color, label: String, trailing: String) -> some View {
        HStack(spacing: 7) {
            AgentBadgeIcon(agent: card.agent, compact: true)
            Text(card.agent.displayName)
                .font(.caption.weight(.medium))
            Circle().fill(dotColor).frame(width: 5, height: 5)
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
            Spacer()
            if !trailing.isEmpty {
                Text(trailing)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var idleSummaryText: String {
        if let last = card.lastCompletedTool {
            return "Idle · \(last.completedTitle.lowercased())"
        }
        return "Idle"
    }

    private var backgroundSubtitle: String {
        if let first = card.processSnapshot?.workChildProcesses.first {
            let count = card.processSnapshot?.workChildProcesses.count ?? 1
            return count > 1 ? "\(first.name) (+\(count - 1) child)" : "\(first.name) (PID \(first.pid))"
        }
        return "Observed child process running"
    }

    private var cardBackgroundColor: Color {
        switch card.status {
        case .executingTools: return Color.green.opacity(0.05)
        case .waitingForPermission: return Color.orange.opacity(0.07)
        case .generating: return Color.blue.opacity(0.06)
        case .backgroundActivity: return Color.purple.opacity(0.05)
        case .monitoringIncomplete: return Color.orange.opacity(0.04)
        case .disconnected: return Color.red.opacity(0.05)
        case .idle: return Color.primary.opacity(0.03)
        }
    }

    private var cardBorderColor: Color {
        switch card.status {
        case .executingTools: return Color.green.opacity(0.18)
        case .waitingForPermission: return Color.orange.opacity(0.24)
        case .generating: return Color.blue.opacity(0.18)
        case .backgroundActivity: return Color.purple.opacity(0.18)
        case .monitoringIncomplete: return Color.orange.opacity(0.18)
        case .disconnected: return Color.red.opacity(0.20)
        case .idle: return Color.primary.opacity(0.06)
        }
    }

    private func formatResources(_ proc: AgentProcessSnapshot) -> String {
        let memMB = Double(proc.totalMemoryBytes) / (1024 * 1024)
        return String(format: "%.1f%% · %.0f MB", proc.totalCPUPercent, memMB)
    }
}

struct AgentBadgeIcon: View {
    let agent: AgentKind
    var compact: Bool = false

    var body: some View {
        let size: CGFloat = compact ? 19 : 23
        let markSize: CGFloat = compact ? 13 : 16
        AgentBrandMark(agent: agent, iconSize: markSize)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: compact ? 5 : 6, style: .continuous)
                    .fill(tintColor.opacity(0.14))
            )
    }

    private var tintColor: Color {
        switch agent {
        case .claudeCode: return Color(red: 0.85, green: 0.47, blue: 0.34)
        case .codex: return Color(red: 0.34, green: 0.44, blue: 0.98)
        case .antigravity: return Color(red: 0.26, green: 0.52, blue: 0.96)
        case .other: return .gray
        }
    }
}
