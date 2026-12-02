import SwiftUI
import AgentStatsCore

enum InspectorTab: String, CaseIterable, Identifiable {
    case processes = "Processes"
    case files = "Files"
    case network = "Network"
    case tools = "Tools"

    var id: String { rawValue }
}

struct AgentInspectorView: View {
    let card: AgentCardState
    let recentEvents: [ToolEvent]
    let now: Date
    @ObservedObject var preferences: ActivityPreferences

    @State private var selectedTab: InspectorTab = .processes

    private var agentEvents: [ToolEvent] {
        recentEvents.filter { $0.agent == card.agent }
    }

    private var recentFileEvents: [ToolEvent] {
        Array((card.inFlightTools + agentEvents).filter { $0.category == .file }.prefix(25))
    }

    private var recentToolEvents: [ToolEvent] {
        Array((card.inFlightTools + agentEvents).prefix(25))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Divider().opacity(0.4)

            // Summary Row (sessions, child processes, CPU, Memory, Tools)
            HStack(spacing: 12) {
                summaryStat(
                    label: "CPU",
                    value: card.processSnapshot?.isRunning == true
                        ? String(format: "%.1f%%", card.processSnapshot?.totalCPUPercent ?? 0)
                        : "—"
                )
                summaryStat(
                    label: "Memory",
                    value: formatMemory(card.processSnapshot?.totalMemoryBytes ?? 0)
                )
                summaryStat(
                    label: "Tools",
                    value: "\(card.inFlightTools.count)"
                )
                Spacer()
                let workCount = card.processSnapshot?.workChildProcesses.count ?? 0
                let totalChild = card.processSnapshot?.childProcesses.count ?? 0
                Text("\(card.activeSessionCount) \(card.activeSessionCount == 1 ? "session" : "sessions") · \(workCount > 0 ? workCount : totalChild) child")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            // 4-tab switcher
            HStack(spacing: 4) {
                ForEach(InspectorTab.allCases) { tab in
                    Button {
                        selectedTab = tab
                    } label: {
                        Text(tab.rawValue)
                            .font(.caption2.weight(selectedTab == tab ? .semibold : .regular))
                            .foregroundStyle(selectedTab == tab ? Color.primary : Color.secondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(
                                RoundedRectangle(cornerRadius: 5, style: .continuous)
                                    .fill(selectedTab == tab ? Color.primary.opacity(0.1) : Color.clear)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }

            // Tab content renders naturally inside the outer middle ScrollView (no blank empty boxes)
            Group {
                switch selectedTab {
                case .processes:
                    processesSection
                case .files:
                    filesSection
                case .network:
                    networkSection
                case .tools:
                    toolsSection
                }
            }
            .frame(maxWidth: .infinity, alignment: .topLeading)
            .padding(.vertical, 2)
        }
        .padding(.top, 2)
    }

    @ViewBuilder
    private var processesSection: some View {
        let roots = card.processSnapshot?.rootProcesses ?? []
        let children = card.processSnapshot?.childProcesses ?? []

        if roots.isEmpty && children.isEmpty {
            Text("No active OS processes observed for \(card.agent.displayName).")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 5) {
                Text("OS-observed process tree")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)

                ForEach(roots) { root in
                    processRow(proc: root, indent: 0, showArrow: false)
                }
                ForEach(children) { child in
                    processRow(proc: child, indent: child.depth + 1, showArrow: true)
                }
            }
        }
    }

    private func processRow(proc: ObservedProcess, indent: Int, showArrow: Bool) -> some View {
        HStack(alignment: .top, spacing: 6) {
            if showArrow {
                Text(String(repeating: "  ", count: max(0, indent - 1)) + "↳")
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(.top, 1)
            } else {
                Image(systemName: "cpu")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .padding(.top, 2)
            }

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    Text(proc.name)
                        .font(.caption2.weight(.medium))
                        .lineLimit(1)
                    if preferences.isVisible(.processID) {
                        Text("PID \(proc.pid)")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }

                if let pathOrCmd = proc.displayPath, !pathOrCmd.isEmpty {
                    Text(pathOrCmd)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer()

            Text(String(format: "%.1f%%", proc.cpuPercent))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var filesSection: some View {
        if recentFileEvents.isEmpty {
            Text("No harness-reported file operations yet.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 5) {
                Text("Reported by harness")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)

                ForEach(recentFileEvents) { event in
                    let target = event.summary.isEmpty ? event.toolName : event.summary
                    let fileName = (target.contains("/") || target.contains("."))
                        ? URL(fileURLWithPath: target).lastPathComponent
                        : target
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "doc.text")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                            .padding(.top, 2)

                        VStack(alignment: .leading, spacing: 1) {
                            Text(fileName)
                                .font(.caption2.weight(.medium))
                                .lineLimit(1)
                                .truncationMode(.middle)

                            if target != fileName {
                                Text(target)
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            } else if let cwd = event.shortenedWorkingDirectory {
                                Text(cwd)
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }

                        Spacer()
                        Text(event.toolName)
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var networkSection: some View {
        let sockets = card.processSnapshot?.networkConnections ?? []
        if sockets.isEmpty {
            Text("No active TCP/UDP sockets observed on agent PIDs.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 4) {
                Text("OS-observed socket endpoints")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)

                ForEach(sockets.prefix(20)) { sock in
                    HStack(spacing: 6) {
                        Image(systemName: "network")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                        Text(sock.destination)
                            .font(.system(.caption2, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Text("\(sock.protocolName) · \(sock.state)")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var toolsSection: some View {
        if recentToolEvents.isEmpty {
            Text("No harness tool calls recorded yet.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 4) {
                Text("Reported by harness")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)

                ForEach(recentToolEvents) { event in
                    HStack(spacing: 6) {
                        Circle()
                            .fill(event.status == .running ? Color.green : (event.status == .failed ? Color.red : Color.secondary.opacity(0.6)))
                            .frame(width: 5, height: 5)
                        Text(event.summary.isEmpty ? event.toolName : event.summary)
                            .font(.system(.caption2, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Text(event.status == .running ? "Running" : FormatHelpers.relativeTime(from: event.timestamp, to: now))
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private func summaryStat(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label)
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
        }
    }

    private func formatMemory(_ bytes: UInt64) -> String {
        guard bytes > 0 else { return "—" }
        let gb = Double(bytes) / (1024 * 1024 * 1024)
        if gb >= 1.0 {
            return String(format: "%.1f GB", gb)
        }
        let mb = Double(bytes) / (1024 * 1024)
        return String(format: "%.0f MB", mb)
    }
}
