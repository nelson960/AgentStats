import SwiftUI
import AgentStatsCore

enum InspectorTab: String, CaseIterable, Identifiable {
    case processes = "Processes"
    case files = "Disk"
    case network = "Network"
    case tools = "Tools"

    var id: String { rawValue }
}

struct AgentInspectorView: View {
    let card: AgentCardState
    let recentEvents: [ToolEvent]
    let now: Date
    @ObservedObject var preferences: ActivityPreferences
    var onStopProcess: ((ObservedProcess) -> Void)?
    var onStopAgent: (() -> Void)?
    let onOpenActivity: (ToolEvent) -> Void
    let onCopy: (String) -> Void

    @State private var selectedTab: InspectorTab = .processes
    @State private var expandedEventID: UUID?

    private var agentEvents: [ToolEvent] {
        recentEvents.filter { $0.agent == card.agent && $0.toolName != "model_invocation" }
    }

    private var recentFileEvents: [ToolEvent] {
        (card.inFlightTools + agentEvents).filter { $0.category == .file || $0.fileOperations?.isEmpty == false }
    }

    private var recentToolEvents: [ToolEvent] {
        Array((card.inFlightTools + agentEvents).prefix(25))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Divider().opacity(0.4)

            // Unified 4-pill interactive metric-tab strip (eliminates stacked duplicate summary + tab rows)
            HStack(spacing: 5) {
                ForEach(InspectorTab.allCases) { tab in
                    let isSelected = (selectedTab == tab)
                    Button {
                        selectedTab = tab
                    } label: {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(tab.rawValue)
                                .font(.system(size: 10, weight: isSelected ? .semibold : .medium))
                                .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                            Text(tabMetricValue(for: tab))
                                .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                                .foregroundStyle(isSelected ? Color.primary : Color.primary.opacity(0.8))
                                .lineLimit(1)
                                .minimumScaleFactor(0.75)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 5)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(isSelected ? Color.primary.opacity(0.11) : Color.primary.opacity(0.035))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .strokeBorder(isSelected ? Color.primary.opacity(0.22) : Color.clear, lineWidth: 0.75)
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
                let totalProc = roots.count + children.count
                HStack {
                    Text("OS tree · \(card.activeSessionCount)s · \(totalProc)p")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if children.contains(where: { !$0.isRuntimeHelper }), let onStopAgent {
                        Button("Stop workers") {
                            onStopAgent()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .fixedSize()
                    }
                }

                ForEach(roots) { root in
                    processRow(proc: root, indent: 0, showArrow: false, canStop: false)
                }
                ForEach(Array(children.prefix(32))) { child in
                    processRow(proc: child, indent: child.depth + 1, showArrow: true, canStop: !child.isRuntimeHelper)
                }
            }
        }
    }

    private func processRow(proc: ObservedProcess, indent: Int, showArrow: Bool, canStop: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 6) {
            if showArrow {
                Text(String(repeating: "  ", count: min(8, max(0, indent - 1))) + "↳")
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

            VStack(alignment: .trailing, spacing: 1) {
                let cpuText = proc.isCPUSampled ? String(format: "%.1f%%", proc.cpuPercent) : "—"
                let memText = proc.isMemoryAvailable ? FormatHelpers.byteCount(proc.memoryBytes) : "—"
                Text("\(cpuText) · \(memText)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                if proc.isDiskIOAvailable && (proc.diskReadBytes > 0 || proc.diskWrittenBytes > 0) {
                    Text("R \(FormatHelpers.byteCount(proc.diskReadBytes)) / W \(FormatHelpers.byteCount(proc.diskWrittenBytes))")
                        .font(.system(size: 9).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if canStop, let onStopProcess {
                Button {
                    onStopProcess(proc)
                } label: {
                    Image(systemName: "stop.circle")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                .buttonStyle(.plain)
                .help("Stop worker process PID \(proc.pid)")
            }
        }
    }

    private var filesSection: some View {
        let events = recentFileEvents
        let changes = events.filter(isFileChange)
        let other = events.filter { !isFileChange($0) }
        return VStack(alignment: .leading, spacing: 5) {
            if let snap = card.processSnapshot, snap.isRunning, snap.isDiskIOAvailable {
                Text("Physical disk I/O · R \(formatRate(snap.diskReadBytesPerSec)) / W \(formatRate(snap.diskWriteBytesPerSec))")
                    .font(.system(size: 10).monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            if events.isEmpty {
                Text("No tool-reported file activity yet.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if !changes.isEmpty {
                activitySectionLabel("Reported Changes")
                ForEach(changes.prefix(15)) { event in fileActivityRow(event) }
            }
            if !other.isEmpty {
                activitySectionLabel(changes.isEmpty ? "Reported File Activity" : "Reads & Other File Activity")
                ForEach(other.prefix(10)) { event in fileActivityRow(event) }
            }
        }
    }

    private func isFileChange(_ event: ToolEvent) -> Bool {
        event.toolName.lowercased() == "apply_patch" || event.fileOperations?.contains {
            [.create, .edit, .rename, .delete].contains($0.operation)
        } == true
    }

    private func fileActivityRow(_ event: ToolEvent) -> some View {
        let files = event.fileOperations ?? []
        let hasSummary = !event.summary.isEmpty && event.summary != event.toolName
        let title = files.first?.fileName ?? (hasSummary ? event.summary : event.toolName)
        let operation = files.first.map { fileAction($0, event: event) }
        let hasDistinctToolName = event.toolName != title &&
            event.toolName.caseInsensitiveCompare(operation ?? "") != .orderedSame
        let details = [
            operation,
            files.count > 1 ? "+\(files.count - 1) more" : nil,
            files.isEmpty && !hasSummary ? "File paths unavailable" : nil,
            hasDistinctToolName ? event.toolName : nil
        ].compactMap { $0 }.joined(separator: " · ")
        return activityRow(event, title: title, secondary: details, icon: "doc.text", showsDuration: false)
    }

    private func fileAction(_ file: FileOperationRecord, event: ToolEvent) -> String {
        switch file.operation {
        case .create:
            guard event.toolName.lowercased() == "apply_patch" else { return "Write" }
            return event.status == .completed ? "Created" : "Create"
        case .edit: return event.status == .completed ? "Modified" : "Modify"
        case .rename: return event.status == .completed ? "Renamed" : "Rename"
        case .delete: return event.status == .completed ? "Deleted" : "Delete"
        case .read: return "Read"
        case .search: return "Search"
        case .execute: return "Execute"
        case .unknown: return "Access"
        }
    }

    @ViewBuilder
    private var networkSection: some View {
        let sockets = card.processSnapshot?.networkConnections ?? []
        let activeCount = sockets.filter(\.isActive).count
        let publicCount = sockets.filter { $0.destinationClass == .publicInternet }.count
        if sockets.isEmpty {
            Text("No active TCP/UDP sockets observed on agent PIDs.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text("\(activeCount) active · \(publicCount) external · \(sockets.count) observed")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("Socket metadata only")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }

                ForEach(sockets.prefix(20)) { sock in
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: sock.direction == .inboundListening ? "dot.radiowaves.left.and.right" : "network")
                            .font(.system(size: 10))
                            .foregroundStyle(sock.destinationClass == .publicInternet ? Color.blue : Color.secondary)
                            .padding(.top, 2)

                        VStack(alignment: .leading, spacing: 1) {
                            HStack(spacing: 5) {
                                Text(sock.destination)
                                    .font(.system(.caption2, design: .monospaced))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text(sock.destinationClass.displayName)
                                    .font(.system(size: 9, weight: .semibold))
                                    .foregroundStyle(sock.destinationClass == .publicInternet ? Color.blue : Color.secondary)
                                    .padding(.horizontal, 4)
                                    .padding(.vertical, 1)
                                    .background(Capsule().fill(Color.primary.opacity(0.06)))
                            }
                            Text("\(sock.processName) · PID \(sock.pid) · \(sock.direction.displayName) · \(sock.isActive ? "Active" : FormatHelpers.relativeTime(from: sock.lastObservedAt, to: now))")
                                .font(.system(size: 9))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }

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
        let processSnapshot = card.processSnapshot
        let activeWorkers = card.inFlightTools.isEmpty ? (processSnapshot?.activeWorkerProcesses ?? []) : []
        let hasLiveTurn = card.inFlightTools.isEmpty && (card.status == .generating || card.status == .waitingForPermission)
        if recentToolEvents.isEmpty && activeWorkers.isEmpty && !hasLiveTurn {
            Text("No active or recorded tool activity yet.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 4) {
                if !card.activeModels.isEmpty {
                    activitySectionLabel("Active Sessions")
                    ForEach(card.activeModels) { session in
                        let workspace = session.workspace.map { URL(fileURLWithPath: $0).lastPathComponent }
                        let name = session.model.name
                        let model = session.model.isAuxiliary ? "Background session · \(name)"
                            : (session.isSelection ? "Selected · \(name)" : name)
                        let elapsed = FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince(session.timestamp))))
                        liveActivityRow(color: .blue, label: [model, workspace].compactMap { $0 }.joined(separator: " · "), trailing: elapsed)
                    }
                } else if card.status == .generating && card.inFlightTools.isEmpty {
                    let elapsed = card.generatingStartedAt.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) } ?? "Running"
                    liveActivityRow(color: .blue, label: "Generating · Active model turn", trailing: elapsed)
                } else if card.status == .waitingForPermission && card.inFlightTools.isEmpty {
                    let elapsed = card.waitingSince.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) } ?? "Waiting"
                    liveActivityRow(color: .orange, label: card.waitingReason ?? "Waiting for permission", trailing: elapsed)
                }

                if !activeWorkers.isEmpty {
                    let roots = processSnapshot?.activeWorkerRootCount ?? 0
                    activitySectionLabel("\(roots) background \(roots == 1 ? "worker" : "workers") · Observed by macOS")
                    ForEach(activeWorkers) { worker in
                        let cmd = (worker.commandLine ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        liveActivityRow(color: .secondary, label: cmd.isEmpty ? worker.name : cmd, trailing: "PID \(worker.pid)")
                    }
                }

                if !recentToolEvents.isEmpty {
                    activitySectionLabel("Tool Calls")
                    ForEach(recentToolEvents) { event in
                        let summary = event.summary.isEmpty ? event.toolName : event.summary
                        let title = event.formattedCommand?.displaySummary ?? summary
                        let isBareCommand = title == event.toolName &&
                            (event.category == .shell || event.toolName.lowercased() == "exec")
                        let secondary = isBareCommand ? "Command unavailable" : (title == event.toolName ? "" : event.toolName)
                        activityRow(event, title: title, secondary: secondary, icon: event.category == .shell ? "terminal" : "wrench")
                    }
                }
            }
        }
    }

    private func activitySectionLabel(_ title: String) -> some View {
        Text(title)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(.secondary)
    }

    private func activityRow(
        _ event: ToolEvent, title: String, secondary: String, icon: String, showsDuration: Bool = true
    ) -> some View {
        let isExpanded = expandedEventID == event.id
        let outcome = event.securityBlocked ? "Blocked" : event.status.displayName
        let duration = showsDuration ? event.duration.map(FormatHelpers.durationPrecise) : nil
        let trailing = duration ?? FormatHelpers.relativeTime(from: event.timestamp, to: now)
        return VStack(alignment: .leading, spacing: 3) {
            Button {
                expandedEventID = isExpanded ? nil : event.id
            } label: {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: icon)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                        .frame(width: 14)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title)
                            .font(.system(.caption2, design: event.category == .shell ? .monospaced : .default).weight(.medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if !secondary.isEmpty {
                            Text(secondary)
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 4)
                    VStack(alignment: .trailing, spacing: 2) {
                        Text(outcome)
                            .foregroundStyle(event.securityBlocked || event.status == .failed ? Color.red : Color.secondary)
                        Text(trailing)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    .font(.system(size: 10))
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 8, weight: .semibold))
                        .foregroundStyle(.tertiary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 3)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(isExpanded ? "Expanded" : "Collapsed")

            if isExpanded {
                VStack(alignment: .leading, spacing: 5) {
                    EventDetailView(event: event, preferences: preferences, onCopy: onCopy, compact: true)
                    if let files = event.fileOperations, !files.isEmpty {
                        activitySectionLabel("Reported File Operations")
                        ForEach(files) { file in
                            Text("\(fileAction(file, event: event)) · \(file.path)")
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                    Button("Open in Activity Log") { onOpenActivity(event) }
                        .buttonStyle(.link)
                        .font(.caption2)
                }
                .padding(.leading, 20)
                .padding(.bottom, 3)
            }
        }
    }

    private func liveActivityRow(color: Color, label: String, trailing: String) -> some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 5, height: 5)
            Text(label)
                .font(.system(.caption2, design: .monospaced))
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer()
            Text(trailing)
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(color)
        }
    }

    private func tabMetricValue(for tab: InspectorTab) -> String {
        switch tab {
        case .processes:
            let snap = card.processSnapshot
            let cpu = (snap?.isRunning == true && snap?.isCPUSampled == true)
                ? String(format: "%.1f%%", snap?.totalCPUPercent ?? 0)
                : "—"
            let mem = (snap?.isRunning == true && snap?.isMemoryAvailable == true)
                ? FormatHelpers.byteCount(snap?.totalMemoryBytes ?? 0)
                : "—"
            return "\(cpu) · \(mem)"
        case .files:
            return formatDiskPair(card.processSnapshot)
        case .network:
            return networkSummaryValue(card.processSnapshot)
        case .tools:
            let running = card.inFlightTools.count
            let recorded = agentEvents.count
            return running == 0 && recorded > 0 ? "\(recorded) recent" : "\(running) running"
        }
    }

    private func formatDiskPair(_ snapshot: AgentProcessSnapshot?) -> String {
        guard let snapshot, snapshot.isRunning, snapshot.isDiskIOAvailable else { return "—" }
        guard snapshot.totalDiskReadBytes > 0 || snapshot.totalDiskWrittenBytes > 0 else { return "0 MB" }
        return "\(FormatHelpers.byteCount(snapshot.totalDiskReadBytes))/\(FormatHelpers.byteCount(snapshot.totalDiskWrittenBytes))"
    }

    private func networkSummaryValue(_ snapshot: AgentProcessSnapshot?) -> String {
        guard let snapshot, snapshot.isRunning, snapshot.isNetworkSampled else { return "—" }
        let active = snapshot.networkConnections.filter(\.isActive).count
        let total = snapshot.networkConnections.count
        if total == 0 { return "0" }
        return "\(active)/\(total) active"
    }

    private func formatRate(_ bytesPerSec: Double) -> String {
        if bytesPerSec >= 1024 * 1024 {
            return String(format: "%.1f MB/s", bytesPerSec / (1024 * 1024))
        }
        if bytesPerSec >= 1024 {
            return String(format: "%.0f KB/s", bytesPerSec / 1024)
        }
        if bytesPerSec > 0 && bytesPerSec < 1 { return "<1 B/s" }
        return String(format: "%.0f B/s", bytesPerSec)
    }
}
