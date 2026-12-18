import SwiftUI
import AgentStatsCore

struct AgentInspectorView: View {
    let card: AgentCardState
    let recentEvents: [ToolEvent]
    let osObservations: [ActivityHistoryItem]
    let sessions: [SessionRecord]
    let todayTokens: TokenUsageRecord?
    let now: Date
    @Binding var selectedTab: InspectorTab
    @ObservedObject var preferences: ActivityPreferences
    var onStopProcess: ((ObservedProcess) -> Void)?
    var onStopWorkers: (() -> Void)?
    var onStopAgent: (() -> Void)?
    let onOpenActivity: (ToolEvent) -> Void
    let onOpenHistoryItem: (ActivityHistoryItem) -> Void
    let onInspectSession: (SessionRecord, SessionDetailTab) -> Void
    let onInspectTodayUsage: (AgentKind, SessionRecord?) -> Void

    @State private var expandedEventID: UUID?
    @State private var expandedParentSessionIDs: Set<String> = []

    private var agentEvents: [ToolEvent] {
        recentEvents.filter { $0.agent == card.agent && $0.toolName != "model_invocation" }
    }

    private var osRecentExecutions: [ActivityHistoryItem] {
        Array(osObservations.filter {
            $0.recordKind == .processObservation && ![.file, .media, .systemSecurity].contains($0.category)
        }.prefix(8))
    }

    private var osRecentFiles: [ActivityHistoryItem] {
        Array(osObservations.filter {
            $0.recordKind == .processObservation && $0.category == .file
        }.prefix(10))
    }

    private var osRecentFlows: [ActivityHistoryItem] {
        Array(osObservations.filter { $0.recordKind == .socketObservation }.prefix(10))
    }

    private var osSupportingActivity: [ActivityHistoryItem] {
        Array(osObservations.filter { $0.category == .media || $0.category == .systemSecurity }.prefix(10))
    }

    private var recentFileEvents: [ToolEvent] {
        (card.inFlightTools + agentEvents).filter { $0.category == .file || $0.fileOperations?.isEmpty == false }
    }

    private var recentToolEvents: [ToolEvent] {
        Array((card.inFlightTools + agentEvents).prefix(25))
    }

    private var resourceTabs: [InspectorTab] {
        [.processes, .files, .network, .tools]
    }

    private var activeRootSessions: [SessionRecord] {
        sessions.filter { !$0.isSubagent && $0.lifecycleState.isInProgress }
    }

    private var activeSubagentSessions: [SessionRecord] {
        sessions.filter { $0.isSubagent && $0.lifecycleState.isInProgress }
    }

    private var openRootSessions: [SessionRecord] {
        sessions.filter { !$0.isSubagent && $0.lifecycleState.isOpen }
    }

    private var historicalRootSessions: [SessionRecord] {
        sessions.filter { !$0.isSubagent && !$0.lifecycleState.isOpen }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Divider().opacity(0.4)

            // Layout C top strip: compact Sessions + Tokens pills above the 4 unchanged resource tiles
            HStack(spacing: 6) {
                layoutCFeaturePill(
                    tab: .sessions,
                    icon: "square.stack.3d.up",
                    title: "Sessions",
                    headline: sessionHeadline,
                    footnote: sessionFootnote
                )
                layoutCFeaturePill(
                    tab: .tokens,
                    icon: "chart.line.uptrend.xyaxis",
                    title: "Tokens",
                    headline: FormatHelpers.tokenCount(todayTokens?.knownTotalTokens),
                    footnote: "Today · \(FormatHelpers.completenessLabel(todayTokens?.completeness ?? .unavailable))"
                )
            }

            // Preserved 4-pill interactive resource-tab strip (Processes default per agent)
            HStack(spacing: 5) {
                ForEach(resourceTabs) { tab in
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
                case .sessions:
                    sessionsSection
                case .tokens:
                    tokensSection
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

    private var sessionHeadline: String {
        if !activeRootSessions.isEmpty {
            return "\(activeRootSessions.count) active"
        }
        if !openRootSessions.isEmpty {
            return "\(openRootSessions.count) open"
        }
        if !historicalRootSessions.isEmpty {
            return "\(historicalRootSessions.count) recent"
        }
        return "0 active"
    }

    private var sessionFootnote: String {
        let subCount = activeSubagentSessions.count
        if subCount > 0 {
            return "\(subCount) \(subCount == 1 ? "subagent" : "subagents")"
        }
        if !historicalRootSessions.isEmpty && !openRootSessions.isEmpty {
            return "\(historicalRootSessions.count) ended/history"
        }
        return "Open & historical"
    }

    private func layoutCFeaturePill(
        tab: InspectorTab,
        icon: String,
        title: String,
        headline: String,
        footnote: String
    ) -> some View {
        let isSelected = (selectedTab == tab)
        return Button {
            selectedTab = tab
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Image(systemName: icon)
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text(title)
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.primary)
                    Spacer(minLength: 2)
                    Image(systemName: "chevron.right")
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundStyle(.tertiary)
                }
                Text(headline)
                    .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(footnote)
                    .font(.system(size: 9.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isSelected ? Color.accentColor.opacity(0.11) : Color.primary.opacity(0.035))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(isSelected ? Color.accentColor.opacity(0.45) : Color.primary.opacity(0.08), lineWidth: 0.75)
            )
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private var sessionsSection: some View {
        let openRoots = openRootSessions
        let historyRoots = Array(historicalRootSessions.prefix(6))
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(openRoots.isEmpty ? "Recent Sessions" : "Open & Recent Sessions")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let first = openRoots.first ?? historyRoots.first ?? sessions.first {
                    Button("View all ↗") {
                        onInspectSession(first, .overview)
                    }
                    .buttonStyle(.link)
                    .font(.system(size: 10, weight: .medium))
                }
            }

            if openRoots.isEmpty && historyRoots.isEmpty {
                Text("No correlated sessions recorded for \(card.agent.displayName) yet.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            } else {
                if !openRoots.isEmpty {
                    ForEach(openRoots) { session in
                        sessionCardRow(session, isHistorical: false)
                    }
                }
                if !historyRoots.isEmpty {
                    if !openRoots.isEmpty {
                        activitySectionLabel("Recent History")
                    }
                    ForEach(historyRoots) { session in
                        sessionCardRow(session, isHistorical: true)
                    }
                }
            }
        }
    }

    private func sessionCardRow(_ session: SessionRecord, isHistorical: Bool) -> some View {
        let subagents = sessions.filter { $0.isSubagent && ($0.parentSessionID == session.sessionID || $0.rootSessionID == session.sessionID) }
        let isExpanded = expandedParentSessionIDs.contains(session.sessionID)
        let titleLabel = FormatHelpers.sessionTitle(for: session)
        let lastSeen = FormatHelpers.relativeTime(from: session.lastActivityAt, to: now)
        let tokText = (session.treeTotalTokens ?? session.directTokens)?.knownTotalTokens.map { "\(FormatHelpers.tokenCount($0)) tok" }

        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Button {
                    onInspectSession(session, .overview)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Image(systemName: "folder")
                                .font(.system(size: 9.5))
                                .foregroundStyle(.secondary)
                            Text(titleLabel)
                                .font(.caption2.weight(.semibold))
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            Text(session.lifecycleState.displayName)
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(sessionStateColor(session.lifecycleState))
                        }
                        HStack(spacing: 4) {
                            if session.surface != .unknown {
                                Text(session.surface.displayName)
                                Text("·")
                            }
                            Text(lastSeen)
                            Text("·")
                            Text("\(session.directCallCount + session.descendantCallCount) calls")
                            Spacer(minLength: 4)
                            if let tokText {
                                Text(tokText)
                                    .monospacedDigit()
                            }
                        }
                        .font(.system(size: 9.5))
                        .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if !subagents.isEmpty {
                    Button {
                        if isExpanded { expandedParentSessionIDs.remove(session.sessionID) }
                        else { expandedParentSessionIDs.insert(session.sessionID) }
                    } label: {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.system(size: 8.5, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("Toggle \(subagents.count) subagent(s)")
                }
            }
            .padding(6)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(Color.primary.opacity(isHistorical ? 0.02 : 0.04))
            )

            if isExpanded || (!isHistorical && !subagents.isEmpty && subagents.count <= 2) {
                ForEach(subagents) { sub in
                    Button {
                        onInspectSession(sub, .overview)
                    } label: {
                        HStack(spacing: 5) {
                            Text("↳ \(FormatHelpers.sessionTitle(for: sub, workspaceFallback: session.workspacePath))")
                                .font(.system(size: 9.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Spacer()
                            if let subTokens = (sub.treeTotalTokens ?? sub.directTokens)?.knownTotalTokens {
                                Text(FormatHelpers.tokenCount(subTokens))
                                    .font(.system(size: 9.5).monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Text(sub.lifecycleState.displayName)
                                .font(.system(size: 9.5, weight: .medium))
                                .foregroundStyle(sessionStateColor(sub.lifecycleState))
                        }
                        .padding(.leading, 14)
                        .padding(.trailing, 6)
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    @ViewBuilder
    private var tokensSection: some View {
        let today = todayTokens ?? TokenUsageRecord(completeness: .unavailable)
        let activePrimary = activeRootSessions.filter { $0.surface != .guardian }
        let activeSessions: [SessionRecord] = activePrimary.isEmpty
            ? Array(activeSubagentSessions.filter { $0.surface != .guardian }.prefix(1))
            : Array(activePrimary.prefix(3))
        let primarySessions = sessions.filter { !$0.isSubagent && $0.surface != .guardian }
            .sorted { $0.lastActivityAt > $1.lastActivityAt }
        let latestRoot = primarySessions.first {
            ($0.treeTotalTokens ?? $0.directTokens)?.knownTotalTokens != nil
        } ?? primarySessions.first
        let targetSession = activeSessions.first ?? latestRoot ?? sessions.first
        VStack(alignment: .leading, spacing: 6) {
            Text("Live & Today Usage")
                .font(.system(size: 10))
                .foregroundStyle(.secondary)

            Button {
                onInspectTodayUsage(card.agent, targetSession)
            } label: {
                tokenSummaryBox(
                    title: "Today · All \(card.agent.displayName) (\(FormatHelpers.completenessLabel(today.completeness)))",
                    usage: today
                )
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if activeSessions.isEmpty, let latestRoot {
                let usage = latestRoot.treeTotalTokens ?? latestRoot.directTokens ?? TokenUsageRecord(completeness: .unavailable)
                Button {
                    onInspectSession(latestRoot, .usage)
                } label: {
                    tokenSummaryBox(title: "Latest usage · \(FormatHelpers.sessionTitle(for: latestRoot)) · \(latestRoot.lifecycleState.displayName)", usage: usage)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            } else if activeSessions.isEmpty {
                HStack {
                    Text("Current Session")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("No recorded session")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                .padding(7)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(Color.primary.opacity(0.035)))
            } else {
                ForEach(activeSessions) { active in
                    let sessionTotal = active.treeTotalTokens ?? active.directTokens ?? TokenUsageRecord(completeness: .unavailable)
                    let subCount = sessions.filter {
                        $0.isSubagent && ($0.parentSessionID == active.sessionID || $0.rootSessionID == active.sessionID)
                    }.count
                    let subLabel = subCount > 0 ? " · +\(subCount) \(subCount == 1 ? "sub" : "subs")" : ""
                    let sessionTitle = "Current · \(FormatHelpers.sessionTitle(for: active))\(subLabel) (\(FormatHelpers.completenessLabel(sessionTotal.completeness)))"

                    Button {
                        onInspectSession(active, .usage)
                    } label: {
                        tokenSummaryBox(
                            title: sessionTitle,
                            usage: sessionTotal
                        )
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func tokenSummaryBox(title: String, usage: TokenUsageRecord) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer()
                Text(FormatHelpers.tokenCount(usage.knownTotalTokens))
                    .font(.system(size: 11, weight: .semibold).monospacedDigit())
            }
            HStack(spacing: 8) {
                tokenCell("In", usage.inputNonCached)
                tokenCell("Cache R", usage.cachedInput)
                tokenCell("Cache W", usage.cacheCreationInput)
                tokenCell("Out", usage.totalOutput)
                tokenCell("Reason", usage.reasoningOutput)
            }
        }
        .padding(7)
        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(Color.primary.opacity(0.035)))
    }

    private func tokenCell(_ label: String, _ value: Int?) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label)
                .font(.system(size: 8.5))
                .foregroundStyle(.secondary)
            Text(FormatHelpers.tokenCount(value))
                .font(.system(size: 10, weight: .medium).monospacedDigit())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func sessionStateColor(_ state: SessionLifecycleState) -> Color {
        switch state {
        case .working: return .blue
        case .waiting: return .orange
        case .idle: return .green
        case .ended, .historical: return .secondary
        }
    }

    @ViewBuilder
    private var processesSection: some View {
        let roots = card.processSnapshot?.rootProcesses ?? []
        let children = card.processSnapshot?.childProcesses ?? []

        if roots.isEmpty && children.isEmpty {
            VStack(alignment: .leading, spacing: 5) {
                Text("No active OS processes observed for \(card.agent.displayName).")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                if !osRecentExecutions.isEmpty {
                    Divider().opacity(0.3)
                    activitySectionLabel("Recent OS Executions (ES)")
                    ForEach(osRecentExecutions) { item in
                        let trailing = [item.duration.map(FormatHelpers.durationPrecise), item.exitCode.map { "exit \($0)" }].compactMap { $0 }.joined(separator: " · ")
                        osHistoryRow(item, trailing: trailing.isEmpty ? nil : trailing)
                    }
                }
            }
        } else {
            VStack(alignment: .leading, spacing: 5) {
                let totalProc = roots.count + children.count
                HStack {
                    Text("OS tree · \(card.activeSessionCount)s · \(totalProc)p")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer()
                    HStack(spacing: 5) {
                        if children.contains(where: { !$0.isRuntimeHelper }), let onStopWorkers {
                            Button("Stop workers") {
                                onStopWorkers()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .fixedSize()
                        }
                        if let onStopAgent {
                            Button("Stop agent", role: .destructive) {
                                onStopAgent()
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                            .fixedSize()
                        }
                    }
                }

                ForEach(roots) { root in
                    processRow(proc: root, indent: 0, showArrow: false, canStop: false)
                }
                ForEach(Array(children.prefix(32))) { child in
                    processRow(proc: child, indent: child.depth + 1, showArrow: true, canStop: !child.isRuntimeHelper)
                }

                if !osRecentExecutions.isEmpty {
                    Divider().opacity(0.3)
                    activitySectionLabel("Recent OS Executions (ES)")
                    ForEach(osRecentExecutions) { item in
                        let duration = item.duration.map(FormatHelpers.durationPrecise)
                        let exitText = item.exitCode.map { "exit \($0)" }
                        let trailing = [duration, exitText].compactMap { $0 }.joined(separator: " · ")
                        osHistoryRow(item, trailing: trailing.isEmpty ? nil : trailing)
                    }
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
            if events.isEmpty && osRecentFiles.isEmpty {
                Text("No tool-reported or OS-observed file activity yet.")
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
            if !osRecentFiles.isEmpty {
                activitySectionLabel("OS-Observed Filesystem & Permissions (ES)")
                ForEach(osRecentFiles) { item in
                    osHistoryRow(item, trailing: item.verificationState?.displayName)
                }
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
        let activeCount = sockets.filter(\.isConnectionActive).count
        let publicCount = sockets.filter { $0.destinationClass == .publicInternet }.count
        if sockets.isEmpty && osRecentFlows.isEmpty {
            Text("No active TCP/UDP sockets observed on agent PIDs.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text("\(activeCount) active · \(publicCount) external · \(sockets.count) sockets")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("Socket & NE metadata")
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
                                Text(sock.hostname.map { "\($0) (\(sock.destination))" } ?? sock.destination)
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
                            let byteSuffix = sock.bytesCount.flatMap { $0 > 0 ? " · \(ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .file))" : nil } ?? ""
                            Text("\(sock.processName) · PID \(sock.pid) · \(sock.direction.displayName)\(byteSuffix) · \(sock.isConnectionActive ? "Active" : FormatHelpers.relativeTime(from: sock.lastObservedAt, to: now))")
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

                if !osRecentFlows.isEmpty {
                    Divider().opacity(0.3)
                    activitySectionLabel("Recent NE-Observed Flows")
                    ForEach(osRecentFlows) { item in
                        let bytes = item.observedByteCount.flatMap { $0 > 0 ? ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .file) : nil }
                        let dur = item.duration.map(FormatHelpers.durationPrecise)
                        let trailing = [bytes, dur].compactMap { $0 }.joined(separator: " · ")
                        osHistoryRow(item, trailing: trailing.isEmpty ? "OS observed" : trailing)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var toolsSection: some View {
        let hasLiveTurn = card.inFlightTools.isEmpty && (card.status == .generating || card.status == .waitingForPermission)
        if recentToolEvents.isEmpty && osSupportingActivity.isEmpty && !hasLiveTurn {
            Text("No active or recorded tool activity yet.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 4) {
                if card.status == .generating && card.inFlightTools.isEmpty {
                    let elapsed = card.generatingStartedAt.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) } ?? "Running"
                    let modelSuffix = card.activeModels.first.map { " · \($0.model.name)" } ?? ""
                    liveActivityRow(color: .blue, label: "Generating / Thinking\(modelSuffix)", trailing: elapsed)
                } else if card.status == .waitingForPermission && card.inFlightTools.isEmpty {
                    let elapsed = card.waitingSince.map { FormatHelpers.durationSeconds(max(0, Int(now.timeIntervalSince($0)))) } ?? "Waiting"
                    liveActivityRow(color: .orange, label: card.waitingReason ?? "Waiting for permission", trailing: elapsed)
                }

                if !recentToolEvents.isEmpty {
                    activitySectionLabel("Tool Calls")
                    ForEach(recentToolEvents) { event in
                        let summary = event.summary.isEmpty ? event.toolName : event.summary
                        let title = event.formattedCommand?.displaySummary ?? summary
                        let isBareCommand = title == event.toolName &&
                            (event.category == .shell || event.toolName.lowercased() == "exec")
                        let verifyLabel = event.verificationState == .corroborated
                            ? "Corroborated (\(event.supportingObservationCount) OS)"
                            : event.verificationState?.displayName
                        let baseName = isBareCommand ? "Command unavailable" : (title == event.toolName ? event.category.displayName : event.toolName)
                        let secondary = [baseName, verifyLabel].compactMap { $0 }.joined(separator: " · ")
                        activityRow(event, title: title, secondary: secondary, icon: event.category.symbolName)
                    }
                }

                if !osSupportingActivity.isEmpty {
                    Divider().opacity(0.3)
                    activitySectionLabel("Supporting OS Observations (Media & System · not in Calls)")
                    ForEach(osSupportingActivity) { item in
                        osHistoryRow(item, trailing: item.category.displayName)
                    }
                }
            }
        }
    }

    private func osHistoryRow(_ item: ActivityHistoryItem, trailing: String? = nil) -> some View {
        let icon: String = {
            switch item.recordKind {
            case .socketObservation: return "network"
            case .processObservation:
                return (item.category == .file || item.category == .media || item.category == .systemSecurity)
                    ? item.category.symbolName
                    : "cpu"
            default: return item.category.symbolName
            }
        }()
        let subtitleParts: [String] = [
            item.processID.map { "PID \($0)" },
            item.parentToolCallID != nil ? "Linked to parent call" : nil,
            item.agentConfidence?.displayName,
            item.sessionConfidence == .ambiguousAgentPool ? "Shared agent pool" : nil
        ].compactMap { $0 }

        return Button {
            onOpenHistoryItem(item)
        } label: {
            HStack(alignment: .top, spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                    .frame(width: 14)
                    .padding(.top, 1)
                VStack(alignment: .leading, spacing: 1) {
                    Text(item.title)
                        .font(.system(.caption2, design: item.category == .shell ? .monospaced : .default).weight(.medium))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if !item.summary.isEmpty && item.summary != item.title {
                        Text(item.summary)
                            .font(.system(size: 9.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    if !subtitleParts.isEmpty {
                        Text(subtitleParts.joined(separator: " · "))
                            .font(.system(size: 9))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 4)
                VStack(alignment: .trailing, spacing: 1) {
                    if let trailing {
                        Text(trailing)
                            .font(.system(size: 9.5))
                            .foregroundStyle(.secondary)
                    }
                    Text(FormatHelpers.relativeTime(from: item.timestamp, to: now))
                        .font(.system(size: 9.5).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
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
                    EventDetailView(event: event, preferences: preferences, compact: true)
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
        case .sessions:
            return sessionHeadline
        case .tokens:
            return FormatHelpers.tokenCount(todayTokens?.knownTotalTokens)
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
        let active = snapshot.networkConnections.filter(\.isConnectionActive).count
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
