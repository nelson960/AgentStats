import SwiftUI
import AgentStatsCore

struct SessionsView: View {
    @ObservedObject var model: AgentStatsModel
    let isPresented: Bool
    let onOpenActivity: (GuardSessionLink) -> Void
    let onOpenIncident: (String) -> Void

    @State private var agentFilter: AgentKind?
    @State private var scope: SessionScope = .all
    @State private var searchText = ""
    @State private var selectedID: String?
    @State private var detailTab: SessionDetailTab = .overview

    private enum SessionScope: String, CaseIterable {
        case all = "All sessions"
        case active = "Active"
        case idle = "Idle"
        case ended = "Ended"
        case historical = "Historical"
    }

    var body: some View {
        if isPresented { sessionContent }
    }

    @ViewBuilder
    private var sessionContent: some View {
        let filtered = matchingSessions
        let enabledAgents = [AgentKind.claudeCode, .codex, .antigravity].filter {
            !model.preferences.disabledHookAgents.contains($0)
        }
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                GuardTabs(model: model)
                Spacer(minLength: 10)
                GuardSearchField(prompt: "Search sessions, workspace…", text: $searchText)
                Picker("Agent", selection: $agentFilter) {
                    Text("All agents").tag(AgentKind?.none)
                    ForEach(enabledAgents) { agent in
                        Text(agent.displayName).tag(Optional(agent))
                    }
                }
                .labelsHidden()
                .fixedSize()
                .onChange(of: enabledAgents) { _, next in
                    if let current = agentFilter, !next.contains(current) {
                        agentFilter = nil
                    }
                }
                Picker("Session lifecycle", selection: $scope) {
                    ForEach(SessionScope.allCases, id: \.self) { item in
                        Text(item.rawValue).tag(item)
                    }
                }
                .labelsHidden()
                .fixedSize()
            }
            .controlSize(.small)
            .padding(.horizontal, 14)
            Divider()

            agentUsageOverviewBar
            Divider()

            GuardSplitView(fraction: 0.38, minimumLeading: 255, minimumTrailing: 380) {
                VStack(spacing: 0) {
                    HStack {
                        Text("\(filtered.count) \(filtered.count == 1 ? "session" : "sessions")")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                        Spacer()
                    }
                    .padding(.horizontal, 10)
                    .frame(height: 32)
                    Divider()

                    List(filtered, selection: $selectedID) { session in
                        sessionRow(session)
                            .tag(session.id)
                    }
                    .listStyle(.inset)
                    .overlay {
                        if filtered.isEmpty {
                            ContentUnavailableView("No Matching Sessions", systemImage: "square.stack.3d.up")
                        }
                    }
                }
            } trailing: {
                if let session = filtered.first(where: { $0.id == selectedID }) {
                    SessionDetailInspector(
                        session: session,
                        allSessions: model.allSessions(),
                        model: model,
                        detailTab: $detailTab,
                        onOpenActivity: onOpenActivity,
                        onOpenIncident: onOpenIncident,
                        onSelectSubagent: { sub in selectedID = sub.id }
                    )
                    .id(session.id)
                } else {
                    ContentUnavailableView("Select a Session", systemImage: "square.stack.3d.up")
                }
            }
        }
        .onChange(of: filtered.map(\.id), initial: true) { _, ids in
            if selectedID.map(ids.contains) != true { selectedID = ids.first }
        }
        .onChange(of: model.guardSessionTarget, initial: true) { _, target in
            guard let target else { return }
            agentFilter = target.filterAgent
            scope = .all
            searchText = ""
            detailTab = target.detailTab
            if !target.sessionID.isEmpty {
                selectedID = "\(target.agent.rawValue)|\(target.sessionID)"
            } else {
                selectedID = model.allSessions(for: target.agent).first?.id
            }
            model.guardSessionTarget = nil
        }
    }

    private var matchingSessions: [SessionRecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let raw = model.allSessions(for: agentFilter).filter { session in
            switch scope {
            case .all: break
            case .active:
                guard session.lifecycleState.isInProgress else { return false }
            case .idle:
                guard session.lifecycleState == .idle else { return false }
            case .ended:
                guard session.lifecycleState == .ended else { return false }
            case .historical:
                guard session.lifecycleState == .historical else { return false }
            }
            if !query.isEmpty {
                let haystack = [
                    session.sessionID,
                    session.workspacePath ?? "",
                    session.agent.displayName,
                    session.surface.displayName,
                    session.gitBranch ?? ""
                ]
                return haystack.contains { $0.localizedCaseInsensitiveContains(query) }
            }
            return true
        }
        // Order roots with immediate subagents grouped closely while keeping standalone subagents visible if filtered
        let byParent = Dictionary(grouping: raw.filter { $0.isSubagent && $0.parentSessionID != nil }) { $0.parentSessionID ?? "" }
        let rawIDs = Set(raw.map(\.sessionID))
        var ordered: [SessionRecord] = []
        var appended: Set<String> = []
        for s in raw where !s.isSubagent || s.parentSessionID.map(rawIDs.contains) != true {
            if appended.insert(s.id).inserted { ordered.append(s) }
            for child in byParent[s.sessionID] ?? [] where appended.insert(child.id).inserted {
                ordered.append(child)
            }
        }
        for s in raw where appended.insert(s.id).inserted {
            ordered.append(s)
        }
        return ordered
    }

    @ViewBuilder
    private var agentUsageOverviewBar: some View {
        let trackedAgents: [AgentKind] = [.claudeCode, .codex, .antigravity].filter {
            !model.preferences.disabledHookAgents.contains($0)
        }

        HStack(spacing: 10) {
            if let agentFilter {
                let summary = model.agentTokenSummary(for: agentFilter)
                overviewMetricCard(
                    title: "\(agentFilter.displayName) · Today",
                    usage: summary.today
                )
                overviewMetricCard(
                    title: "\(agentFilter.displayName) · Recorded Total",
                    usage: summary.lifetime
                )
            } else {
                ForEach(trackedAgents) { agent in
                    let agentTotals = model.agentTokenSummary(for: agent)
                    Button {
                        agentFilter = agent
                    } label: {
                        agentOverviewCard(agent: agent, today: agentTotals.today, lifetime: agentTotals.lifetime)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(Color.primary.opacity(0.015))
    }

    private func agentOverviewCard(agent: AgentKind, today: TokenUsageRecord, lifetime: TokenUsageRecord) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 4) {
                Text(agent.displayName)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                Spacer(minLength: 4)
                Text(FormatHelpers.completenessLabel(lifetime.completeness))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Text("Today")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(FormatHelpers.tokenCount(today.knownTotalTokens))
                    .font(.caption.weight(.semibold).monospacedDigit())
            }
            HStack {
                Text("Recorded Total")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(FormatHelpers.tokenCount(lifetime.knownTotalTokens))
                    .font(.caption.weight(.semibold).monospacedDigit())
            }
            Divider().opacity(0.4)
            HStack(spacing: 6) {
                compactBucket("In", lifetime.inputNonCached)
                compactBucket("Cache R", lifetime.cachedInput)
                compactBucket("Cache W", lifetime.cacheCreationInput)
                compactBucket("Out", lifetime.totalOutput)
                compactBucket("Reason", lifetime.reasoningOutput)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.035)))
    }

    private func overviewMetricCard(title: String, usage: TokenUsageRecord) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title)
                    .font(.caption.weight(.semibold))
                Spacer()
                Text(FormatHelpers.completenessLabel(usage.completeness))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text("· \(FormatHelpers.tokenCount(usage.knownTotalTokens))")
                    .font(.caption.weight(.semibold).monospacedDigit())
            }
            HStack(spacing: 10) {
                compactBucket("In", usage.inputNonCached)
                compactBucket("Cache R", usage.cachedInput)
                compactBucket("Cache W", usage.cacheCreationInput)
                compactBucket("Out", usage.totalOutput)
                compactBucket("Reason", usage.reasoningOutput)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.035)))
    }

    private func compactBucket(_ label: String, _ value: Int?) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label).font(.system(size: 9.5)).foregroundStyle(.secondary)
            Text(FormatHelpers.tokenCount(value)).font(.caption2.monospacedDigit())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func sessionRow(_ session: SessionRecord) -> some View {
        let titleText = FormatHelpers.sessionTitle(for: session)
        let totalTokens = (session.treeTotalTokens ?? session.directTokens)?.knownTotalTokens
        return HStack(alignment: .top, spacing: 7) {
            if session.isSubagent {
                Text("↳")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .padding(.leading, 8)
            }
            Circle()
                .fill(stateTint(session.lifecycleState))
                .frame(width: 7, height: 7)
                .padding(.top, 5)
            VStack(alignment: .leading, spacing: 3) {
                HStack {
                    Text(titleText)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Text(session.lifecycleState.displayName)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(stateTint(session.lifecycleState))
                }
                Text("\(session.agent.displayName)\(session.surface == .unknown ? "" : " · \(session.surface.displayName)") · \(session.directCallCount + session.descendantCallCount) calls")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                HStack {
                    Text(FormatHelpers.relativeTime(from: session.lastActivityAt, to: model.nowTick))
                    Spacer()
                    if let totalTokens {
                        Text("\(FormatHelpers.tokenCount(totalTokens)) tok")
                            .monospacedDigit()
                    }
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }

    private func stateTint(_ state: SessionLifecycleState) -> Color {
        switch state {
        case .working: return .blue
        case .waiting: return .orange
        case .idle: return .green
        case .ended, .historical: return .secondary
        }
    }
}

private struct SessionDetailInspector: View {
    let session: SessionRecord
    let allSessions: [SessionRecord]
    @ObservedObject var model: AgentStatsModel
    @Binding var detailTab: SessionDetailTab
    let onOpenActivity: (GuardSessionLink) -> Void
    let onOpenIncident: (String) -> Void
    let onSelectSubagent: (SessionRecord) -> Void

    @State private var sessionItems: [ActivityHistoryItem] = []
    @State private var detailLoadTask: Task<Void, Never>?
    @State private var detailReloadPending = false
    @State private var cachedEvidenceCounts = HistoryStore.SessionEvidenceCounts()
    @State private var cachedModelUsage: (models: [HistoryStore.SessionModelUsageSummary], totalInvocations: Int) = ([], 0)

    private var children: [SessionRecord] {
        allSessions.filter { $0.agent == session.agent && $0.parentSessionID == session.sessionID }
    }

    private var descendants: [SessionRecord] {
        model.descendantSessions(of: session.sessionID, agent: session.agent, in: allSessions)
    }

    @State private var invocations: [ModelInvocationRecord] = []
    @State private var turns: [UserTurnRecord] = []

    private var isLiveSession: Bool {
        session.lifecycleState.isOpen
    }

    var body: some View {
        let isReadOnly = model.guardPolicy.isSessionReadOnly(session.sessionID)
        let isBlocked = model.guardPolicy.isSessionBlocked(session.sessionID)
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("\(session.agent.displayName) · \(session.lifecycleState.displayName)".uppercased())
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(FormatHelpers.sessionTitle(for: session))
                            .font(.title2.weight(.semibold))
                            .lineLimit(1)
                        Text("Last active \(FormatHelpers.relativeTime(from: session.lastActivityAt, to: model.nowTick))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    HStack(spacing: 6) {
                        if isBlocked {
                            restrictionBadge("Tools Blocked", color: .red)
                        } else if isReadOnly {
                            restrictionBadge("Read-Only", color: .orange)
                        }
                    }
                }

                Picker("Session detail section", selection: $detailTab) {
                    ForEach(SessionDetailTab.allCases, id: \.self) { tab in
                        Text(tab.rawValue).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            .padding(16)
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    switch detailTab {
                    case .overview:
                        overviewContent
                    case .activity:
                        activityContent
                    case .usage:
                        usageContent
                    case .security:
                        securityContent
                    }
                }
                .padding(16)
            }
        }
        .onAppear { loadSessionActivity() }
        .onDisappear { detailLoadTask?.cancel(); detailReloadPending = false }
        .onChange(of: session.id) { _, _ in loadSessionActivity() }
        .onChange(of: detailTab) { _, _ in loadSessionActivity() }
        .onChange(of: model.guardTab) { _, _ in loadSessionActivity() }
        .onChange(of: model.historyRevision) { _, _ in loadSessionActivity() }
    }

    private func loadSessionActivity() {
        guard model.guardTab == .sessions else { return }
        if detailLoadTask != nil {
            detailReloadPending = true
            return
        }
        let tab = detailTab
        detailLoadTask = Task { @MainActor in
            defer {
                detailLoadTask = nil
                if detailReloadPending && !Task.isCancelled {
                    detailReloadPending = false
                    loadSessionActivity()
                }
            }
            switch tab {
            case .overview:
                let counts = await model.sessionEvidenceCounts(for: session)
                if !Task.isCancelled && detailTab == tab { cachedEvidenceCounts = counts }
            case .activity:
                let store = model.historyStore
                let query = model.visibleHistoryQuery(ActivityHistoryQuery(agents: [session.agent], sessionID: session.sessionID,
                    sortNewestFirst: true, limit: 100, includeTotalCount: false))
                let items = await Task.detached(priority: .utility) { store?.query(query).items ?? [] }.value
                let records = await model.turns(for: session.sessionID, agent: session.agent)
                if !Task.isCancelled && detailTab == tab { sessionItems = items; turns = records }
            case .usage:
                let usage = await model.sessionModelUsage(for: session)
                let records = await model.invocations(for: session.sessionID, agent: session.agent)
                if !Task.isCancelled && detailTab == tab { cachedModelUsage = usage; invocations = records }
            case .security: break
            }
        }
    }

    @ViewBuilder
    private var overviewContent: some View {
        VStack(alignment: .leading, spacing: 7) {
            InspectorField("Session ID", session.sessionID)
            InspectorField("Surface", session.surface.displayName)
            if let ws = FormatHelpers.cleanWorkspacePath(session.workspacePath) { InspectorField("Workspace", ws) }
            if let branch = session.gitBranch { InspectorField("Git branch", branch) }
            if let parent = session.parentSessionID { InspectorField("Parent session", parent) }
            if let forked = session.forkedFromSessionID { InspectorField("Forked from", forked) }
            if let resumed = session.resumedFromSessionID { InspectorField("Resumed from", resumed) }
            if let sandbox = session.sandboxPolicy { InspectorField("Sandbox policy", sandbox) }
            if let approval = session.approvalMode { InspectorField("Approval mode", approval) }
            InspectorField("Started", FormatHelpers.dateTimeShort(session.startedAt))
            InspectorField("Updated", FormatHelpers.dateTimeShort(session.lastActivityAt))
            if let ended = session.endedAt {
                InspectorField("Ended", FormatHelpers.dateTimeShort(ended))
            }
        }

        if !cachedEvidenceCounts.isEmpty {
            Divider()
            Text("Evidence & Attribution")
                .font(.subheadline.weight(.semibold))
            InspectorField("Corroborated (Hook + OS)", "\(cachedEvidenceCounts.corroborated)")
            InspectorField("OS observed", "\(cachedEvidenceCounts.osObserved)")
            InspectorField("Agent reported", "\(cachedEvidenceCounts.reportedOnly)")
            if cachedEvidenceCounts.inferred > 0 {
                InspectorField("Inferred", "\(cachedEvidenceCounts.inferred)")
            }
        }

        if !children.isEmpty {
            Divider()
            Text("Subagents (\(children.count) direct · \(descendants.count) total)")
                .font(.subheadline.weight(.semibold))
            ForEach(descendants) { sub in
                Button {
                    onSelectSubagent(sub)
                } label: {
                    HStack {
                        Text("\(FormatHelpers.sessionTitle(for: sub, workspaceFallback: session.workspacePath)) · \(sub.lifecycleState.displayName)")
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                        Spacer()
                        Text("\(sub.directCallCount) calls · \(FormatHelpers.tokenCount((sub.treeTotalTokens ?? sub.directTokens)?.knownTotalTokens)) tok")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .padding(6)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
                }
                .buttonStyle(.plain)
            }
        }
    }

    @ViewBuilder
    private var activityContent: some View {
        if !turns.isEmpty {
            Text("User Turns (\(turns.count))")
                .font(.subheadline.weight(.semibold))
            let displayedTurns = Array(turns.suffix(12).enumerated())
            ForEach(displayedTurns, id: \.element.id) { idx, turn in
                let turnNumber = turns.count - displayedTurns.count + idx + 1
                HStack {
                    Text("Turn \(turnNumber) · \(FormatHelpers.timestamp(turn.startedAt))")
                        .font(.caption.weight(.medium))
                    Spacer()
                    let linked = turn.linkedToolCallCount ?? 0
                    let calls = linked > 0 || turn.toolCallCount == 0 ? "\(linked) linked call(s)" : "\(turn.toolCallCount) reported call(s)"
                    Text("\(turn.invocationIDs.count) step(s) · \(calls)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.035)))
            }
            Divider()
        }

        HStack {
            Text("Recent Operations (\(sessionItems.count))")
                .font(.subheadline.weight(.semibold))
            Spacer()
            Button("Open in Activity Log ↗") {
                onOpenActivity(GuardSessionLink(agent: session.agent, sessionID: session.sessionID))
            }
            .buttonStyle(.link)
            .font(.caption)
        }
        if sessionItems.isEmpty {
            Text("No persisted events for this session in the active retention window.")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            ForEach(sessionItems.prefix(40)) { item in
                Button {
                    onOpenActivity(GuardSessionLink(agent: session.agent, sessionID: session.sessionID, eventID: item.id))
                } label: {
                    HStack(alignment: .top, spacing: 8) {
                        Text(FormatHelpers.timestamp(item.timestamp))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .frame(width: 68, alignment: .leading)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.primary)
                            if !item.summary.isEmpty {
                                Text(item.summary)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(2)
                            }
                            Text("\(item.category.displayName) · \(item.verificationState?.displayName ?? item.source.displayLabel(for: session.agent))")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(item.displayOutcome)
                            .font(.caption2)
                            .foregroundStyle(item.isBlocked ? .red : .secondary)
                    }
                    .padding(.vertical, 3)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                Divider().opacity(0.3)
            }
        }
    }

    @ViewBuilder
    private var usageContent: some View {
        let todayTree = model.todayTokens(for: session)
        let direct = session.directTokens ?? TokenUsageRecord(completeness: .unavailable)
        let desc = session.descendantTokens ?? TokenUsageRecord.combine(descendants.compactMap { $0.directTokens })
        let total = session.treeTotalTokens ?? TokenUsageRecord.combine([direct, desc].filter { $0.completeness != .unavailable })
        let modelUsage = cachedModelUsage
        let shownInvocations = Array(invocations.suffix(50).reversed())

        Text("Reported Token Usage")
            .font(.subheadline.weight(.semibold))
        if let todayTree, todayTree.completeness != .unavailable {
            tokenBreakdownCard(title: "Today in Session", usage: todayTree)
        }
        tokenBreakdownCard(title: "Direct Session", usage: direct)
        if !descendants.isEmpty || desc.completeness != .unavailable {
            tokenBreakdownCard(title: "Recursive Subagents (\(descendants.count))", usage: desc)
            tokenBreakdownCard(title: "Combined Tree Total", usage: total)
        }
        if let ctx = total.contextWindowTokens ?? direct.contextWindowTokens {
            InspectorField("Reported context window", FormatHelpers.tokenCount(ctx))
        }

        if !modelUsage.models.isEmpty {
            Divider()
            Text("Usage by Model (\(modelUsage.models.count))")
                .font(.subheadline.weight(.semibold))
            ForEach(modelUsage.models) { entry in
                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.modelName)
                            .font(.caption.weight(.semibold))
                        Text("\(entry.invocationCount) \(entry.invocationCount == 1 ? "invocation" : "invocations") · \(FormatHelpers.completenessLabel(entry.usage.completeness))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("\(FormatHelpers.tokenCount(entry.usage.knownTotalTokens)) tok")
                            .font(.caption.weight(.semibold).monospacedDigit())
                        Text("In \(FormatHelpers.tokenCount(entry.usage.inputNonCached)) · Cache \(FormatHelpers.tokenCount(entry.usage.cachedInput))/\(FormatHelpers.tokenCount(entry.usage.cacheCreationInput)) · Out \(FormatHelpers.tokenCount(entry.usage.totalOutput))")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.03)))
            }
        }

        Divider()
        HStack {
            Text("Model Invocations (\(modelUsage.totalInvocations))")
                .font(.subheadline.weight(.semibold))
            Spacer()
            if modelUsage.totalInvocations > shownInvocations.count {
                Text("Latest \(shownInvocations.count) of \(modelUsage.totalInvocations)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        if shownInvocations.isEmpty {
            Text("No invocation-level token usage records reported by this agent.")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            ForEach(shownInvocations) { inv in
                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(inv.model?.name ?? "Unknown model")
                            .font(.caption.weight(.semibold))
                        Text("\(FormatHelpers.timestamp(inv.startedAt)) · \(FormatHelpers.durationMs(inv.apiDurationMs)) · \(FormatHelpers.completenessLabel(inv.tokens.completeness))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("\(FormatHelpers.tokenCount(inv.tokens.knownTotalTokens)) tok")
                            .font(.caption.weight(.semibold).monospacedDigit())
                        Text("In \(FormatHelpers.tokenCount(inv.tokens.inputNonCached)) · Cache \(FormatHelpers.tokenCount(inv.tokens.cachedInput))/\(FormatHelpers.tokenCount(inv.tokens.cacheCreationInput)) · Out \(FormatHelpers.tokenCount(inv.tokens.totalOutput)) · Reason \(FormatHelpers.tokenCount(inv.tokens.reasoningOutput))")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.03)))
            }
        }
    }

    @ViewBuilder
    private var securityContent: some View {
        let sessionIncidents = model.securityIncidents.filter { $0.agent == session.agent && $0.sessionID == session.sessionID }
        let sessionExceptions = model.activeExceptions.filter { $0.agent == session.agent && $0.sessionID == session.sessionID }

        let coverage = model.coverageTruth
        let isReadOnly = model.guardPolicy.isSessionReadOnly(session.sessionID)
        let isBlocked = model.guardPolicy.isSessionBlocked(session.sessionID)
        let hasWorkers = !(model.processSnapshots[session.agent]?.workChildProcesses.isEmpty ?? true)

        Text("Protection Coverage")
            .font(.subheadline.weight(.semibold))
        InspectorField("Guard mode", coverage.mode.displayName)
        let readyBlockingHook = model.configuredBlockingAgents.contains(session.agent)
        let blockingState = isBlocked || isReadOnly
            ? (readyBlockingHook ? "Session restriction configured" : "Session restriction unavailable")
            : model.guardPolicy.globalProtectionActive
                ? (readyBlockingHook ? "Hook blocking configured" : "Hook blocking unavailable")
                : (coverage.mode == .protect && coverage.isProtectionPaused ? "Protection paused" : "Non-blocking")
        InspectorField("Blocking state", blockingState)
        let controller = model.extensionController
        let scopeDescription: String = {
            let osSources = [
                controller.isEndpointSecurityActive
                    ? (coverage.osCoreFileProtectionActive
                       ? (controller.esSnapshot?.processAuthorizationActive == true ? "core file & process protection" : "core file protection")
                       : "ES observation") : nil,
                controller.isNetworkFilterActive ? (model.networkDestinationBlockingActive ? "destination blocking" : "network observation") : nil
            ].compactMap { $0 }
            let hooks = readyBlockingHook ? "Blocking hooks configured" : "Blocking hooks unavailable"
            let observation = osSources.isEmpty ? "Process/socket sampling" : osSources.joined(separator: " · ")
            return "\(hooks) · \(observation)"
        }()
        InspectorField("Protection scope", scopeDescription)

        Divider()
        VStack(alignment: .leading, spacing: 8) {
            Text("Session Restrictions & Process Controls")
                .font(.subheadline.weight(.semibold))

            if !isLiveSession && !isReadOnly && !isBlocked {
                Text("This session is \(session.lifecycleState.displayName.lowercased()). Restriction controls apply only to active or open sessions.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                HStack(alignment: .center, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Read-Only Mode")
                            .font(.caption.weight(.semibold))
                        Text("Denies file edits, deletes, MCP calls, and mutating commands via pre-tool hooks while allowing reads.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(isReadOnly ? "Disable Read-Only…" : "Enable Read-Only") {
                        model.setSessionReadOnly(session.sessionID, readOnly: !isReadOnly, agent: session.agent)
                    }
                    .controlSize(.small)
                    .disabled(!isReadOnly && !readyBlockingHook)
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.035)))

                HStack(alignment: .center, spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Block New Tools (Session Lock)")
                            .font(.caption.weight(.semibold))
                        Text("Immediately blocks every new pre-tool hook in this session until cleared.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(isBlocked ? "Clear Session Block…" : "Block New Tools", role: isBlocked ? .none : .destructive) {
                        model.setSessionEmergencyBlocked(session.sessionID, blocked: !isBlocked, agent: session.agent)
                    }
                    .controlSize(.small)
                    .disabled(!isBlocked && !readyBlockingHook)
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.035)))

                if isLiveSession && hasWorkers {
                    HStack(alignment: .center, spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Stop Agent Worker Processes")
                                .font(.caption.weight(.semibold))
                            Text("Signals active child worker processes for \(session.agent.displayName) (shared across sessions of the same host).")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Stop Workers…", role: .destructive) {
                            model.prepareStopPlan(scope: .agentWorkers, agent: session.agent)
                        }
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.035)))
                }
            }
        }

        Divider()
        HStack {
            Text("Active Session Exceptions (\(sessionExceptions.count))")
                .font(.subheadline.weight(.semibold))
            Spacer()
            if !sessionExceptions.isEmpty {
                Button("Invalidate Session") {
                    model.invalidateSessionExceptions(sessionID: session.sessionID, agent: session.agent)
                }
                .controlSize(.mini)
            }
        }
        if sessionExceptions.isEmpty {
            Text("No active temporary exceptions for this session.")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            ForEach(sessionExceptions) { exc in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(exc.ruleID ?? "Rule") · \(exc.oneTimeUse ? "One-time" : "Session")")
                            .font(.caption.weight(.semibold))
                        Text(exc.resourcePath)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer()
                    Button("Revoke", role: .destructive) {
                        model.removeException(id: exc.exceptionID)
                    }
                    .controlSize(.mini)
                }
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.035)))
            }
        }

        Divider()
        Text("Session Incidents (\(sessionIncidents.count))")
            .font(.subheadline.weight(.semibold))
        if sessionIncidents.isEmpty {
            Text("No security incidents recorded for this session.")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            ForEach(sessionIncidents) { incident in
                Button {
                    onOpenIncident(incident.id)
                } label: {
                    HStack {
                        Text(incident.title)
                            .font(.caption.weight(.semibold))
                        Spacer()
                        Text("\(incident.originalOutcome.displayName) → \(incident.latestOutcome.displayName)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(6)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.035)))
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func tokenBreakdownCard(title: String, usage: TokenUsageRecord) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(title).font(.caption.weight(.semibold))
                Spacer()
                Text(FormatHelpers.completenessLabel(usage.completeness))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text("· \(FormatHelpers.tokenCount(usage.knownTotalTokens))")
                    .font(.caption.weight(.semibold).monospacedDigit())
            }
            HStack(spacing: 12) {
                VStack(alignment: .leading) {
                    Text("Input").font(.caption2).foregroundStyle(.secondary)
                    Text(FormatHelpers.tokenCount(usage.inputNonCached)).font(.caption.monospacedDigit())
                }
                VStack(alignment: .leading) {
                    Text("Cached R").font(.caption2).foregroundStyle(.secondary)
                    Text(FormatHelpers.tokenCount(usage.cachedInput)).font(.caption.monospacedDigit())
                }
                VStack(alignment: .leading) {
                    Text("Cache W").font(.caption2).foregroundStyle(.secondary)
                    Text(FormatHelpers.tokenCount(usage.cacheCreationInput)).font(.caption.monospacedDigit())
                }
                VStack(alignment: .leading) {
                    Text("Output").font(.caption2).foregroundStyle(.secondary)
                    Text(FormatHelpers.tokenCount(usage.totalOutput)).font(.caption.monospacedDigit())
                }
                VStack(alignment: .leading) {
                    Text("Reasoning").font(.caption2).foregroundStyle(.secondary)
                    Text(FormatHelpers.tokenCount(usage.reasoningOutput)).font(.caption.monospacedDigit())
                }
            }
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.035)))
    }

    private func restrictionBadge(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}
