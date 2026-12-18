import SwiftUI
import AgentStatsCore

struct IncidentsView: View {
    @ObservedObject var model: AgentStatsModel
    let isPresented: Bool
    let onShowRule: (String) -> Void
    let onShowSession: (GuardSessionLink) -> Void

    @State private var scope: IncidentScope = .open
    @State private var agent: AgentKind?
    @State private var timeRange: InspectorTimeRange = .last90Days
    @State private var searchText = ""
    @State private var severity: RuleSeverity?
    @State private var newestFirst = true
    @State private var showsFilters = false
    @State private var selectedID: String?
    @State private var linkedIncidentID: String?
    @State private var loadedIncidents: [SecurityIncident] = []
    @State private var pendingLoad: IncidentLoadKey?
    @State private var loadTask: Task<Void, Never>?

    private struct IncidentFilters: Equatable, Sendable {
        let visible: Bool
        let range: InspectorTimeRange
        let agent: AgentKind?
        let disabled: Set<AgentKind>
        let scope: IncidentScope
        let severity: RuleSeverity?
        let search: String
        let newestFirst: Bool
        let linkedID: String?
    }

    private struct IncidentLoadKey: Equatable, Sendable {
        let filters: IncidentFilters
        let revision: UInt64
    }

    private enum IncidentScope: String, CaseIterable, Sendable {
        case open = "Open"
        case reviewed = "Reviewed"
        case all = "All incidents"
    }

    var body: some View {
        if isPresented { incidentContent }
    }

    @ViewBuilder
    private var incidentContent: some View {
        let incidents = loadedIncidents
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                GuardTabs(model: model)
                Spacer(minLength: 10)
                GuardSearchField(prompt: "Search incidents…", text: $searchText)
                GuardScopeControls(
                    agent: $agent,
                    timeRange: $timeRange,
                    enabledAgents: [.claudeCode, .codex, .antigravity].filter {
                        !model.preferences.disabledHookAgents.contains($0)
                    }
                )
                    .pickerStyle(.menu)
                    .labelsHidden()
                    .fixedSize()

                Button {
                    showsFilters.toggle()
                } label: {
                    Label(
                        "Incident filters",
                        systemImage: severity == nil
                            ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill"
                    )
                    .labelStyle(.iconOnly)
                }
                .help("Incident filters")
                .popover(isPresented: $showsFilters, arrowEdge: .bottom) {
                    Form {
                        Picker("Severity", selection: $severity) {
                            Text("All severities").tag(RuleSeverity?.none)
                            ForEach(RuleSeverity.allCases, id: \.self) { severity in
                                Text(severity.displayName).tag(Optional(severity))
                            }
                        }
                        Button("Reset Filters") { resetFilters() }
                    }
                    .padding(14)
                    .frame(width: 250)
                }
            }
            .controlSize(.small)
            .padding(.horizontal, 14)
            Divider()

            GuardSplitView(fraction: 0.40, minimumLeading: 265, minimumTrailing: 350) {
                VStack(spacing: 0) {
                    HStack {
                        Picker("Incident status", selection: $scope) {
                            ForEach(IncidentScope.allCases, id: \.self) { scope in
                                Text(scope.rawValue).tag(scope)
                            }
                        }
                        .labelsHidden()
                        .fixedSize()

                        Text(incidents.count, format: .number)
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .accessibilityLabel("\(incidents.count) \(incidents.count == 1 ? "incident" : "incidents")")
                        Spacer()
                        Picker("Incident sort order", selection: $newestFirst) {
                            Text("Newest first").tag(true)
                            Text("Oldest first").tag(false)
                        }
                        .labelsHidden()
                        .fixedSize()
                    }
                    .controlSize(.small)
                    .padding(.horizontal, 10)
                    .frame(height: 34)
                    Divider()

                    List(incidents, selection: $selectedID) { incident in
                        incidentRow(incident)
                            .tag(incident.id)
                    }
                    .listStyle(.inset)
                    .overlay {
                        if incidents.isEmpty {
                            ContentUnavailableView(
                                scope == .open && model.unresolvedAlertCount == 0 ? "No Open Incidents" : "No Matching Incidents",
                                systemImage: "shield"
                            )
                        }
                    }
                }
            } trailing: {
                if let incident = incidents.first(where: { $0.id == selectedID }) {
                    IncidentInspector(
                        incident: incident,
                        model: model,
                        onShowRule: onShowRule,
                        onShowSession: onShowSession
                    )
                    .id(incident.id)
                } else {
                    ContentUnavailableView("Select an Incident", systemImage: "exclamationmark.shield")
                }
            }
        }
        .onChange(of: model.guardIncidentTarget, initial: true) { _, target in
            guard let target else { return }
            linkedIncidentID = target
            if !incidents.contains(where: { $0.id == target }) {
                resetFilters()
                scope = .all
            }
            selectedID = target
            model.guardIncidentTarget = nil
        }
        .onChange(of: loadKey, initial: true) { _, key in scheduleLoad(key) }
        .onDisappear { loadTask?.cancel(); pendingLoad = nil }
    }

    private var loadKey: IncidentLoadKey {
        IncidentLoadKey(filters: IncidentFilters(visible: isPresented, range: timeRange, agent: agent,
            disabled: model.preferences.disabledHookAgents, scope: scope, severity: severity,
            search: searchText.trimmingCharacters(in: .whitespacesAndNewlines), newestFirst: newestFirst, linkedID: linkedIncidentID),
            revision: model.incidentRevision)
    }

    private func scheduleLoad(_ key: IncidentLoadKey) {
        pendingLoad = key
        guard loadTask == nil else { return }
        loadTask = Task { @MainActor in
            while !Task.isCancelled, let request = pendingLoad {
                pendingLoad = nil
                let filters = request.filters
                guard filters.visible else { continue }
                let store = model.historyStore
                let records: [SecurityIncident] = await withCheckedContinuation { continuation in
                    DispatchQueue.global(qos: .utility).async {
                        let since = filters.range.startDate
                        var incidents = store?.queryIncidents(status: filters.scope == .open ? .unresolved : nil, agent: filters.agent,
                            excludingAgents: filters.disabled, since: since, limit: nil) ?? []
                        if let id = filters.linkedID, !incidents.contains(where: { $0.id == id }),
                           let linked = store?.queryIncidents(incidentID: id, excludingAgents: filters.disabled, limit: 1).first {
                            incidents.append(linked)
                        }
                        let filtered = incidents.filter { incident in
                            guard (filters.scope != .open || incident.status == .unresolved),
                                  (filters.scope != .reviewed || incident.status != .unresolved),
                                  (filters.agent == nil || incident.agent == filters.agent),
                                  (filters.severity == nil || incident.severity == filters.severity),
                                  incident.lastSeenAt >= since || incident.id == filters.linkedID else { return false }
                            return filters.search.isEmpty || [incident.title, incident.summary, incident.resourceKey ?? "", incident.agent.displayName,
                                incident.ruleID, incident.outcome.displayName, incident.workspacePath ?? ""].contains { $0.localizedCaseInsensitiveContains(filters.search) }
                        }.sorted {
                            if $0.lastSeenAt == $1.lastSeenAt { return $0.severity > $1.severity }
                            return filters.newestFirst ? $0.lastSeenAt > $1.lastSeenAt : $0.lastSeenAt < $1.lastSeenAt
                        }
                        continuation.resume(returning: filtered)
                    }
                }
                guard !Task.isCancelled else { break }
                if filters == loadKey.filters {
                    if loadedIncidents != records { loadedIncidents = records }
                    if selectedID.map({ id in records.contains { $0.id == id } }) != true { selectedID = records.first?.id }
                }
                if pendingLoad != nil { try? await Task.sleep(for: .milliseconds(250)) }
            }
            loadTask = nil
            if let pendingLoad { scheduleLoad(pendingLoad) }
        }
    }

    private func resetFilters() {
        scope = .open
        searchText = ""
        agent = nil
        timeRange = .last90Days
        severity = nil
        newestFirst = true
    }

    private func incidentRow(_ incident: SecurityIncident) -> some View {
        HStack(alignment: .top, spacing: 9) {
            Circle()
                .fill(incident.severity.tint)
                .frame(width: 7, height: 7)
                .padding(.top, 5)
                .accessibilityLabel(incident.severity.displayName)

            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text(incident.title)
                        .font(.subheadline.weight(.semibold))
                        .lineLimit(2)
                    Spacer(minLength: 4)
                    if incident.occurrenceCount > 1 {
                        Text("×\(incident.occurrenceCount)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .accessibilityLabel("\(incident.occurrenceCount) occurrences")
                    }
                }

                Text(incident.resourceKey ?? incident.operationLabel)
                    .font(.system(.caption, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .foregroundStyle(.secondary)

                HStack {
                    Text("\(incident.agent.displayName) · \(incident.evidenceQuality.displayName) · \(incident.outcome.displayName)")
                        .lineLimit(1)
                    Spacer(minLength: 6)
                    Text(incident.lastSeenAt, format: .dateTime.month(.abbreviated).day().hour().minute())
                        .monospacedDigit()
                        .lineLimit(1)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 5)
        .accessibilityElement(children: .combine)
    }
}

private struct IncidentInspector: View {
    let incident: SecurityIncident
    @ObservedObject var model: AgentStatsModel
    let onShowRule: (String) -> Void
    let onShowSession: (GuardSessionLink) -> Void
    @State private var evidence: [ActivityHistoryItem] = []
    @State private var nextEvidencePage: ActivityKeysetCursor?

    var body: some View {
        let rule = model.guardPolicy.rule(withID: incident.ruleID)
        let reviewState = incident.status == .unresolved ? "Needs review" : incident.status.displayName
        GuardInspector(id: incident.id) {
            VStack(alignment: .leading, spacing: 4) {
                Text("\(incident.severity.displayName) · \(reviewState)".uppercased())
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(incident.severity.tint)
                Text(incident.title)
                    .font(.title2.weight(.semibold))
                    .textSelection(.enabled)
                Text(byline)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            InspectorOutcome(
                label: "Original decision",
                title: incident.originalActionState.displayName,
                detail: incident.originalOutcome.displayName
            )

            if incident.permissionState != .none || !incident.retryTrail.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Permission & Retry History").font(.subheadline.weight(.semibold))
                    InspectorField("Permission", incident.permissionState.displayName)
                    InspectorField("Latest outcome", incident.latestOutcome.displayName)
                    ForEach(incident.retryTrail) { step in
                        HStack {
                            Text(FormatHelpers.timestamp(step.attemptedAt))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Text(step.detail)
                                .font(.caption2)
                            Spacer()
                            Text(step.outcome.displayName)
                                .font(.caption2.weight(.medium))
                        }
                    }
                }
            }

            VStack(alignment: .leading, spacing: 5) {
                Text("Why it was flagged").font(.subheadline.weight(.semibold))
                Text(incident.summary)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                if let resource = incident.resourceKey {
                    InspectorCode(value: resource)
                        .accessibilityLabel("Affected resource, \(resource)")
                }
            }

            InspectorField("Matched rule", rule?.name ?? incident.ruleID)
            InspectorField("Category", incident.category.displayName)
            InspectorField("Evidence", incident.evidenceQuality.displayName)
            InspectorField("Source", incident.sourceLabel)

            VStack(alignment: .leading, spacing: 7) {
                Text("Evidence & Related Activity").font(.subheadline.weight(.semibold))
                if incident.occurrenceCount > 1 {
                    Text("\(incident.occurrenceCount) occurrences")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                ForEach(evidence) { item in
                    DisclosureGroup {
                        ActivityOperationDetails(item: item)
                            .padding(.vertical, 6)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.subheadline.weight(.medium))
                            Text("\(FormatHelpers.timestamp(item.timestamp)) · \(item.toolName) · \(item.displayOutcome)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                if let nextEvidencePage {
                    Button("Load More Evidence") { loadEvidence(after: nextEvidencePage) }
                        .buttonStyle(.link)
                }
                if evidence.isEmpty {
                    Text("No supporting activity is available in local history.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if nextEvidencePage == nil && evidence.count < incident.evidenceEventIDs.count {
                    let missing = incident.evidenceEventIDs.count - evidence.count
                    Text("Evidence records unavailable in local history (\(missing)).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let sessionID = incident.sessionID, !sessionID.isEmpty {
                    Button("Open Session in Guard ↗") {
                        onShowSession(GuardSessionLink(agent: incident.agent, sessionID: sessionID, detailTab: .security))
                    }
                    .buttonStyle(.link)
                }
            }

            Divider()
            DisclosureGroup("Technical Details") {
                VStack(spacing: 6) {
                    InspectorField("Incident ID", incident.id)
                    InspectorField("Rule ID", incident.ruleID)
                    InspectorField("Policy version", "\(incident.policyVersion)")
                    InspectorField("Operation", incident.operationLabel)
                    InspectorField("Evidence", incident.evidenceQuality.displayName)
                    InspectorField("Source", incident.sourceLabel)
                    InspectorField("First seen", incident.firstSeenAt.formatted(date: .abbreviated, time: .standard))
                    if let sessionID = incident.sessionID { InspectorField("Session", sessionID) }
                    if let workspace = incident.workspacePath { InspectorField("Workspace", workspace) }
                }
                .padding(.top, 7)
            }
            .font(.caption)
        } actions: {
            if rule != nil {
                Button("View Rule") { onShowRule(incident.ruleID) }
            }

            Spacer()

            if incident.status == .unresolved {
                Menu("More Actions") {
                    if incident.canGrantException {
                        Button("Allow Once") { model.grantException(for: incident, oneTimeUse: true) }
                        Button("Allow Session") { model.grantException(for: incident, oneTimeUse: false) }
                        Divider()
                    }
                    Button("Dismiss", role: .destructive) { updateStatus(.dismissed) }
                }
                .fixedSize()
                Button("Acknowledge") { updateStatus(.acknowledged) }
                    .buttonStyle(.borderedProminent)
            } else {
                Button("Reopen") { updateStatus(.unresolved) }
            }
        }
        .controlSize(.small)
        .task(id: incident.evidenceEventIDs) { loadEvidence() }
    }

    private var byline: String {
        [
            incident.agent.displayName,
            incident.workspacePath.map { URL(fileURLWithPath: $0).lastPathComponent },
            incident.lastSeenAt.formatted(date: .abbreviated, time: .standard)
        ].compactMap { $0 }.joined(separator: " · ")
    }

    private func loadEvidence(after cursor: ActivityKeysetCursor? = nil) {
        let ids = Set(incident.evidenceEventIDs.map(\.uuidString))
        let page = model.queryHistory(ActivityHistoryQuery(eventIDs: ids, linkedIncidentID: incident.id, cursor: cursor, limit: 30))
        if cursor == nil {
            evidence = page.items
        } else {
            evidence.append(contentsOf: page.items)
        }
        nextEvidencePage = page.nextCursor
    }

    private func updateStatus(_ status: IncidentStatus) {
        model.updateIncidentStatus(incidentID: incident.id, status: status)
    }
}

private extension RuleSeverity {
    var tint: Color {
        switch self {
        case .critical: return .red
        case .warning: return .orange
        case .notice: return .blue
        }
    }
}
