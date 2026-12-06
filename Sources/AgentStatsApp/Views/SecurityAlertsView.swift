import SwiftUI
import AgentStatsCore

struct IncidentsView: View {
    @ObservedObject var model: AgentStatsModel
    let onShowRule: (String) -> Void
    let onShowSession: (GuardSessionLink) -> Void

    @State private var scope: IncidentScope = .open
    @State private var agent: AgentKind?
    @State private var timeRange: InspectorTimeRange = .last7Days
    @State private var searchText = ""
    @State private var severity: RuleSeverity?
    @State private var newestFirst = true
    @State private var showsFilters = false
    @State private var selectedID: String?
    @State private var linkedIncidentID: String?

    private enum IncidentScope: String, CaseIterable {
        case open = "Open"
        case reviewed = "Reviewed"
        case all = "All incidents"
    }

    var body: some View {
        let incidents = matchingIncidents
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                GuardTabs(model: model)
                Spacer(minLength: 10)
                GuardSearchField(prompt: "Search incidents…", text: $searchText)
                GuardScopeControls(agent: $agent, timeRange: $timeRange)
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
        .onChange(of: incidents.map(\.id), initial: true) { _, ids in
            if selectedID.map(ids.contains) != true { selectedID = ids.first }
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
    }

    private var matchingIncidents: [SecurityIncident] {
        var incidents = model.securityIncidents
        if let linkedIncidentID, !incidents.contains(where: { $0.id == linkedIncidentID }),
            let linked = model.historyStore?.queryIncidents(incidentID: linkedIncidentID, limit: 1).first
        {
            incidents.append(linked)
        }
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let startDate = timeRange.startDate
        return incidents.filter { incident in
            guard (scope != .open || incident.status == .unresolved),
                (scope != .reviewed || incident.status != .unresolved),
                (agent == nil || incident.agent == agent),
                (severity == nil || incident.severity == severity),
                incident.lastSeenAt >= startDate || incident.id == linkedIncidentID
            else { return false }
            return query.isEmpty
                || [
                    incident.title, incident.summary, incident.resourceKey ?? "", incident.agent.displayName,
                    incident.ruleID, incident.outcome.displayName, incident.workspacePath ?? ""
                ].contains { $0.localizedCaseInsensitiveContains(query) }
        }
        .sorted {
            if $0.lastSeenAt == $1.lastSeenAt { return $0.severity > $1.severity }
            return newestFirst ? $0.lastSeenAt > $1.lastSeenAt : $0.lastSeenAt < $1.lastSeenAt
        }
    }

    private func resetFilters() {
        scope = .open
        searchText = ""
        agent = nil
        timeRange = .last7Days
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
                    Text("\(incident.agent.displayName) · \(incident.outcome.displayName)")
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
                label: "Action taken",
                title: incident.actionState.displayName,
                detail: incident.outcome.displayName
            )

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
                    Text("No original tool request is available in local history.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if nextEvidencePage == nil && evidence.count < incident.evidenceEventIDs.count {
                    let missing = incident.evidenceEventIDs.count - evidence.count
                    Text("Evidence records unavailable in local history (\(missing)).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let sessionID = incident.sessionID, !sessionID.isEmpty {
                    Button("View Session Activity") {
                        onShowSession(GuardSessionLink(agent: incident.agent, sessionID: sessionID))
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
        guard !ids.isEmpty else {
            evidence = []
            nextEvidencePage = nil
            return
        }
        let page = model.queryHistory(ActivityHistoryQuery(eventIDs: ids, cursor: cursor, limit: 30))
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
