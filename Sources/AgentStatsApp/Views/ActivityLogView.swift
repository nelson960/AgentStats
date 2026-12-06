import SwiftUI
import AppKit
import AgentStatsCore

enum InspectorTimeRange: String, CaseIterable, Identifiable {
    case lastHour = "Last hour"
    case today = "Today"
    case last24Hours = "Last 24h"
    case last7Days = "Last 7 days"

    var id: String { rawValue }

    var startDate: Date {
        let now = Date()
        switch self {
        case .lastHour:
            return now.addingTimeInterval(-3600)
        case .today:
            return Calendar.current.startOfDay(for: now)
        case .last24Hours:
            return now.addingTimeInterval(-86_400)
        case .last7Days:
            return now.addingTimeInterval(-7 * 86_400)
        }
    }
}

private enum ActivityCategory: String, CaseIterable, Identifiable {
    case all = "All activity"
    case shell = "Shell"
    case files = "Files"
    case web = "Web"
    case mcp = "MCP"
    case network = "Network"
    case security = "Security"
    case processes = "Process"
    case resources = "Resource History"

    var id: String { rawValue }
}

private struct ActivityFilters: Equatable {
    var category: ActivityCategory = .all
    var agent: AgentKind?
    var project: String?
    var session: String?
    var tool: String?
    var status: ToolStatus?
    var blockedOnly = false
    var source: EventSource?
    var minimumSeverity: SecuritySeverity?
    var fileOperation: FileOperationKind?
    var destination: DestinationClass?
    var timeRange: InspectorTimeRange = .last7Days
    var newestFirst = true
    var search = ""
    var resource: ActivityResourceRecord?

    var hasAdvancedFilters: Bool {
        project != nil || session != nil || tool != nil || status != nil || blockedOnly
            || source != nil || minimumSeverity != nil || fileOperation != nil
            || destination != nil || resource != nil || !newestFirst
    }

    func query(after cursor: ActivityKeysetCursor? = nil) -> ActivityHistoryQuery {
        var categories: Set<ToolCategory> = []
        var recordKinds: Set<ActivityRecordKind> = []
        var severity = minimumSeverity

        switch category {
        case .all, .resources: break
        case .shell: categories = [.shell]
        case .files: categories = [.file]
        case .web: categories = [.web, .browser]
        case .mcp: categories = [.mcp]
        case .network: recordKinds = [.socketObservation]
        case .security: severity = severity ?? .notice
        case .processes: recordKinds = [.processObservation, .userControl]
        }

        return ActivityHistoryQuery(
            agents: agent.map { [$0] } ?? [],
            sessionID: session,
            workingDirectory: project,
            categories: categories,
            recordKinds: recordKinds,
            exactToolName: tool,
            dateFrom: timeRange.startDate,
            statuses: status.map { [$0] } ?? [],
            blockedOnly: blockedOnly,
            sources: source.map { [$0] } ?? [],
            minimumSeverity: severity,
            fileOperation: fileOperation,
            destinationClass: destination,
            resourceKind: resource?.resourceKind,
            resourceKey: resource?.resourceKey,
            searchText: search,
            sortNewestFirst: newestFirst,
            cursor: cursor,
            limit: 100
        )
    }
}

struct ActivityLogView: View {
    @ObservedObject var model: AgentStatsModel
    @Binding var sessionLink: GuardSessionLink?
    let onShowIncident: (String) -> Void

    @State private var filters = ActivityFilters()
    @State private var pageItems: [ActivityHistoryItem] = []
    @State private var totalMatching = 0
    @State private var nextCursor: ActivityKeysetCursor?
    @State private var selectedID: String?
    @State private var selectedOutsidePage: ActivityHistoryItem?
    @State private var facets = HistoryFacets()
    @State private var selectedResourceKind: ResourceKind = .executable
    @State private var resourceEntries: [ResourceFrequencyEntry] = []
    @State private var selectedResourceID: String?
    @State private var showsFilters = false
    @State private var showsClearConfirmation = false
    @State private var isRebuilding = false
    @State private var feedback: String?

    private var isActive: Bool { model.guardTab == .activity }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            GuardSplitView(fraction: 0.65, minimumLeading: 440, minimumTrailing: 265) {
                VStack(spacing: 0) {
                    listControls
                    Divider()
                    if filters.category == .resources {
                        resourceList
                    } else {
                        activityTable
                    }
                    Divider()
                    listFooter
                }
            } trailing: {
                if filters.category == .resources {
                    if let entry = resourceEntries.first(where: { $0.id == selectedResourceID }) {
                        resourceInspector(entry)
                    } else {
                        ContentUnavailableView("Select a Resource", systemImage: "tray")
                    }
                } else if let item = pageItems.first(where: { $0.id == selectedID }) ??
                    (selectedOutsidePage?.id == selectedID ? selectedOutsidePage : nil) {
                    activityInspector(item)
                } else {
                    ContentUnavailableView("Select an Event", systemImage: "list.bullet.rectangle")
                }
            }
        }
        .onChange(of: isActive, initial: true) { _, active in
            if active {
                if let target = model.guardActivityTarget { inspectActivity(target) }
                else { reload() }
            }
        }
        .onChange(of: model.guardActivityTarget) { _, target in
            if isActive, let target { inspectActivity(target) }
        }
        .onChange(of: filters) { _, _ in if isActive { reload() } }
        .onChange(of: selectedResourceKind) { _, _ in loadResources() }
        .onChange(of: model.historyRevision) { _, _ in
            if isActive { reload(preservingPage: true) }
        }
        .onChange(of: sessionLink, initial: true) { _, link in
            if let link {
                inspectSession(link)
                sessionLink = nil
            }
        }
        .confirmationDialog("Clear Local History?", isPresented: $showsClearConfirmation, titleVisibility: .visible) {
            Button("Clear History", role: .destructive) { model.clearAllHistory() }
        } message: {
            Text("All recorded activity and incidents will be removed.")
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            GuardTabs(model: model)
            Spacer(minLength: 10)
            GuardSearchField(prompt: "Search activity…", text: $filters.search)
                .disabled(filters.category == .resources)
            GuardScopeControls(agent: $filters.agent, timeRange: $filters.timeRange)
                .pickerStyle(.menu)
                .labelsHidden()
                .fixedSize()
            Button {
                if !showsFilters { facets = model.historyFacets() }
                showsFilters.toggle()
            } label: {
                Label(
                    "Activity filters",
                    systemImage: filters.hasAdvancedFilters
                        ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle"
                )
                .labelStyle(.iconOnly)
            }
            .disabled(filters.category == .resources)
            .help("Activity filters")
            .popover(isPresented: $showsFilters, arrowEdge: .bottom) {
                advancedFilters
            }
        }
        .controlSize(.small)
        .padding(.horizontal, 14)
    }

    private var advancedFilters: some View {
        Form {
            Picker("Project", selection: $filters.project) {
                Text("All projects").tag(String?.none)
                ForEach(facets.projects, id: \.self) { project in
                    Text(SecretRedactor.shortenPath(project)).tag(Optional(project))
                }
            }
            Picker("Session", selection: $filters.session) {
                Text("All sessions").tag(String?.none)
                if let session = filters.session, !facets.sessions.contains(session) {
                    Text(session).tag(Optional(session))
                }
                ForEach(facets.sessions, id: \.self) { session in
                    Text(session).tag(Optional(session))
                }
            }
            Picker("Tool", selection: $filters.tool) {
                Text("All tools").tag(String?.none)
                ForEach(facets.tools, id: \.self) { tool in
                    Text(tool).tag(Optional(tool))
                }
            }
            Picker("Outcome", selection: $filters.status) {
                Text("All outcomes").tag(ToolStatus?.none)
                ForEach(ToolStatus.allCases, id: \.self) { status in
                    Text(status.displayName).tag(Optional(status))
                }
            }
            Picker("Source", selection: $filters.source) {
                Text("All sources").tag(EventSource?.none)
                Text("Hooks").tag(Optional(EventSource.harnessHook))
                Text("Session logs").tag(Optional(EventSource.sessionLog))
                Text("OS observed").tag(Optional(EventSource.processObservation))
            }
            Picker("Severity", selection: $filters.minimumSeverity) {
                Text("All severities").tag(SecuritySeverity?.none)
                Text("Notice or higher").tag(Optional(SecuritySeverity.notice))
                Text("Warning or higher").tag(Optional(SecuritySeverity.warning))
                Text("Critical").tag(Optional(SecuritySeverity.critical))
            }
            Picker("File operation", selection: $filters.fileOperation) {
                Text("All operations").tag(FileOperationKind?.none)
                ForEach([FileOperationKind.read, .create, .edit, .rename, .delete, .search], id: \.self) { operation in
                    Text(operation.displayVerb).tag(Optional(operation))
                }
            }
            Picker("Destination", selection: $filters.destination) {
                Text("All destinations").tag(DestinationClass?.none)
                ForEach(DestinationClass.allCases, id: \.self) { destination in
                    Text(destination.displayName).tag(Optional(destination))
                }
            }
            Picker("Sort order", selection: $filters.newestFirst) {
                Text("Newest first").tag(true)
                Text("Oldest first").tag(false)
            }
            Toggle("Blocked requests only", isOn: $filters.blockedOnly)
            HStack {
                Button("Reset Filters") { filters = ActivityFilters() }
                Spacer()
                Button("Done") { showsFilters = false }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.top, 6)
        }
        .padding(14)
        .frame(width: 330)
    }

    private var listControls: some View {
        HStack(spacing: 8) {
            Picker("Activity category", selection: $filters.category) {
                ForEach(ActivityCategory.allCases) { category in
                    Text(category.rawValue).tag(category)
                }
            }
            .labelsHidden()
            .fixedSize()

            if filters.category == .resources {
                Picker("Resource type", selection: $selectedResourceKind) {
                    ForEach(ResourceKind.allCases, id: \.self) { kind in
                        Text(kind.displayName).tag(kind)
                    }
                }
                .labelsHidden()
                .fixedSize()
            } else if let resource = filters.resource {
                filterToken(resource.resourceKey) { filters.resource = nil }
            } else if let session = filters.session {
                filterToken("Session · \(session)") { filters.session = nil }
            }

            Spacer(minLength: 0)

            if filters.category != .resources {
                Toggle("Blocked", isOn: $filters.blockedOnly)
                    .toggleStyle(.button)
                    .help("Show only blocked requests")
            }
        }
        .controlSize(.small)
        .padding(.horizontal, 10)
        .frame(height: 34)
    }

    private func filterToken(_ title: String, remove: @escaping () -> Void) -> some View {
        Button(action: remove) {
            Label(title, systemImage: "xmark.circle")
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .help("Remove filter · \(title)")
    }

    private var activityTable: some View {
        Table(pageItems, selection: $selectedID) {
            TableColumn("Time") { item in
                VStack(alignment: .leading, spacing: 1) {
                    Text(item.timestamp, format: .dateTime.hour().minute().second())
                    if !Calendar.current.isDateInToday(item.timestamp) {
                        Text(item.timestamp, format: .dateTime.month(.abbreviated).day())
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .font(.caption.monospacedDigit())
            }
            .width(min: 72, ideal: 85, max: 130)

            TableColumn("Operation") { item in
                HStack(spacing: 6) {
                    Image(systemName: item.operationIcon)
                        .foregroundStyle(item.indicatorColor)
                        .frame(width: 14)
                        .accessibilityHidden(true)
                    Text(item.summary.isEmpty || item.recordKind == .securityIncident ? item.title : item.summary)
                        .font(.system(.subheadline, design: item.category == .shell ? .monospaced : .default))
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .help(item.summary.isEmpty ? item.title : item.summary)
            }
            .width(min: 135, ideal: 260)

            TableColumn("Agent") { item in
                Text(item.agent.displayName).font(.caption).lineLimit(1).help(item.agent.displayName)
            }
            .width(min: 70, ideal: 94, max: 130)

            TableColumn("Outcome") { item in
                Text(item.displayOutcome)
                    .font(.caption)
                    .foregroundStyle(item.isBlocked || item.status == .failed ? .red : .secondary)
                    .lineLimit(1)
            }
            .width(min: 62, ideal: 83, max: 120)
        }
        .overlay {
            if pageItems.isEmpty {
                ContentUnavailableView("No Matching Events", systemImage: "list.bullet.rectangle")
            }
        }
    }

    private var resourceList: some View {
        List(resourceEntries, selection: $selectedResourceID) { entry in
            HStack {
                Text(entry.key)
                    .font(.system(.subheadline, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                Text(entry.totalCount, format: .number)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .accessibilityLabel("\(entry.totalCount) events")
            }
            .tag(entry.id)
        }
        .listStyle(.inset)
        .overlay {
            if resourceEntries.isEmpty {
                ContentUnavailableView("No Recorded Resources", systemImage: "tray")
            }
        }
    }

    private func activityInspector(_ item: ActivityHistoryItem) -> some View {
        GuardInspector(id: item.id) {
            VStack(alignment: .leading, spacing: 4) {
                Label(
                    item.recordKind == .toolCall ? item.category.displayName : item.recordKind.displayName,
                    systemImage: item.operationIcon
                )
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                Text(item.title)
                    .font(.title2.weight(.semibold))
                    .textSelection(.enabled)
                Text("\(item.agent.displayName) · \(item.timestamp.formatted(date: .abbreviated, time: .standard))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            InspectorOutcome(label: "Outcome", title: item.displayOutcome, detail: item.severity.label)

            ActivityIncidentLinks(item: item, model: model, onShowIncident: onShowIncident)

            ActivityOperationDetails(item: item)

            Divider()
            DisclosureGroup("Technical Details") {
                VStack(spacing: 6) {
                    InspectorField("Event ID", item.id)
                    InspectorField("Session", item.sessionID)
                    if let workspace = item.workingDirectory {
                        InspectorField("Workspace", SecretRedactor.shortenPath(workspace))
                    }
                    if let exitCode = item.exitCode { InspectorField("Exit code", "\(exitCode)") }
                    if let pid = item.processID { InspectorField("Process ID", "\(pid)") }
                    if let ruleID = item.ruleID { InspectorField("Guard rule", ruleID) }
                }
                .padding(.top, 7)
            }
            .font(.caption)
        } actions: {
            if item.recordKind == .toolCall && !item.sessionID.isEmpty {
                Button("Session Activity") {
                    inspectSession(GuardSessionLink(agent: item.agent, sessionID: item.sessionID))
                }
            }
            if !item.resources.isEmpty {
                Menu {
                    ForEach(item.resources) { resource in
                        Button(resource.resourceKey) { showResourceHistory(resource) }
                    }
                } label: {
                    Label("Resource History", systemImage: "clock.arrow.circlepath")
                        .labelStyle(.iconOnly)
                }
                .help("Resource history")
            }

            Spacer(minLength: 0)
            Button {
                model.copyToPasteboard("\(item.title): \(item.argumentsSummary ?? item.summary)")
                showFeedback("Copied event")
            } label: {
                Label("Copy Event Summary", systemImage: "document.on.document")
                    .labelStyle(.iconOnly)
            }
            .help("Copy event summary")
        }
        .controlSize(.small)
    }

    private func resourceInspector(_ entry: ResourceFrequencyEntry) -> some View {
        GuardInspector(id: entry.id) {
            Text(entry.resourceKind.displayName.uppercased())
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            InspectorCode(value: entry.key)
            InspectorField("Last seen", entry.lastSeenAt.formatted(date: .abbreviated, time: .standard))
            InspectorField("Total", "\(entry.totalCount)")
            InspectorField("Completed", "\(entry.completedCount)")
            InspectorField("Failed", "\(entry.failedCount)")
            InspectorField("Blocked", "\(entry.blockedCount)")
            InspectorField("Running", "\(entry.runningCount)")
        } actions: {
            Spacer()
            Button("View Events") {
                showResourceHistory(ActivityResourceRecord(resourceKind: entry.resourceKind, resourceKey: entry.key))
            }
        }
    }

    private var listFooter: some View {
        HStack(spacing: 8) {
            if let feedback {
                Text(feedback)
                    .lineLimit(1)
                    .help(feedback)
            } else if filters.category == .resources {
                Text("\(resourceEntries.count) \(resourceEntries.count == 1 ? "resource" : "resources")")
            } else if nextCursor != nil {
                Text("\(pageItems.count) of \(totalMatching) events")
            } else {
                Text("\(totalMatching) \(totalMatching == 1 ? "event" : "events")")
            }

            Spacer(minLength: 0)
            if filters.category != .resources && nextCursor != nil {
                Button("Load More") { loadNextPage() }
            }

            Menu {
                Button("Copy JSON") { copyJSON() }
                    .disabled(pageItems.isEmpty || filters.category == .resources)
                Button("Copy CSV") {
                    model.copyToPasteboard(ActivityHistoryExporter.exportCSV(pageItems))
                    showFeedback("Copied CSV")
                }
                .disabled(pageItems.isEmpty || filters.category == .resources)
                Divider()
                Button(isRebuilding ? "Rebuilding Index…" : "Rebuild Index") {
                    isRebuilding = true
                    Task {
                        defer { isRebuilding = false }
                        do {
                            try await model.rebuildHistoryIndex()
                            showFeedback("Index rebuilt")
                        } catch {
                            showFeedback(error.localizedDescription)
                        }
                    }
                }
                .disabled(isRebuilding)
                Button("Clear History…", role: .destructive) { showsClearConfirmation = true }
            } label: {
                Label("History actions", systemImage: "ellipsis.circle")
                    .labelStyle(.iconOnly)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Export and manage history")
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .controlSize(.small)
        .padding(.horizontal, 10)
        .frame(height: 40)
    }

    private func reload(preservingPage: Bool = false) {
        if !preservingPage || showsFilters { facets = model.historyFacets() }
        if filters.category == .resources {
            loadResources()
            return
        }
        var query = filters.query()
        if preservingPage { query.limit = min(1000, max(query.limit, pageItems.count)) }
        let page = model.queryHistory(query)
        pageItems = page.items
        totalMatching = page.totalMatchingCount
        nextCursor = page.nextCursor
        selectedOutsidePage = nil
        if !pageItems.contains(where: { $0.id == selectedID }) {
            if let selectedID {
                var selectedQuery = filters.query()
                selectedQuery.eventIDs = [selectedID]
                selectedQuery.limit = 1
                selectedOutsidePage = model.queryHistory(selectedQuery).items.first
            }
            if selectedOutsidePage == nil { selectedID = pageItems.first?.id }
        }
    }

    private func loadNextPage() {
        guard let nextCursor else { return }
        let page = model.queryHistory(filters.query(after: nextCursor))
        let loadedIDs = Set(pageItems.map(\.id))
        pageItems.append(contentsOf: page.items.filter { !loadedIDs.contains($0.id) })
        totalMatching = page.totalMatchingCount
        self.nextCursor = page.nextCursor
    }

    private func loadResources() {
        resourceEntries = model.resourceFrequencies(
            kind: selectedResourceKind,
            agent: filters.agent,
            since: filters.timeRange.startDate,
            limit: 50
        )
        if !resourceEntries.contains(where: { $0.id == selectedResourceID }) {
            selectedResourceID = resourceEntries.first?.id
        }
    }

    private func inspectActivity(_ key: String) {
        model.guardActivityTarget = nil
        guard let item = model.queryHistory(ActivityHistoryQuery(idempotencyKey: key, limit: 1)).items.first else {
            showFeedback("This event is unavailable in local history.")
            return
        }
        filters = ActivityFilters(agent: item.agent, session: item.sessionID)
        selectedID = item.id
        reload()
    }

    private func inspectSession(_ link: GuardSessionLink) {
        filters = ActivityFilters(agent: link.agent, session: link.sessionID)
    }

    private func showResourceHistory(_ resource: ActivityResourceRecord) {
        filters.category = .all
        filters.resource = resource
    }

    private func copyJSON() {
        do {
            model.copyToPasteboard(try ActivityHistoryExporter.exportJSON(pageItems))
            showFeedback("Copied JSON")
        } catch {
            showFeedback(error.localizedDescription)
        }
    }

    private func showFeedback(_ message: String) {
        feedback = message
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            if feedback == message { feedback = nil }
        }
    }
}

private struct ActivityIncidentLinks: View {
    let item: ActivityHistoryItem
    @ObservedObject var model: AgentStatsModel
    let onShowIncident: (String) -> Void
    @State private var incidents: [SecurityIncident] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if !incidents.isEmpty {
                Text("Related Incidents").font(.subheadline.weight(.semibold))
                ForEach(incidents) { incident in
                    Button {
                        onShowIncident(incident.id)
                    } label: {
                        Label(incident.title, systemImage: "exclamationmark.shield")
                    }
                    .buttonStyle(.link)
                }
            }
        }
        .onChange(of: item, initial: true) { _, _ in reload() }
        .onChange(of: model.historyRevision) { _, _ in
            if model.guardTab == .activity { reload() }
        }
    }

    private func reload() {
        incidents = model.historyStore?.queryIncidents(linkedTo: item) ?? []
    }
}

extension ActivityHistoryItem {
    var displayOutcome: String { isBlocked ? "Blocked" : status.displayName }

    fileprivate var indicatorColor: Color {
        if isBlocked { return .red }
        switch severity {
        case .normal: return .secondary
        case .notice: return .blue
        case .warning: return .orange
        case .critical: return .red
        }
    }

    fileprivate var operationIcon: String {
        switch recordKind {
        case .securityIncident: return "exclamationmark.shield"
        case .processObservation: return "cpu"
        case .socketObservation: return "network"
        case .userControl: return "hand.raised"
        case .toolCall:
            switch category {
            case .shell: return "terminal"
            case .file: return "doc"
            case .web, .browser: return "globe"
            case .mcp: return "point.3.connected.trianglepath.dotted"
            case .subagent: return "person.2"
            case .other: return "gearshape"
            }
        }
    }
}
