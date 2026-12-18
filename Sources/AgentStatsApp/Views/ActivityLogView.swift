import SwiftUI
import AppKit
import AgentStatsCore

enum InspectorTimeRange: String, CaseIterable, Identifiable, Sendable {
    case lastHour = "Last hour"
    case today = "Today"
    case last24Hours = "Last 24h"
    case last7Days = "Last 7 days"
    case last30Days = "Last 30 days"
    case last90Days = "Last 90 days"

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
        case .last30Days:
            return now.addingTimeInterval(-30 * 86_400)
        case .last90Days:
            return now.addingTimeInterval(-90 * 86_400)
        }
    }
}

private enum ActivityCategory: String, CaseIterable, Identifiable, Sendable {
    case all = "All activity"
    case shell = "Shell"
    case files = "Files"
    case web = "Web"
    case browser = "Browser"
    case computerUse = "Computer Use"
    case screenCapture = "Screen Capture"
    case media = "Media"
    case clipboard = "Clipboard"
    case automation = "App Control"
    case systemSecurity = "System Security"
    case remote = "Remote"
    case mcp = "MCP"
    case subagent = "Subagent"
    case other = "Other"
    case network = "Network"
    case security = "Security"
    case processes = "Process"
    case resources = "Resource History"

    var id: String { rawValue }
}

private struct ActivityFilters: Equatable, Sendable {
    var category: ActivityCategory = .all
    var agent: AgentKind?
    var project: String?
    var session: String?
    var tool: String?
    var status: ToolStatus?
    var blockedOnly = false
    var source: EventSource?
    var verificationState: OperationVerificationState?
    var minimumSeverity: SecuritySeverity?
    var fileOperation: FileOperationKind?
    var destination: DestinationClass?
    var timeRange: InspectorTimeRange = .last7Days
    var newestFirst = true
    var search = ""
    var resource: ActivityResourceRecord?

    var hasAdvancedFilters: Bool {
        project != nil || session != nil || tool != nil || status != nil || blockedOnly
            || source != nil || verificationState != nil || minimumSeverity != nil || fileOperation != nil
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
        case .web: categories = [.web]
        case .browser: categories = [.browser]
        case .computerUse: categories = [.computerUse]
        case .screenCapture: categories = [.screenCapture]
        case .media: categories = [.media]
        case .clipboard: categories = [.clipboard]
        case .automation: categories = [.automation]
        case .systemSecurity: categories = [.systemSecurity]
        case .remote: categories = [.remote]
        case .mcp: categories = [.mcp]
        case .subagent: categories = [.subagent]
        case .other: categories = [.other]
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
            verificationState: verificationState,
            searchText: search,
            sortNewestFirst: newestFirst,
            cursor: cursor,
            limit: 100
        )
    }
}

struct ActivityLogView: View {
    @ObservedObject var model: AgentStatsModel
    let isPresented: Bool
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
    @State private var isExporting = false
    @State private var feedback: String?
    @State private var loadTask: Task<Void, Never>?
    @State private var reloadPending = false
    @State private var preservePendingPage = true

    private var isActive: Bool { isPresented }

    var body: some View {
        if isPresented { activityContent }
    }

    private var activityContent: some View {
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
        .onChange(of: selectedResourceKind) { _, _ in reload() }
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
            GuardScopeControls(
                agent: $filters.agent,
                timeRange: $filters.timeRange,
                enabledAgents: [.claudeCode, .codex, .antigravity].filter {
                    !model.preferences.disabledHookAgents.contains($0)
                }
            )
                .pickerStyle(.menu)
                .labelsHidden()
                .fixedSize()
            Button {
                if !showsFilters { refreshFacets() }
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
                    Text(sessionDisplayLabel(session)).tag(Optional(session))
                }
                ForEach(facets.sessions, id: \.self) { session in
                    Text(sessionDisplayLabel(session)).tag(Optional(session))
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
            Picker("Evidence", selection: $filters.verificationState) {
                Text("All evidence").tag(OperationVerificationState?.none)
                ForEach(
                    [OperationVerificationState.corroborated, .osObserved, .reportedOnly, .inferred],
                    id: \.self
                ) { state in
                    Text(state.displayName).tag(Optional(state))
                }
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
                filterToken(sessionDisplayLabel(session)) { filters.session = nil }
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

            TableColumn("Evidence") { item in
                Text(item.evidenceBadgeText)
                    .font(.caption)
                    .foregroundStyle(item.evidenceBadgeColor)
                    .lineLimit(1)
            }
            .width(min: 74, ideal: 104, max: 145)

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
                    item.recordKind == .toolCall || item.recordKind == .processObservation ? item.category.displayName : item.recordKind.displayName,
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

            ActivityLineageLinks(item: item, model: model) { linkedID in
                selectedID = linkedID
            }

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
            if !item.sessionID.isEmpty && item.sessionID != "user-control" {
                if filters.session != item.sessionID {
                    Button("Filter Session") {
                        inspectSession(GuardSessionLink(agent: item.agent, sessionID: item.sessionID))
                    }
                }
                Button("Open Session ↗") {
                    model.openSessionInGuard(agent: item.agent, sessionID: item.sessionID, detailTab: .activity)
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
                Button("Copy Filtered JSON") { copyHistory(asJSON: true) }
                    .disabled(isExporting || totalMatching == 0 || filters.category == .resources)
                Button("Copy Filtered CSV") { copyHistory(asJSON: false) }
                    .disabled(isExporting || totalMatching == 0 || filters.category == .resources)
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
        guard isPresented else { return }
        if loadTask != nil {
            reloadPending = true
            preservePendingPage = preservePendingPage && preservingPage
            return
        }
        let capturedFilters = filters
        let resourceKind = selectedResourceKind
        let capturedSelection = selectedID
        let store = model.historyStore
        let disabled = model.preferences.disabledHookAgents
        var query = model.visibleHistoryQuery(filters.query())
        if preservingPage { query.limit = min(1000, max(query.limit, pageItems.count)) }
        let request = query
        loadTask = Task { @MainActor in
            if capturedFilters.category == .resources {
                let entries = await Task.detached(priority: .utility) {
                    store?.resourceFrequencies(kind: resourceKind, agent: capturedFilters.agent,
                                               excludingAgents: disabled, since: capturedFilters.timeRange.startDate, limit: 50) ?? []
                }.value
                if isPresented && filters == capturedFilters && selectedResourceKind == resourceKind {
                    resourceEntries = entries
                    if !entries.contains(where: { $0.id == selectedResourceID }) {
                        selectedResourceID = entries.first?.id
                    }
                }
            } else {
                let result = await Task.detached(priority: .utility) {
                    let page = store?.query(request) ?? ActivityQueryPage(items: [], totalMatchingCount: 0, nextCursor: nil)
                    var outside: ActivityHistoryItem?
                    if let capturedSelection, !page.items.contains(where: { $0.id == capturedSelection }) {
                        var exact = request
                        exact.eventIDs = [capturedSelection]
                        exact.limit = 1
                        exact.includeTotalCount = false
                        outside = store?.query(exact).items.first
                    }
                    return (page, outside)
                }.value
                if isPresented && filters == capturedFilters {
                    pageItems = result.0.items
                    totalMatching = result.0.totalMatchingCount
                    nextCursor = result.0.nextCursor
                    if selectedID == capturedSelection {
                        selectedOutsidePage = result.1
                        if !pageItems.contains(where: { $0.id == capturedSelection }) && result.1 == nil {
                            selectedID = pageItems.first?.id
                        }
                    }
                }
            }
            finishLoad()
        }
    }

    private func finishLoad() {
        loadTask = nil
        if reloadPending {
            let preserve = preservePendingPage
            reloadPending = false
            preservePendingPage = true
            reload(preservingPage: preserve)
        }
    }

    private func loadNextPage() {
        guard loadTask == nil, let nextCursor else { return }
        let capturedFilters = filters
        var query = model.visibleHistoryQuery(filters.query(after: nextCursor))
        query.includeTotalCount = false
        let request = query
        let store = model.historyStore
        loadTask = Task { @MainActor in
            let page = await Task.detached(priority: .utility) { store?.query(request) }.value
            if isPresented && filters == capturedFilters, let page {
                let loadedIDs = Set(pageItems.map(\.id))
                pageItems.append(contentsOf: page.items.filter { !loadedIDs.contains($0.id) })
                self.nextCursor = page.nextCursor
            }
            finishLoad()
        }
    }

    private func refreshFacets() {
        let store = model.historyStore
        let disabled = model.preferences.disabledHookAgents
        Task { @MainActor in
            facets = await Task.detached(priority: .utility) {
                store?.facets(excludingAgents: disabled) ?? HistoryFacets()
            }.value
        }
    }

    private func inspectActivity(_ target: String) {
        model.guardActivityTarget = nil
        let matched = model.queryHistory(ActivityHistoryQuery(idempotencyKey: target, limit: 1)).items.first
            ?? model.queryHistory(ActivityHistoryQuery(eventIDs: [target], limit: 1)).items.first
        guard let item = matched else {
            showFeedback("This event is unavailable in local history.")
            return
        }
        filters = ActivityFilters(agent: item.agent, session: item.sessionID)
        if item.timestamp < filters.timeRange.startDate { filters.timeRange = .last90Days }
        selectedID = item.id
        reload()
    }

    private func sessionDisplayLabel(_ sessionID: String) -> String {
        if let match = model.allSessions().first(where: { $0.sessionID == sessionID }) {
            let title = FormatHelpers.sessionTitle(for: match)
            return "\(title) (\(sessionID.prefix(6)))"
        }
        return sessionID.count > 14 ? "Session · \(sessionID.prefix(8))…" : sessionID
    }

    private func inspectSession(_ link: GuardSessionLink) {
        filters = ActivityFilters(agent: link.agent, session: link.sessionID)
        filters.timeRange = .last90Days
        selectedID = link.eventID
        if link.eventID != nil {
            reload()
        }
    }

    private func showResourceHistory(_ resource: ActivityResourceRecord) {
        filters.category = .all
        filters.resource = resource
    }

    private func copyHistory(asJSON: Bool) {
        guard !isExporting, let store = model.historyStore else { return }
        let query = model.visibleHistoryQuery(filters.query())
        isExporting = true
        Task { @MainActor in
            defer { isExporting = false }
            do {
                let text = try await Task.detached(priority: .utility) {
                    if asJSON { return try ActivityHistoryExporter.exportJSON(from: store, query: query) }
                    return ActivityHistoryExporter.exportCSV(from: store, query: query)
                }.value
                model.copyToPasteboard(text)
                showFeedback(asJSON ? "Copied JSON" : "Copied CSV")
            } catch {
                showFeedback(error.localizedDescription)
            }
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

private struct ActivityLineageLinks: View {
    let item: ActivityHistoryItem
    @ObservedObject var model: AgentStatsModel
    let onSelectEvent: (String) -> Void
    @State private var parentItem: ActivityHistoryItem?
    @State private var childObservations: [ActivityHistoryItem] = []

    var body: some View {
        if parentItem != nil || !childObservations.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("Execution Lineage").font(.subheadline.weight(.semibold))
                if let parentItem {
                    Button {
                        onSelectEvent(parentItem.id)
                    } label: {
                        Label("Enclosing tool: \(parentItem.title)", systemImage: "arrow.turn.left.up")
                    }
                    .buttonStyle(.link)
                }
                if !childObservations.isEmpty {
                    Text("Supporting OS Observations (\(childObservations.count))")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    ForEach(childObservations.prefix(10)) { child in
                        Button {
                            onSelectEvent(child.id)
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: child.operationIcon)
                                    .frame(width: 12)
                                Text(child.summary.isEmpty ? child.title : child.summary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            .font(.caption)
                        }
                        .buttonStyle(.link)
                    }
                    if childObservations.count > 10 {
                        Text("\(childObservations.count - 10) more linked observations in history")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .onChange(of: item, initial: true) { _, _ in reload() }
            .onChange(of: model.historyRevision) { _, _ in
                if model.guardTab == .activity { reload() }
            }
        } else {
            Color.clear
                .frame(width: 0, height: 0)
                .onChange(of: item, initial: true) { _, _ in reload() }
                .onChange(of: model.historyRevision) { _, _ in
                    if model.guardTab == .activity { reload() }
                }
        }
    }

    private func reload() {
        if let parentCallID = item.parentToolCallID, !parentCallID.isEmpty {
            let parentKey = ActivityHistoryItem.toolKey(
                agent: item.agent,
                sessionID: item.sessionID,
                callID: parentCallID
            )
            parentItem = model.queryHistory(
                ActivityHistoryQuery(idempotencyKey: parentKey, limit: 1)
            ).items.first
        } else {
            parentItem = nil
        }

        if item.recordKind == .toolCall {
            let rawCallID = item.resolvedToolCallID ?? item.id
            if !rawCallID.isEmpty {
                childObservations = model.queryHistory(
                    ActivityHistoryQuery(
                        agents: [item.agent],
                        sessionID: item.sessionID,
                        parentToolCallID: rawCallID,
                        sortNewestFirst: false,
                        limit: 25
                    )
                ).items
                return
            }
        }
        childObservations = []
    }
}

extension ActivityHistoryItem {
    var displayOutcome: String { isBlocked ? "Blocked" : status.displayName }

    fileprivate var evidenceBadgeText: String {
        switch verificationState {
        case .corroborated:
            if supportingObservationCount > 0 {
                return "Corroborated · \(supportingObservationCount) OS"
            }
            return "Corroborated"
        case .osObserved:
            return "OS observed"
        case .inferred:
            return "Inferred"
        case .reportedOnly:
            return "Reported"
        case nil:
            return (source == .processObservation || recordKind == .processObservation || recordKind == .socketObservation)
                ? "OS observed"
                : "Reported"
        }
    }

    fileprivate var evidenceBadgeColor: Color {
        switch verificationState {
        case .corroborated: return .green
        case .osObserved: return .blue
        case .inferred: return .orange
        case .reportedOnly: return .secondary
        case nil:
            return (source == .processObservation || recordKind == .processObservation || recordKind == .socketObservation)
                ? .blue
                : .secondary
        }
    }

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
        case .processObservation:
            switch category {
            case .file, .media, .systemSecurity, .web, .browser:
                return category.symbolName
            default:
                return "cpu"
            }
        case .socketObservation: return "network"
        case .userControl: return "hand.raised"
        case .toolCall:
            return category.symbolName
        }
    }
}
