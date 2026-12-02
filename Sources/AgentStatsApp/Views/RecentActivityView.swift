import SwiftUI
import AgentStatsCore

struct RecentActivityView: View {
    let events: [ToolEvent]
    let now: Date
    @Binding var searchText: String
    @ObservedObject var preferences: ActivityPreferences
    let onCopy: (String) -> Void

    @State private var expandedEventIDs: Set<UUID> = []
    @State private var showingFilterPopover = false

    private var hasActiveAdvancedFilters: Bool {
        preferences.agentFilter != .all ||
        preferences.toolFilter != .all ||
        preferences.statusFilter != .all ||
        preferences.sortOrder != .newestFirst ||
        preferences.groupBy != .none
    }

    var body: some View {
        let queryResult = FeedQueryEngine.query(
            events: events,
            searchText: searchText,
            agentFilter: preferences.agentFilter,
            toolFilter: preferences.toolFilter,
            statusFilter: preferences.statusFilter,
            sortOrder: preferences.sortOrder,
            groupBy: preferences.groupBy,
            limit: preferences.recentLimit
        )

        VStack(alignment: .leading, spacing: 6) {
            // Header row: Title + Filter popover button
            HStack(spacing: 6) {
                Text("Recent activity")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                Spacer()

                Button {
                    showingFilterPopover.toggle()
                } label: {
                    Image(systemName: hasActiveAdvancedFilters ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                        .font(.system(size: 13))
                        .foregroundStyle(hasActiveAdvancedFilters ? Color.accentColor : Color.secondary)
                }
                .buttonStyle(.plain)
                .help("Filters, sorting & grouping")
                .popover(isPresented: $showingFilterPopover, arrowEdge: .bottom) {
                    filterPopoverContent
                }
            }

            // Search bar
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                TextField("Search commands, files, tools...", text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.caption)
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(Color.primary.opacity(0.05))
            )

            // Feed rows (scrolled smoothly by the outer middle ScrollView)
            if queryResult.sections.isEmpty {
                Text(events.isEmpty ? "No tool executions recorded yet today." : "No matching activity.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
                    .frame(maxWidth: .infinity, alignment: .center)
            } else {
                LazyVStack(alignment: .leading, spacing: preferences.density == .compact ? 3 : 5) {
                    ForEach(queryResult.sections) { section in
                        if let title = section.title {
                            Text(title.uppercased())
                                .font(.system(size: 10, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .padding(.top, 3)
                                .padding(.horizontal, 2)
                        }
                        ForEach(section.events) { event in
                            RecentEventRow(
                                event: event,
                                now: now,
                                preferences: preferences,
                                isExpanded: expandedEventIDs.contains(event.id),
                                onToggleExpand: {
                                    if expandedEventIDs.contains(event.id) {
                                        expandedEventIDs.remove(event.id)
                                    } else {
                                        expandedEventIDs.insert(event.id)
                                    }
                                },
                                onCopy: onCopy
                            )
                        }
                    }
                }
                .padding(.vertical, 2)
            }
        }
    }

    private var filterPopoverContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Activity Filters")
                    .font(.caption.weight(.semibold))
                Spacer()
                Button("Reset") {
                    preferences.resetFilters()
                    searchText = ""
                }
                .buttonStyle(.link)
                .font(.caption2)
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                filterRow(label: "Agent") {
                    Picker("Agent", selection: $preferences.agentFilter) {
                        ForEach(AgentFilterOption.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden()
                }
                filterRow(label: "Tool") {
                    Picker("Tool", selection: $preferences.toolFilter) {
                        ForEach(ToolFilterOption.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden()
                }
                filterRow(label: "Status") {
                    Picker("Status", selection: $preferences.statusFilter) {
                        ForEach(StatusFilterOption.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden()
                }
                filterRow(label: "Sort by") {
                    Picker("Sort", selection: $preferences.sortOrder) {
                        ForEach(ActivitySortOrder.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden()
                }
                filterRow(label: "Group by") {
                    Picker("Group", selection: $preferences.groupBy) {
                        ForEach(ActivityGroupBy.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden()
                }
                filterRow(label: "Density") {
                    Picker("Density", selection: $preferences.density) {
                        ForEach(DisplayDensity.allCases) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                }
            }
            .controlSize(.small)
        }
        .padding(12)
        .frame(width: 250)
    }

    private func filterRow<Content: View>(label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 58, alignment: .leading)
            content()
                .frame(maxWidth: .infinity, alignment: .trailing)
        }
    }
}

private struct RecentEventRow: View {
    let event: ToolEvent
    let now: Date
    @ObservedObject var preferences: ActivityPreferences
    let isExpanded: Bool
    let onToggleExpand: () -> Void
    let onCopy: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Button(action: onToggleExpand) {
                HStack(alignment: .top, spacing: 7) {
                    categoryIcon
                        .padding(.top, 1)

                    VStack(alignment: .leading, spacing: 1) {
                        // Operation-first primary text
                        if preferences.isVisible(.operation) {
                            Text(event.summary.isEmpty ? event.displayTitle : event.summary)
                                .font(.system(.caption, design: event.category == .shell || event.category == .file ? .monospaced : .default))
                                .foregroundStyle(Color.primary.opacity(0.95))
                                .lineLimit(1)
                                .truncationMode(.middle)
                        } else {
                            Text(event.displayTitle)
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                        }

                        if preferences.density == .detailed {
                            HStack(spacing: 4) {
                                if preferences.isVisible(.agentName) {
                                    Text(event.agentName)
                                }
                                if preferences.isVisible(.toolName) {
                                    Text("· \(event.category == .file ? event.toolName : event.category.displayName)")
                                }
                                if preferences.isVisible(.duration), let duration = event.duration, duration >= 0.001 {
                                    Text("· \(FormatHelpers.durationPrecise(duration))")
                                }
                            }
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        }
                    }

                    Spacer(minLength: 6)

                    HStack(spacing: 4) {
                        if preferences.isVisible(.status) {
                            statusIcon
                        }
                        Text(FormatHelpers.relativeTime(from: event.timestamp, to: now))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                        Image(systemName: isExpanded ? "chevron.up" : "chevron.down")
                            .font(.system(size: 8, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.top, 2)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                EventDetailView(event: event, preferences: preferences, onCopy: onCopy)
            }
        }
        .padding(.horizontal, 7)
        .padding(.vertical, preferences.density == .compact ? 4 : 6)
        .background(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(isExpanded ? Color.primary.opacity(0.055) : Color.primary.opacity(0.025))
        )
    }

    private var categoryIcon: some View {
        Image(systemName: symbolName)
            .font(.system(size: 10))
            .foregroundStyle(.secondary)
            .frame(width: 18, height: 18)
            .background(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(Color.primary.opacity(0.06))
            )
    }

    private var symbolName: String {
        switch event.category {
        case .shell: return "terminal"
        case .file: return "doc.text"
        case .web: return "globe"
        case .mcp: return "puzzlepiece.extension"
        case .browser: return "safari"
        case .subagent: return "person.2"
        case .other: return "wrench"
        }
    }

    @ViewBuilder
    private var statusIcon: some View {
        switch event.status {
        case .running:
            Circle().fill(Color.green).frame(width: 6, height: 6)
        case .completed:
            Image(systemName: "checkmark")
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(.green)
        case .failed:
            Image(systemName: "xmark")
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(.red)
        case .cancelled:
            Image(systemName: "minus.circle")
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(.orange)
        case .unknown:
            Image(systemName: "questionmark")
                .font(.system(size: 9, weight: .bold))
                .foregroundStyle(.secondary)
        }
    }
}
