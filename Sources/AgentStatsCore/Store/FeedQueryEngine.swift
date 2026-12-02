import Foundation

public struct ActivityFeedSection: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String?
    public let events: [ToolEvent]

    public init(id: String, title: String?, events: [ToolEvent]) {
        self.id = id
        self.title = title
        self.events = events
    }
}

public struct FeedQueryResult: Equatable, Sendable {
    public let sections: [ActivityFeedSection]
    public let displayedCount: Int
    public let totalMatchingCount: Int

    public init(sections: [ActivityFeedSection], displayedCount: Int, totalMatchingCount: Int) {
        self.sections = sections
        self.displayedCount = displayedCount
        self.totalMatchingCount = totalMatchingCount
    }
}

public enum FeedQueryEngine {
    public static func query(
        events: [ToolEvent],
        searchText: String = "",
        agentFilter: AgentFilterOption,
        toolFilter: ToolFilterOption,
        statusFilter: StatusFilterOption,
        sortOrder: ActivitySortOrder,
        groupBy: ActivityGroupBy,
        limit: ActivityLimit
    ) -> FeedQueryResult {
        let needle = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = events.filter { event in
            guard agentFilter.matches(event.agent)
                && toolFilter.matches(event.category)
                && statusFilter.matches(event.status) else {
                return false
            }
            guard !needle.isEmpty else { return true }
            return event.summary.lowercased().contains(needle)
                || (event.argumentsSummary?.lowercased().contains(needle) ?? false)
                || event.toolName.lowercased().contains(needle)
                || event.completedTitle.lowercased().contains(needle)
                || event.activeTitle.lowercased().contains(needle)
                || event.agentName.lowercased().contains(needle)
                || (event.workingDirectory?.lowercased().contains(needle) ?? false)
        }

        let sorted = sort(filtered, by: sortOrder)
        let limited = Array(sorted.prefix(limit.rawValue))

        let sections = group(limited, by: groupBy)
        return FeedQueryResult(
            sections: sections,
            displayedCount: limited.count,
            totalMatchingCount: filtered.count
        )
    }

    private static func sort(_ events: [ToolEvent], by order: ActivitySortOrder) -> [ToolEvent] {
        switch order {
        case .newestFirst:
            return events.sorted { $0.timestamp > $1.timestamp }
        case .oldestFirst:
            return events.sorted { $0.timestamp < $1.timestamp }
        case .longestDuration:
            return events.sorted { ($0.duration ?? -1) > ($1.duration ?? -1) }
        case .failuresFirst:
            return events.sorted { lhs, rhs in
                let lFail = (lhs.status == .failed || lhs.status == .cancelled) ? 0 : 1
                let rFail = (rhs.status == .failed || rhs.status == .cancelled) ? 0 : 1
                if lFail != rFail { return lFail < rFail }
                return lhs.timestamp > rhs.timestamp
            }
        case .agent:
            return events.sorted {
                if $0.agentName != $1.agentName { return $0.agentName < $1.agentName }
                return $0.timestamp > $1.timestamp
            }
        case .toolCategory:
            return events.sorted {
                if $0.category.displayName != $1.category.displayName {
                    return $0.category.displayName < $1.category.displayName
                }
                return $0.timestamp > $1.timestamp
            }
        }
    }

    private static func group(_ events: [ToolEvent], by mode: ActivityGroupBy) -> [ActivityFeedSection] {
        guard mode != .none else {
            return events.isEmpty ? [] : [ActivityFeedSection(id: "all", title: nil, events: events)]
        }

        var orderedKeys: [String] = []
        var grouped: [String: [ToolEvent]] = [:]

        for event in events {
            let key: String
            switch mode {
            case .none:
                key = "all"
            case .agent:
                key = event.agentName
            case .project:
                key = event.shortenedWorkingDirectory ?? "Unknown workspace"
            case .toolCategory:
                key = event.category.displayName
            case .session:
                key = event.sessionID
            }
            if grouped[key] == nil {
                orderedKeys.append(key)
            }
            grouped[key, default: []].append(event)
        }

        return orderedKeys.map { key in
            ActivityFeedSection(id: key, title: key, events: grouped[key] ?? [])
        }
    }
}
