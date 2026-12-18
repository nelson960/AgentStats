import Foundation

public struct ActivityKeysetCursor: Codable, Equatable, Sendable {
    public let timestampMs: Int64
    public let id: String

    public init(timestampMs: Int64, id: String) {
        self.timestampMs = timestampMs
        self.id = id
    }
}

public struct ActivityHistoryQuery: Equatable, Sendable {
    public var eventIDs: Set<String>
    public var linkedIncidentID: String?
    public var idempotencyKey: String?
    public var agents: Set<AgentKind>
    public var excludingAgents: Set<AgentKind>
    public var sessionID: String?
    public var workingDirectory: String?
    public var categories: Set<ToolCategory>
    public var recordKinds: Set<ActivityRecordKind>
    public var exactToolName: String?
    public var dateFrom: Date?
    public var dateTo: Date?
    public var statuses: Set<ToolStatus>
    public var blockedOnly: Bool
    public var sources: Set<EventSource>
    public var minimumSeverity: SecuritySeverity?
    public var fileOperation: FileOperationKind?
    public var destinationClass: DestinationClass?
    public var resourceKind: ResourceKind?
    public var resourceKey: String?
    public var verificationState: OperationVerificationState?
    public var parentToolCallID: String?
    public var searchText: String
    public var sortNewestFirst: Bool
    public var cursor: ActivityKeysetCursor?
    public var limit: Int
    public var includeTotalCount: Bool

    public init(
        eventIDs: Set<String> = [],
        linkedIncidentID: String? = nil,
        idempotencyKey: String? = nil,
        agents: Set<AgentKind> = [],
        excludingAgents: Set<AgentKind> = [],
        sessionID: String? = nil,
        workingDirectory: String? = nil,
        categories: Set<ToolCategory> = [],
        recordKinds: Set<ActivityRecordKind> = [],
        exactToolName: String? = nil,
        dateFrom: Date? = nil,
        dateTo: Date? = nil,
        statuses: Set<ToolStatus> = [],
        blockedOnly: Bool = false,
        sources: Set<EventSource> = [],
        minimumSeverity: SecuritySeverity? = nil,
        fileOperation: FileOperationKind? = nil,
        destinationClass: DestinationClass? = nil,
        resourceKind: ResourceKind? = nil,
        resourceKey: String? = nil,
        verificationState: OperationVerificationState? = nil,
        parentToolCallID: String? = nil,
        searchText: String = "",
        sortNewestFirst: Bool = true,
        cursor: ActivityKeysetCursor? = nil,
        limit: Int = 100,
        includeTotalCount: Bool = true
    ) {
        self.eventIDs = eventIDs
        self.linkedIncidentID = linkedIncidentID
        self.idempotencyKey = idempotencyKey
        self.agents = agents
        self.excludingAgents = excludingAgents
        self.sessionID = sessionID
        self.workingDirectory = workingDirectory
        self.categories = categories
        self.recordKinds = recordKinds
        self.exactToolName = exactToolName
        self.dateFrom = dateFrom
        self.dateTo = dateTo
        self.statuses = statuses
        self.blockedOnly = blockedOnly
        self.sources = sources
        self.minimumSeverity = minimumSeverity
        self.fileOperation = fileOperation
        self.destinationClass = destinationClass
        self.resourceKind = resourceKind
        self.resourceKey = resourceKey
        self.verificationState = verificationState
        self.parentToolCallID = parentToolCallID
        self.searchText = searchText
        self.sortNewestFirst = sortNewestFirst
        self.cursor = cursor
        self.limit = max(1, min(1000, limit))
        self.includeTotalCount = includeTotalCount
    }
}

public struct ActivityQueryPage: Equatable, Sendable {
    public let items: [ActivityHistoryItem]
    public let totalMatchingCount: Int
    public let nextCursor: ActivityKeysetCursor?

    public init(items: [ActivityHistoryItem], totalMatchingCount: Int, nextCursor: ActivityKeysetCursor?) {
        self.items = items
        self.totalMatchingCount = totalMatchingCount
        self.nextCursor = nextCursor
    }
}

public struct ResourceFrequencyEntry: Identifiable, Equatable, Sendable {
    public var id: String { "\(resourceKind.rawValue)|\(key)" }
    public let resourceKind: ResourceKind
    public let key: String
    public let totalCount: Int
    public let completedCount: Int
    public let failedCount: Int
    public let blockedCount: Int
    public let runningCount: Int
    public let lastSeenAt: Date

    public init(
        resourceKind: ResourceKind,
        key: String,
        totalCount: Int,
        completedCount: Int,
        failedCount: Int,
        blockedCount: Int,
        runningCount: Int,
        lastSeenAt: Date
    ) {
        self.resourceKind = resourceKind
        self.key = key
        self.totalCount = totalCount
        self.completedCount = completedCount
        self.failedCount = failedCount
        self.blockedCount = blockedCount
        self.runningCount = runningCount
        self.lastSeenAt = lastSeenAt
    }
}

public struct HistoryFacets: Equatable, Sendable {
    public let sessions: [String]
    public let projects: [String]
    public let tools: [String]
    public let countByKind: [ActivityRecordKind: Int]

    public init(
        sessions: [String] = [],
        projects: [String] = [],
        tools: [String] = [],
        countByKind: [ActivityRecordKind: Int] = [:]
    ) {
        self.sessions = sessions
        self.projects = projects
        self.tools = tools
        self.countByKind = countByKind
    }
}

public enum ActivityHistoryExporter {
    public static func exportJSON(_ items: [ActivityHistoryItem]) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(items)
        return String(data: data, encoding: .utf8) ?? "[]"
    }

    public static func exportJSON(from store: HistoryStore, query: ActivityHistoryQuery) throws -> String {
        try exportJSON(store.exportMatching(query))
    }

    public static func exportCSV(from store: HistoryStore, query: ActivityHistoryQuery) -> String {
        exportCSV(store.exportMatching(query))
    }

    public static func exportCSV(_ items: [ActivityHistoryItem]) -> String {
        let timeFormat = Date.ISO8601FormatStyle()
        var lines = ["timestamp,agent,session_id,kind,category,tool_name,status,severity,blocked,verification,agent_confidence,session_confidence,observed_bytes,parent_tool_call_id,summary,working_directory"]
        for item in items {
            let fields = [
                timeFormat.format(item.timestamp),
                item.agent.rawValue,
                item.sessionID,
                item.recordKind.rawValue,
                item.category.rawValue,
                item.toolName,
                item.status.rawValue,
                item.severity.label,
                item.isBlocked ? "true" : "false",
                item.verificationState?.rawValue ?? "",
                item.agentConfidence?.rawValue ?? "",
                item.sessionConfidence?.rawValue ?? "",
                item.observedByteCount.map { String($0) } ?? "",
                item.parentToolCallID ?? "",
                item.summary,
                item.workingDirectory ?? ""
            ].map(escapeCSV)
            lines.append(fields.joined(separator: ","))
        }
        return lines.joined(separator: "\n")
    }

    private static func escapeCSV(_ value: String) -> String {
        let startsWithControl = value.first == "\t" || value.first == "\r"
        let leading = value.trimmingCharacters(in: .whitespacesAndNewlines.union(.controlCharacters)).first
        let needsTextPrefix = startsWithControl || (leading.map { "=+-@＝＋－＠".contains($0) } ?? false)
        let safe = needsTextPrefix ? "'" + value : value
        let escaped = safe.replacingOccurrences(of: "\"", with: "\"\"")
        if escaped.contains(",") || escaped.contains("\"") || escaped.contains("\n") || escaped.contains("\r") {
            return "\"\(escaped)\""
        }
        return escaped
    }
}
