import Foundation
import Combine
import ServiceManagement

public enum ActivityLimit: Int, CaseIterable, Codable, Identifiable, Sendable {
    case five = 5
    case ten = 10
    case twentyFive = 25
    case fifty = 50
    case hundred = 100
    case twoFifty = 250

    public var id: Int { rawValue }
    public var label: String { "Last \(rawValue) events" }
}

public enum ActivitySortOrder: String, CaseIterable, Codable, Identifiable, Sendable {
    case newestFirst = "newest"
    case oldestFirst = "oldest"
    case longestDuration = "longest"
    case failuresFirst = "failures"
    case agent = "agent"
    case toolCategory = "category"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .newestFirst: return "Newest first"
        case .oldestFirst: return "Oldest first"
        case .longestDuration: return "Longest duration"
        case .failuresFirst: return "Failures first"
        case .agent: return "Agent"
        case .toolCategory: return "Tool category"
        }
    }
}

public enum ActivityGroupBy: String, CaseIterable, Codable, Identifiable, Sendable {
    case none
    case agent
    case project
    case toolCategory = "category"
    case session

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .none: return "None"
        case .agent: return "Agent"
        case .project: return "Project"
        case .toolCategory: return "Tool category"
        case .session: return "Session"
        }
    }
}

public enum DisplayDensity: String, CaseIterable, Codable, Identifiable, Sendable {
    case compact
    case detailed

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .compact: return "Compact"
        case .detailed: return "Detailed"
        }
    }
}

public enum VisibleEventField: String, CaseIterable, Codable, Identifiable, Sendable {
    case agentName = "Agent name"
    case toolName = "Tool name"
    case operation = "Command / operation"
    case workingDirectory = "Working directory"
    case duration = "Execution duration"
    case status = "Status"
    case processID = "Process ID"
    case childProcesses = "Child processes"
    case exitCode = "Exit code"
    case errorMessage = "Error message"
    case eventSource = "Event source"
    case sessionID = "Session ID"

    public var id: String { rawValue }
}

public enum AgentFilterOption: String, CaseIterable, Codable, Identifiable, Sendable {
    case all = "all"
    case claudeCode = "claude_code"
    case codex = "codex"
    case antigravity = "antigravity"
    case other = "other"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .all: return "All agents"
        case .claudeCode: return "Claude Code"
        case .codex: return "Codex"
        case .antigravity: return "Antigravity"
        case .other: return "Other"
        }
    }

    public func matches(_ agent: AgentKind) -> Bool {
        switch self {
        case .all: return true
        case .claudeCode: return agent == .claudeCode
        case .codex: return agent == .codex
        case .antigravity: return agent == .antigravity
        case .other: return agent == .other
        }
    }
}

public enum ToolFilterOption: String, CaseIterable, Codable, Identifiable, Sendable {
    case all = "all"
    case shell = "shell"
    case file = "file"
    case web = "web"
    case mcp = "mcp"
    case browser = "browser"
    case subagent = "subagent"
    case other = "other"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .all: return "All tools"
        case .shell: return "Shell"
        case .file: return "Files"
        case .web: return "Web"
        case .mcp: return "MCP"
        case .browser: return "Browser"
        case .subagent: return "Subagent"
        case .other: return "Other"
        }
    }

    public func matches(_ category: ToolCategory) -> Bool {
        switch self {
        case .all: return true
        case .shell: return category == .shell
        case .file: return category == .file
        case .web: return category == .web
        case .mcp: return category == .mcp
        case .browser: return category == .browser
        case .subagent: return category == .subagent
        case .other: return category == .other
        }
    }
}

public enum StatusFilterOption: String, CaseIterable, Codable, Identifiable, Sendable {
    case all = "all"
    case running = "running"
    case completed = "completed"
    case failed = "failed"
    case cancelled = "cancelled"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .all: return "All statuses"
        case .running: return "Running"
        case .completed: return "Completed"
        case .failed: return "Failed"
        case .cancelled: return "Cancelled"
        }
    }

    public func matches(_ status: ToolStatus) -> Bool {
        switch self {
        case .all: return true
        case .running: return status == .running
        case .completed: return status == .completed
        case .failed: return status == .failed
        case .cancelled: return status == .cancelled
        }
    }
}

public final class ActivityPreferences: ObservableObject, @unchecked Sendable {
    private enum Keys {
        static let limit = "agentstats.recentLimit"
        static let sortOrder = "agentstats.sortOrder"
        static let groupBy = "agentstats.groupBy"
        static let density = "agentstats.displayDensity"
        static let showActivityGraph = "agentstats.showActivityGraph"
        static let showCPURAM = "agentstats.showCPURAM"
        static let visibleFields = "agentstats.visibleFields"
        static let agentFilter = "agentstats.agentFilter"
        static let toolFilter = "agentstats.toolFilter"
        static let statusFilter = "agentstats.statusFilter"
        static let maxPopupHeight = "agentstats.maxPopupHeight"
        static let suspendedHookAgents = "agentstats.suspendedHookAgents"
        static let hookCleanupError = "agentstats.hookCleanupError"
    }

    private let defaults: UserDefaults

    @Published public var recentLimit: ActivityLimit {
        didSet { defaults.set(recentLimit.rawValue, forKey: Keys.limit) }
    }
    @Published public var sortOrder: ActivitySortOrder {
        didSet { defaults.set(sortOrder.rawValue, forKey: Keys.sortOrder) }
    }
    @Published public var groupBy: ActivityGroupBy {
        didSet { defaults.set(groupBy.rawValue, forKey: Keys.groupBy) }
    }
    @Published public var density: DisplayDensity {
        didSet { defaults.set(density.rawValue, forKey: Keys.density) }
    }
    @Published public var showActivityGraph: Bool {
        didSet { defaults.set(showActivityGraph, forKey: Keys.showActivityGraph) }
    }
    @Published public var showCPURAM: Bool {
        didSet { defaults.set(showCPURAM, forKey: Keys.showCPURAM) }
    }
    @Published public var visibleFields: Set<VisibleEventField> {
        didSet {
            defaults.set(visibleFields.map(\.rawValue), forKey: Keys.visibleFields)
        }
    }
    @Published public var agentFilter: AgentFilterOption {
        didSet { defaults.set(agentFilter.rawValue, forKey: Keys.agentFilter) }
    }
    @Published public var toolFilter: ToolFilterOption {
        didSet { defaults.set(toolFilter.rawValue, forKey: Keys.toolFilter) }
    }
    @Published public var statusFilter: StatusFilterOption {
        didSet { defaults.set(statusFilter.rawValue, forKey: Keys.statusFilter) }
    }
    @Published public var maxPopupHeight: Double {
        didSet { defaults.set(maxPopupHeight, forKey: Keys.maxPopupHeight) }
    }

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults

        let storedLimit = defaults.integer(forKey: Keys.limit)
        self.recentLimit = ActivityLimit(rawValue: storedLimit) ?? .ten

        let storedSort = defaults.string(forKey: Keys.sortOrder) ?? ""
        self.sortOrder = ActivitySortOrder(rawValue: storedSort) ?? .newestFirst

        let storedGroup = defaults.string(forKey: Keys.groupBy) ?? ""
        self.groupBy = ActivityGroupBy(rawValue: storedGroup) ?? .none

        let storedDensity = defaults.string(forKey: Keys.density) ?? ""
        self.density = DisplayDensity(rawValue: storedDensity) ?? .detailed

        if defaults.object(forKey: Keys.showActivityGraph) != nil {
            self.showActivityGraph = defaults.bool(forKey: Keys.showActivityGraph)
        } else {
            self.showActivityGraph = true
        }

        if defaults.object(forKey: Keys.showCPURAM) != nil {
            self.showCPURAM = defaults.bool(forKey: Keys.showCPURAM)
        } else {
            self.showCPURAM = true
        }

        if let rawFields = defaults.stringArray(forKey: Keys.visibleFields) {
            self.visibleFields = Set(rawFields.compactMap { VisibleEventField(rawValue: $0) })
        } else {
            self.visibleFields = Set(VisibleEventField.allCases)
        }

        let storedAgent = defaults.string(forKey: Keys.agentFilter) ?? ""
        self.agentFilter = AgentFilterOption(rawValue: storedAgent) ?? .all

        let storedTool = defaults.string(forKey: Keys.toolFilter) ?? ""
        self.toolFilter = ToolFilterOption(rawValue: storedTool) ?? .all

        let storedStatus = defaults.string(forKey: Keys.statusFilter) ?? ""
        self.statusFilter = StatusFilterOption(rawValue: storedStatus) ?? .all

        let storedHeight = defaults.double(forKey: Keys.maxPopupHeight)
        self.maxPopupHeight = storedHeight >= 460 ? min(1040, storedHeight) : 760
    }

    public func isVisible(_ field: VisibleEventField) -> Bool {
        visibleFields.contains(field)
    }

    public func toggleField(_ field: VisibleEventField) {
        if visibleFields.contains(field) {
            visibleFields.remove(field)
        } else {
            visibleFields.insert(field)
        }
    }

    public func resetFilters() {
        agentFilter = .all
        toolFilter = .all
        statusFilter = .all
        sortOrder = .newestFirst
        groupBy = .none
    }

    public func exportPreferencesText() -> String {
        let fields = VisibleEventField.allCases.filter { visibleFields.contains($0) }.map(\.rawValue).joined(separator: ", ")
        return """
        Recent activity limit: \(recentLimit.rawValue)
        Default sorting: \(sortOrder.label)
        Group activities by: \(groupBy.label)
        Display density: \(density.label)
        Activity graph: \(showActivityGraph ? "Shown" : "Hidden")
        CPU & RAM: \(showCPURAM ? "Shown" : "Hidden")
        Visible fields: \(fields)
        """
    }

    // MARK: - Launch at Login

    public var isLaunchAtLoginEnabled: Bool {
        SMAppService.mainApp.status == .enabled
    }

    public func setLaunchAtLogin(_ enabled: Bool) throws {
        if enabled {
            try SMAppService.mainApp.register()
        } else {
            try SMAppService.mainApp.unregister()
        }
    }

    // MARK: - Suspended Hooks Across Quit / Relaunch

    public func saveSuspendedHookAgents(_ agents: [AgentKind]) {
        let raw = agents.map(\.rawValue)
        if raw.isEmpty {
            defaults.removeObject(forKey: Keys.suspendedHookAgents)
        } else {
            defaults.set(raw, forKey: Keys.suspendedHookAgents)
        }
    }

    public var suspendedHookAgents: [AgentKind] {
        (defaults.stringArray(forKey: Keys.suspendedHookAgents) ?? []).compactMap(AgentKind.init(rawValue:))
    }

    public var hookCleanupError: String? {
        get { defaults.string(forKey: Keys.hookCleanupError) }
        set { defaults.set(newValue, forKey: Keys.hookCleanupError) }
    }
}
