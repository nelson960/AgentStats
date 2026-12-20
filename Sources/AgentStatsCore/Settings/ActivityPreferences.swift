import Foundation
import Combine
import ServiceManagement

public enum AppAppearance: String, CaseIterable, Codable, Identifiable, Sendable {
    case system = "system"
    case light = "light"
    case dark = "dark"

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .system: return "System"
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }
}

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

    public static let filterCases: [AgentFilterOption] = [.all, .claudeCode, .codex, .antigravity]

    public static func visibleCases(disabledAgents: Set<AgentKind>) -> [AgentFilterOption] {
        filterCases.filter { option in
            guard let kind = option.agentKind else { return true }
            return !disabledAgents.contains(kind)
        }
    }

    public var agentKind: AgentKind? {
        switch self {
        case .all: return nil
        case .claudeCode: return .claudeCode
        case .codex: return .codex
        case .antigravity: return .antigravity
        case .other: return .other
        }
    }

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
    case computerUse = "computer_use"
    case screenCapture = "screen_capture"
    case clipboard = "clipboard"
    case automation = "automation"
    case remote = "remote"
    case subagent = "subagent"
    case media = "media"
    case systemSecurity = "system_security"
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
        case .computerUse: return "Computer Use"
        case .screenCapture: return "Screen Capture"
        case .clipboard: return "Clipboard"
        case .automation: return "App Control"
        case .remote: return "Remote"
        case .subagent: return "Subagent"
        case .media: return "Media"
        case .systemSecurity: return "System Security"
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
        case .computerUse: return category == .computerUse
        case .screenCapture: return category == .screenCapture
        case .clipboard: return category == .clipboard
        case .automation: return category == .automation
        case .remote: return category == .remote
        case .subagent: return category == .subagent
        case .media: return category == .media
        case .systemSecurity: return category == .systemSecurity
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

public struct OSDropAcknowledgeBaseline: Codable, Equatable, Sendable {
    public var esExtensionPID: Int32?
    public var esSeqDrops: UInt64

    public init(
        esExtensionPID: Int32? = nil,
        esSeqDrops: UInt64 = 0
    ) {
        self.esExtensionPID = esExtensionPID
        self.esSeqDrops = esSeqDrops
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
        static let disabledHookAgents = "agentstats.disabledHookAgents"
        static let hookCleanupError = "agentstats.hookCleanupError"
        static let detailedRetentionDays = "agentstats.detailedRetentionDays"
        static let appearance = "agentstats.appearance"
        static let hasObservedEndpointSecurity = "agentstats.hasObservedEndpointSecurity"
        static let hasObservedNetworkFilter = "agentstats.hasObservedNetworkFilter"
        static let osDropBaseline = "agentstats.osDropAckBaseline"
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
    @Published public var detailedRetentionDays: Int {
        didSet { defaults.set(detailedRetentionDays, forKey: Keys.detailedRetentionDays) }
    }
    @Published public var appearance: AppAppearance {
        didSet { defaults.set(appearance.rawValue, forKey: Keys.appearance) }
    }
    public var hasObservedEndpointSecurity: Bool {
        didSet { defaults.set(hasObservedEndpointSecurity, forKey: Keys.hasObservedEndpointSecurity) }
    }
    public var hasObservedNetworkFilter: Bool {
        didSet { defaults.set(hasObservedNetworkFilter, forKey: Keys.hasObservedNetworkFilter) }
    }
    @Published public var osDropAckBaseline: OSDropAcknowledgeBaseline? {
        didSet {
            if let osDropAckBaseline, let encoded = try? JSONEncoder().encode(osDropAckBaseline) {
                defaults.set(encoded, forKey: Keys.osDropBaseline)
            } else {
                defaults.removeObject(forKey: Keys.osDropBaseline)
            }
        }
    }
    /// Per-process delta drop baselines (extension delta counters reset to 0 on each app launch).
    private var acknowledgedESDeltaDrops: UInt64 = 0
    private var acknowledgedNEDeltaDrops: UInt64 = 0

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
        let parsedAgent = AgentFilterOption(rawValue: storedAgent) ?? .all
        self.agentFilter = parsedAgent == .other ? .all : parsedAgent

        let storedTool = defaults.string(forKey: Keys.toolFilter) ?? ""
        self.toolFilter = ToolFilterOption(rawValue: storedTool) ?? .all

        let storedStatus = defaults.string(forKey: Keys.statusFilter) ?? ""
        self.statusFilter = StatusFilterOption(rawValue: storedStatus) ?? .all

        let storedHeight = defaults.double(forKey: Keys.maxPopupHeight)
        self.maxPopupHeight = storedHeight >= 460 ? min(1040, storedHeight) : 760

        let storedRetention = defaults.integer(forKey: Keys.detailedRetentionDays)
        let normalizedRetention = storedRetention == 30 ? 30 : HistoryStore.defaultDetailedRetentionDays
        self.detailedRetentionDays = normalizedRetention
        if storedRetention != normalizedRetention {
            defaults.set(normalizedRetention, forKey: Keys.detailedRetentionDays)
        }

        let storedAppearance = defaults.string(forKey: Keys.appearance) ?? ""
        self.appearance = AppAppearance(rawValue: storedAppearance) ?? .system
        let previouslyObservedBoth = defaults.bool(forKey: "agentstats.hasEnabledOSProtection")
        self.hasObservedEndpointSecurity = defaults.object(forKey: Keys.hasObservedEndpointSecurity) as? Bool ?? previouslyObservedBoth
        self.hasObservedNetworkFilter = defaults.object(forKey: Keys.hasObservedNetworkFilter) as? Bool ?? previouslyObservedBoth
        if let baselineData = defaults.data(forKey: Keys.osDropBaseline),
           let decoded = try? JSONDecoder().decode(OSDropAcknowledgeBaseline.self, from: baselineData) {
            self.osDropAckBaseline = decoded
        } else {
            self.osDropAckBaseline = nil
        }
        defaults.set(hasObservedEndpointSecurity, forKey: Keys.hasObservedEndpointSecurity)
        defaults.set(hasObservedNetworkFilter, forKey: Keys.hasObservedNetworkFilter)
        defaults.removeObject(forKey: "agentstats.hasEnabledOSProtection")
        defaults.removeObject(forKey: "agentstats.usageObservabilityEnabled")
        defaults.removeObject(forKey: "agentstats.hasSeenOnboardingV030")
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

    public func saveDisabledHookAgents(_ agents: Set<AgentKind>) {
        let raw = agents.map(\.rawValue).sorted()
        if raw.isEmpty {
            defaults.removeObject(forKey: Keys.disabledHookAgents)
        } else {
            defaults.set(raw, forKey: Keys.disabledHookAgents)
        }
    }

    public var disabledHookAgents: Set<AgentKind> {
        Set((defaults.stringArray(forKey: Keys.disabledHookAgents) ?? []).compactMap(AgentKind.init(rawValue:)))
    }

    public var hookCleanupError: String? {
        get { defaults.string(forKey: Keys.hookCleanupError) }
        set { defaults.set(newValue, forKey: Keys.hookCleanupError) }
    }

    public func unacknowledgedOSDropCounts(
        esExtensionPID: Int32?,
        esSeqDrops: UInt64,
        esDeltaDrops: UInt64,
        neDeltaDrops: UInt64
    ) -> (seqDrops: UInt64, deltaDrops: UInt64) {
        let seqBaseline: UInt64 = {
            guard let baseline = osDropAckBaseline else { return 0 }
            if let currentPID = esExtensionPID,
               let ackPID = baseline.esExtensionPID,
               currentPID != ackPID {
                return 0
            }
            if esSeqDrops < baseline.esSeqDrops {
                return 0
            }
            return baseline.esSeqDrops
        }()
        let esDeltaBase = esDeltaDrops >= acknowledgedESDeltaDrops ? acknowledgedESDeltaDrops : 0
        let neDeltaBase = neDeltaDrops >= acknowledgedNEDeltaDrops ? acknowledgedNEDeltaDrops : 0

        let unackedSeq = esSeqDrops > seqBaseline ? (esSeqDrops - seqBaseline) : 0
        let unackedESDelta = esDeltaDrops > esDeltaBase ? (esDeltaDrops - esDeltaBase) : 0
        let unackedNEDelta = neDeltaDrops > neDeltaBase ? (neDeltaDrops - neDeltaBase) : 0
        return (unackedSeq, unackedESDelta &+ unackedNEDelta)
    }

    public func acknowledgeOSDropCounts(
        esExtensionPID: Int32?,
        esSeqDrops: UInt64,
        esDeltaDrops: UInt64,
        neDeltaDrops: UInt64
    ) {
        acknowledgedESDeltaDrops = esDeltaDrops
        acknowledgedNEDeltaDrops = neDeltaDrops
        osDropAckBaseline = OSDropAcknowledgeBaseline(
            esExtensionPID: esExtensionPID,
            esSeqDrops: esSeqDrops
        )
    }
}
