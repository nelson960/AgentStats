import Foundation

/// Execution surface where an agent session originated.
public enum SessionSurface: String, Codable, CaseIterable, Equatable, Sendable {
    case cli
    case desktop
    case vscode
    case subagent
    case guardian
    case unknown

    public var displayName: String {
        switch self {
        case .cli: return "CLI"
        case .desktop: return "Desktop"
        case .vscode: return "VS Code"
        case .subagent: return "Subagent"
        case .guardian: return "Review"
        case .unknown: return "Unknown"
        }
    }

    public static func fromRawMetadata(_ raw: String?, isSubagent: Bool = false) -> SessionSurface {
        if isSubagent { return .subagent }
        guard let raw else { return .unknown }
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.contains("subagent") { return .subagent }
        if lower.contains("guardian") { return .guardian }
        if lower.contains("vscode") { return .vscode }
        if lower.contains("desktop") { return .desktop }
        if lower.contains("cli") || lower == "user" || lower == "exec" { return .cli }
        return .unknown
    }
}

/// Distinct session lifecycle states separating active/idle open sessions from ended and historical ones.
public enum SessionLifecycleState: String, Codable, CaseIterable, Equatable, Sendable {
    case working
    case waiting
    case idle
    case ended
    case historical

    public var isInProgress: Bool { self == .working || self == .waiting }
    public var isOpen: Bool { isInProgress || self == .idle }

    public var displayName: String {
        switch self {
        case .working: return "Working"
        case .waiting: return "Waiting"
        case .idle: return "Idle"
        case .ended: return "Ended"
        case .historical: return "Historical"
        }
    }
}

/// Reported telemetry source availability for a given session and `EventSource`.
public enum SessionSourceStatus: String, Codable, Equatable, Sendable {
    case active
    case disabled
    case unsupported
    case notYetSeen = "not_yet_seen"
}

/// First-class correlated session record separating subagent lineage from fork lineage.
public struct SessionRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(agent.rawValue)|\(sessionID)" }
    public let sessionID: String
    public let agent: AgentKind
    public let rootSessionID: String
    public let parentSessionID: String?
    public let isSubagent: Bool
    public let forkedFromSessionID: String?
    public let resumedFromSessionID: String?
    public let surface: SessionSurface
    public let workspacePath: String?
    public let gitBranch: String?
    public let sandboxPolicy: String?
    public let approvalMode: String?
    public let lifecycleState: SessionLifecycleState
    public let startedAt: Date
    public let endedAt: Date?
    public let lastActivityAt: Date
    public let sourceStatuses: [EventSource: SessionSourceStatus]
    public let directTokens: TokenUsageRecord?
    public let descendantTokens: TokenUsageRecord?
    public let treeTotalTokens: TokenUsageRecord?
    public private(set) var directCallCount: Int
    public private(set) var descendantCallCount: Int

    public func withRecordedCallCounts(from persisted: SessionRecord) -> SessionRecord {
        var record = self
        record.directCallCount = persisted.directCallCount
        record.descendantCallCount = persisted.descendantCallCount
        return record
    }

    public init(
        sessionID: String,
        agent: AgentKind,
        rootSessionID: String? = nil,
        parentSessionID: String? = nil,
        isSubagent: Bool = false,
        forkedFromSessionID: String? = nil,
        resumedFromSessionID: String? = nil,
        surface: SessionSurface = .unknown,
        workspacePath: String? = nil,
        gitBranch: String? = nil,
        sandboxPolicy: String? = nil,
        approvalMode: String? = nil,
        lifecycleState: SessionLifecycleState = .idle,
        startedAt: Date = Date(),
        endedAt: Date? = nil,
        lastActivityAt: Date = Date(),
        sourceStatuses: [EventSource: SessionSourceStatus] = [:],
        directTokens: TokenUsageRecord? = nil,
        descendantTokens: TokenUsageRecord? = nil,
        treeTotalTokens: TokenUsageRecord? = nil,
        directCallCount: Int = 0,
        descendantCallCount: Int = 0
    ) {
        self.sessionID = sessionID
        self.agent = agent
        self.rootSessionID = rootSessionID ?? sessionID
        self.parentSessionID = parentSessionID
        self.isSubagent = isSubagent
        self.forkedFromSessionID = forkedFromSessionID
        self.resumedFromSessionID = resumedFromSessionID
        self.surface = surface
        self.workspacePath = workspacePath
        self.gitBranch = gitBranch
        self.sandboxPolicy = sandboxPolicy
        self.approvalMode = approvalMode
        self.lifecycleState = lifecycleState
        self.startedAt = startedAt
        self.endedAt = endedAt
        self.lastActivityAt = lastActivityAt
        self.sourceStatuses = sourceStatuses
        self.directTokens = directTokens
        self.descendantTokens = descendantTokens
        self.treeTotalTokens = treeTotalTokens
        self.directCallCount = directCallCount
        self.descendantCallCount = descendantCallCount
    }
}

/// Represents a distinct human-initiated turn (never equated blindly with a single API step).
public struct UserTurnRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(sessionID)|\(turnID)" }
    public let turnID: String
    public let sessionID: String
    public let agent: AgentKind
    public let startedAt: Date
    public let completedAt: Date?
    public let invocationIDs: [String]
    public let toolCallCount: Int
    public let linkedToolCallCount: Int?

    public init(
        turnID: String,
        sessionID: String,
        agent: AgentKind,
        startedAt: Date,
        completedAt: Date? = nil,
        invocationIDs: [String] = [],
        toolCallCount: Int = 0,
        linkedToolCallCount: Int? = nil
    ) {
        self.turnID = turnID
        self.sessionID = sessionID
        self.agent = agent
        self.startedAt = startedAt
        self.completedAt = completedAt
        self.invocationIDs = invocationIDs
        self.toolCallCount = toolCallCount
        self.linkedToolCallCount = linkedToolCallCount
    }
}

/// Represents a single deduplicated LLM inference request/response step inside a turn.
public struct ModelInvocationRecord: Codable, Identifiable, Equatable, Sendable {
    public var id: String { invocationID }
    public let invocationID: String
    public let sessionID: String
    public let turnID: String?
    public let agent: AgentKind
    public let model: ReportedModel?
    public let startedAt: Date
    public let completedAt: Date?
    public let apiDurationMs: Int?
    public let thinkingDurationMs: Int?
    public let toolStreamDurationMs: Int?
    public let tokens: TokenUsageRecord
    public let attributionScope: TokenAttributionScope
    public let toolCallIDs: [String]

    public init(
        invocationID: String,
        sessionID: String,
        turnID: String? = nil,
        agent: AgentKind,
        model: ReportedModel? = nil,
        startedAt: Date,
        completedAt: Date? = nil,
        apiDurationMs: Int? = nil,
        thinkingDurationMs: Int? = nil,
        toolStreamDurationMs: Int? = nil,
        tokens: TokenUsageRecord = TokenUsageRecord(),
        attributionScope: TokenAttributionScope = .unattributed,
        toolCallIDs: [String] = []
    ) {
        self.invocationID = invocationID
        self.sessionID = sessionID
        self.turnID = turnID
        self.agent = agent
        self.model = model
        self.startedAt = startedAt
        self.completedAt = completedAt
        self.apiDurationMs = apiDurationMs
        self.thinkingDurationMs = thinkingDurationMs
        self.toolStreamDurationMs = toolStreamDurationMs
        self.tokens = tokens
        self.attributionScope = attributionScope
        self.toolCallIDs = toolCallIDs
    }
}
