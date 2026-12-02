import Foundation

public enum HookPhase: String, Codable, Sendable {
    case sessionStart = "session_start"
    case sessionEnd = "session_end"
    case invocationStart = "invocation_start"
    case invocationEnd = "invocation_end"
    case waitingForPermission = "waiting_for_permission"
    case toolStart = "tool_start"
    case toolComplete = "tool_complete"
    case toolFail = "tool_fail"
    case stop = "stop"
    case unknown = "unknown"
}

/// Sanitized, bounded record written by `event-forwarder` to the daily JSONL spool
/// and consumed by `EventCollector` inside AgentStats.app.
public struct HookEnvelope: Codable, Equatable, Sendable {
    public let version: Int
    public let id: UUID
    public let receivedAt: Date
    public let agent: AgentKind
    public let agentName: String
    public let hookEvent: String
    public let phase: HookPhase
    public let sessionID: String
    public let toolCallID: String?
    public let toolName: String?
    public let category: ToolCategory
    public let activeTitle: String
    public let completedTitle: String
    public let summary: String
    public let argumentsSummary: String?
    public let workingDirectory: String?
    public let exitCode: Int?
    public let errorMessage: String?
    public let isInterrupt: Bool
    public let source: EventSource
    public let sourceDetail: String?
    public let processID: Int32?

    public init(
        version: Int = 1,
        id: UUID = UUID(),
        receivedAt: Date = Date(),
        agent: AgentKind,
        agentName: String? = nil,
        hookEvent: String,
        phase: HookPhase,
        sessionID: String,
        toolCallID: String? = nil,
        toolName: String? = nil,
        category: ToolCategory = .other,
        activeTitle: String = "",
        completedTitle: String = "",
        summary: String = "",
        argumentsSummary: String? = nil,
        workingDirectory: String? = nil,
        exitCode: Int? = nil,
        errorMessage: String? = nil,
        isInterrupt: Bool = false,
        source: EventSource = .harnessHook,
        sourceDetail: String? = nil,
        processID: Int32? = nil
    ) {
        self.version = version
        self.id = id
        self.receivedAt = receivedAt
        self.agent = agent
        self.agentName = agentName ?? agent.displayName
        self.hookEvent = hookEvent
        self.phase = phase
        self.sessionID = sessionID
        self.toolCallID = toolCallID
        self.toolName = toolName
        self.category = category
        self.activeTitle = activeTitle
        self.completedTitle = completedTitle
        self.summary = summary
        self.argumentsSummary = argumentsSummary
        self.workingDirectory = workingDirectory
        self.exitCode = exitCode
        self.errorMessage = errorMessage
        self.isInterrupt = isInterrupt
        self.source = source
        self.sourceDetail = sourceDetail
        self.processID = processID
    }
}
