import Foundation

public enum AgentKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case claudeCode = "claude_code"
    case codex = "codex"
    case antigravity = "antigravity"
    case other = "other"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .claudeCode: return "Claude Code"
        case .codex: return "Codex (ChatGPT)"
        case .antigravity: return "Antigravity"
        case .other: return "Other"
        }
    }

    public static func fromCLIArgument(_ value: String) -> AgentKind {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "claude", "claude_code", "claudecode", "claude-code":
            return .claudeCode
        case "codex", "openai-codex":
            return .codex
        case "antigravity", "agy", "gemini-antigravity":
            return .antigravity
        default:
            return .other
        }
    }
}

public enum ToolCategory: String, Codable, CaseIterable, Sendable, Identifiable {
    case shell
    case file
    case web
    case mcp
    case browser
    case computerUse = "computer_use"
    case screenCapture = "screen_capture"
    case clipboard
    case automation
    case remote
    case subagent
    case media
    case systemSecurity = "system_security"
    case other

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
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

    /// Maps all internal categories into the 5 compact legend buckets shown in Tool Usage Today.
    public var summaryBucket: ToolSummaryBucket {
        switch self {
        case .shell: return .shell
        case .file: return .files
        case .web: return .web
        case .mcp: return .mcp
        case .browser, .computerUse, .screenCapture, .clipboard, .automation, .remote, .subagent, .media, .systemSecurity, .other:
            return .other
        }
    }
}

public enum ToolSummaryBucket: String, CaseIterable, Identifiable, Sendable {
    case shell
    case files
    case web
    case mcp
    case other

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .shell: return "Shell"
        case .files: return "Files"
        case .web: return "Web"
        case .mcp: return "MCP"
        case .other: return "Other"
        }
    }
}

public enum ToolStatus: String, Codable, CaseIterable, Sendable {
    case running
    case completed
    case failed
    case cancelled
    case unknown

    public var displayName: String {
        switch self {
        case .running: return "Running"
        case .completed: return "Completed"
        case .failed: return "Failed"
        case .cancelled: return "Cancelled"
        case .unknown: return "Unknown"
        }
    }

    public var isTerminal: Bool {
        self != .running
    }
}

public enum EventSource: String, Codable, Sendable {
    case harnessHook = "harness_hook"
    case sessionLog = "session_log"
    case processObservation = "process_observation"

    public var displayLabel: String {
        switch self {
        case .harnessHook: return "Agent hook"
        case .sessionLog: return "Session log"
        case .processObservation: return "Observed by macOS"
        }
    }

    public func displayLabel(for agent: AgentKind) -> String {
        switch self {
        case .harnessHook:
            return "Agent hook"
        case .sessionLog:
            switch agent {
            case .claudeCode: return "Claude transcript"
            case .codex: return "Codex session log"
            case .antigravity: return "Antigravity transcript"
            case .other: return "Session log"
            }
        case .processObservation:
            return "Observed by macOS"
        }
    }
}

public struct ToolEvent: Codable, Identifiable, Equatable, Sendable {
    public let id: UUID
    public let sessionID: String
    public let toolCallID: String?
    public let agent: AgentKind
    public let agentName: String
    public let toolName: String
    public let category: ToolCategory
    public let activeTitle: String
    public let completedTitle: String
    public internal(set) var summary: String
    public internal(set) var model: ReportedModel?
    public let turnID: String?
    public let invocationID: String?
    public let parentSessionID: String?
    public let surface: SessionSurface?
    public internal(set) var argumentsSummary: String?
    public var timestamp: Date
    public var completedAt: Date?
    public var ingestedAt: Date?
    public let workingDirectory: String?
    public var status: ToolStatus
    public var duration: Double?
    public var exitCode: Int?
    public var errorMessage: String?
    public let source: EventSource
    public let sourceDetail: String?
    public let processID: Int32?
    public internal(set) var fileOperations: [FileOperationRecord]?
    public internal(set) var formattedCommand: FormattedShellCommand?
    public internal(set) var reportedHostname: String?
    public var securityBlocked: Bool
    public var securityRuleID: String?
    public var securityIncidentID: String?
    public var hookIncident: SecurityIncident?
    public var verificationState: OperationVerificationState?
    public var agentConfidence: AttributionConfidence?
    public var sessionConfidence: AttributionConfidence?
    public var supportingObservationCount: Int

    public init(
        id: UUID = UUID(),
        sessionID: String,
        toolCallID: String? = nil,
        agent: AgentKind,
        agentName: String? = nil,
        toolName: String,
        category: ToolCategory,
        activeTitle: String,
        completedTitle: String,
        summary: String,
        model: ReportedModel? = nil,
        turnID: String? = nil,
        invocationID: String? = nil,
        parentSessionID: String? = nil,
        surface: SessionSurface? = nil,
        argumentsSummary: String? = nil,
        timestamp: Date = Date(),
        completedAt: Date? = nil,
        ingestedAt: Date? = nil,
        workingDirectory: String? = nil,
        status: ToolStatus = .running,
        duration: Double? = nil,
        exitCode: Int? = nil,
        errorMessage: String? = nil,
        source: EventSource = .harnessHook,
        sourceDetail: String? = nil,
        processID: Int32? = nil,
        fileOperations: [FileOperationRecord]? = nil,
        formattedCommand: FormattedShellCommand? = nil,
        reportedHostname: String? = nil,
        securityBlocked: Bool = false,
        securityRuleID: String? = nil,
        securityIncidentID: String? = nil,
        hookIncident: SecurityIncident? = nil,
        verificationState: OperationVerificationState? = nil,
        agentConfidence: AttributionConfidence? = nil,
        sessionConfidence: AttributionConfidence? = nil,
        supportingObservationCount: Int = 0
    ) {
        self.id = id
        self.sessionID = sessionID
        self.toolCallID = toolCallID
        self.agent = agent
        self.agentName = agentName ?? agent.displayName
        self.toolName = toolName
        self.category = category
        self.activeTitle = activeTitle
        self.completedTitle = completedTitle
        self.summary = summary
        self.model = model
        self.turnID = turnID
        self.invocationID = invocationID
        self.parentSessionID = parentSessionID
        self.surface = surface
        self.argumentsSummary = argumentsSummary
        self.timestamp = timestamp
        self.completedAt = completedAt
        self.ingestedAt = ingestedAt
        self.workingDirectory = workingDirectory
        self.status = status
        self.duration = duration
        self.exitCode = exitCode
        self.errorMessage = errorMessage
        self.source = source
        self.sourceDetail = sourceDetail
        self.processID = processID
        self.fileOperations = fileOperations
        self.formattedCommand = formattedCommand
        self.reportedHostname = reportedHostname
        self.securityBlocked = securityBlocked
        self.securityRuleID = securityRuleID
        self.securityIncidentID = securityIncidentID
        self.hookIncident = hookIncident
        self.verificationState = verificationState
        self.agentConfidence = agentConfidence
        self.sessionConfidence = sessionConfidence
        self.supportingObservationCount = supportingObservationCount
    }

    public var displayTitle: String {
        switch status {
        case .running:
            return activeTitle
        case .failed:
            return "Failed: \(completedTitle.lowercased())"
        case .cancelled:
            return "Cancelled: \(completedTitle.lowercased())"
        case .completed, .unknown:
            return completedTitle
        }
    }

    public var provenanceDescription: String {
        let label = source.displayLabel(for: agent)
        if let sourceDetail, !sourceDetail.isEmpty {
            return "\(label) · \(sourceDetail)"
        }
        return label
    }

    /// Key used to group projects cleanly by last 2 path components or tilde-shortened path.
    public var shortenedWorkingDirectory: String? {
        guard let workingDirectory, !workingDirectory.isEmpty else { return nil }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if workingDirectory == home {
            return "~"
        }
        if workingDirectory.hasPrefix(home + "/") {
            return "~" + workingDirectory.dropFirst(home.count)
        }
        return workingDirectory
    }
}
