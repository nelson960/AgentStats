import Foundation

public enum EvidenceQuality: String, Codable, Sendable {
    case observed
    case hookPayload = "hook_payload"
    case corroborated
    case inferred

    public var displayName: String {
        switch self {
        case .observed: return "Observed"
        case .hookPayload: return "Hook payload"
        case .corroborated: return "Corroborated"
        case .inferred: return "Inferred"
        }
    }
}

public enum IncidentOutcome: String, Codable, Sendable {
    case requested
    case observed
    case denied
    case completed
    case suspected
    case confirmed

    public var displayName: String {
        switch self {
        case .requested: return "Requested"
        case .observed: return "Observed"
        case .denied: return "Denied"
        case .completed: return "Completed"
        case .suspected: return "Suspected"
        case .confirmed: return "Confirmed"
        }
    }
}

public enum IncidentActionState: String, Codable, Sendable {
    case monitored
    case warned
    case blockedByRule = "blocked_by_rule"
    case blockedByEmergencyStop = "blocked_by_emergency_stop"
    case allowedByException = "allowed_by_exception"

    public var displayName: String {
        switch self {
        case .monitored: return "Monitored only"
        case .warned: return "Warning raised"
        case .blockedByRule: return "Blocked by enabled rule"
        case .blockedByEmergencyStop: return "Blocked by emergency stop"
        case .allowedByException: return "Allowed by scoped exception"
        }
    }
}

public enum IncidentStatus: String, Codable, Sendable, CaseIterable {
    case unresolved
    case acknowledged
    case dismissed
    case resolved

    public var displayName: String {
        switch self {
        case .unresolved: return "Unresolved"
        case .acknowledged: return "Acknowledged"
        case .dismissed: return "Dismissed"
        case .resolved: return "Resolved"
        }
    }
}

public struct SecurityIncident: Codable, Identifiable, Equatable, Sendable {
    public let incidentID: String
    public var id: String { incidentID }
    public var ruleID: String
    public var policyVersion: Int
    public var agent: AgentKind
    public var sessionID: String?
    public var severity: RuleSeverity
    public var category: RuleCategory
    public var evidenceQuality: EvidenceQuality
    public var outcome: IncidentOutcome
    public var actionState: IncidentActionState
    public var operationLabel: String
    public var sourceLabel: String
    public var title: String
    public var summary: String
    public var resourceKey: String?
    public var exceptionOperation: RuleOperation?
    public var workspacePath: String?
    public var firstSeenAt: Date
    public var lastSeenAt: Date
    public var occurrenceCount: Int
    public var status: IncidentStatus
    public var evidenceEventIDs: [UUID]

    public init(
        incidentID: String = UUID().uuidString,
        ruleID: String,
        policyVersion: Int,
        agent: AgentKind,
        sessionID: String? = nil,
        severity: RuleSeverity,
        category: RuleCategory,
        evidenceQuality: EvidenceQuality,
        outcome: IncidentOutcome,
        actionState: IncidentActionState,
        operationLabel: String,
        sourceLabel: String,
        title: String,
        summary: String,
        resourceKey: String? = nil,
        exceptionOperation: RuleOperation? = nil,
        workspacePath: String? = nil,
        firstSeenAt: Date = Date(),
        lastSeenAt: Date? = nil,
        occurrenceCount: Int = 1,
        status: IncidentStatus = .unresolved,
        evidenceEventIDs: [UUID] = []
    ) {
        self.incidentID = incidentID
        self.ruleID = ruleID
        self.policyVersion = policyVersion
        self.agent = agent
        self.sessionID = sessionID
        self.severity = severity
        self.category = category
        self.evidenceQuality = evidenceQuality
        self.outcome = outcome
        self.actionState = actionState
        self.operationLabel = operationLabel
        self.sourceLabel = sourceLabel
        self.title = title
        self.summary = summary
        self.resourceKey = resourceKey
        self.exceptionOperation = exceptionOperation
        self.workspacePath = workspacePath
        self.firstSeenAt = firstSeenAt
        self.lastSeenAt = lastSeenAt ?? firstSeenAt
        self.occurrenceCount = occurrenceCount
        self.status = status
        self.evidenceEventIDs = evidenceEventIDs
    }

    public var canGrantException: Bool {
        actionState == .blockedByRule && exceptionOperation != nil &&
            sessionID?.isEmpty == false && resourceKey?.isEmpty == false
    }
}

public struct SecurityEvaluationContext: Equatable, Sendable {
    public let agent: AgentKind
    public let sessionID: String?
    public let hookEvent: String
    public let operation: RuleOperation
    public let toolName: String
    public let workspacePath: String?
    public let targetPaths: [String]
    public let rawCommand: String?
    public let formattedCommand: FormattedShellCommand?
    public let mcpServer: String?
    public let mcpTool: String?
    public let networkDestination: String?
    public let networkPort: Int?
    public let destinationClass: DestinationClass?
    public let isNewPublicEndpoint: Bool
    public let eventID: UUID?
    public let timestamp: Date
    public let homeDirectory: URL

    public init(
        agent: AgentKind,
        sessionID: String? = nil,
        hookEvent: String = "PreToolUse",
        operation: RuleOperation,
        toolName: String = "",
        workspacePath: String? = nil,
        targetPaths: [String] = [],
        rawCommand: String? = nil,
        formattedCommand: FormattedShellCommand? = nil,
        mcpServer: String? = nil,
        mcpTool: String? = nil,
        networkDestination: String? = nil,
        networkPort: Int? = nil,
        destinationClass: DestinationClass? = nil,
        isNewPublicEndpoint: Bool = false,
        eventID: UUID? = nil,
        timestamp: Date = Date(),
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) {
        self.agent = agent
        self.sessionID = sessionID
        self.hookEvent = hookEvent
        self.operation = operation
        self.toolName = toolName
        self.workspacePath = workspacePath
        self.targetPaths = targetPaths
        self.rawCommand = rawCommand
        self.formattedCommand = formattedCommand
        self.mcpServer = mcpServer
        self.mcpTool = mcpTool
        self.networkDestination = networkDestination
        self.networkPort = networkPort
        self.destinationClass = destinationClass
        self.isNewPublicEndpoint = isNewPublicEndpoint
        self.eventID = eventID
        self.timestamp = timestamp
        self.homeDirectory = homeDirectory
    }

    public static func from(
        envelope: HookEnvelope,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> SecurityEvaluationContext {
        let resolvedToolName = envelope.toolName ?? ""
        let operation: RuleOperation
        switch envelope.category {
        case .file:
            let lower = resolvedToolName.lowercased()
            if lower.contains("delete") || lower.contains("remove") || lower.contains("rm") {
                operation = .delete
            } else if lower.contains("edit") || lower.contains("write") || lower.contains("patch") || lower.contains("create") || lower.contains("replace") {
                operation = .write
            } else {
                operation = .read
            }
        case .shell:
            operation = .execute
        case .web, .browser:
            operation = .network
        case .mcp:
            operation = .mcp
        case .subagent, .other:
            operation = .process
        }

        var paths: [String] = []
        for op in envelope.fileOperations ?? [] where !op.path.isEmpty {
            if !paths.contains(op.path) {
                paths.append(op.path)
            }
        }
        if paths.isEmpty && envelope.category == .file {
            if let argPath = envelope.argumentsSummary, !argPath.isEmpty {
                paths.append(argPath)
            } else if !envelope.summary.isEmpty && (envelope.summary.hasPrefix("/") || envelope.summary.hasPrefix("~/") || envelope.summary.contains(".")) {
                paths.append(envelope.summary)
            }
        }

        let rawCommand: String? = envelope.category == .shell
            ? (envelope.formattedCommand?.rawRedactedCommand ?? (envelope.argumentsSummary ?? envelope.summary))
            : nil

        return SecurityEvaluationContext(
            agent: envelope.agent,
            sessionID: envelope.sessionID,
            hookEvent: envelope.hookEvent,
            operation: operation,
            toolName: resolvedToolName,
            workspacePath: envelope.workingDirectory,
            targetPaths: paths,
            rawCommand: rawCommand,
            formattedCommand: envelope.formattedCommand,
            mcpServer: envelope.category == .mcp ? resolvedToolName.split(separator: ":").first.map(String.init) : nil,
            mcpTool: resolvedToolName,
            networkDestination: envelope.reportedHostname ?? (envelope.category == .web ? envelope.summary : nil),
            eventID: envelope.id,
            timestamp: envelope.receivedAt,
            homeDirectory: homeDirectory
        )
    }
}

public enum RulePrecedenceTier: Int, Codable, Sendable {
    case monitoringPausedOrEmergency = 1
    case protectedResourceOrTampering = 2
    case scopedException = 3
    case explicitRuleAction = 4
    case workspaceTrustRelaxation = 5
    case allowByDefault = 6
}

public struct ScopedExceptionMatch: Equatable, Sendable {
    public let exceptionID: String
    public let sessionID: String?
    public let operation: RuleOperation?
    public let resourcePath: String
    public let ruleID: String?
    public let oneTimeUse: Bool

    public init(
        exceptionID: String,
        sessionID: String? = nil,
        operation: RuleOperation? = nil,
        resourcePath: String,
        ruleID: String? = nil,
        oneTimeUse: Bool = false
    ) {
        self.exceptionID = exceptionID
        self.sessionID = sessionID
        self.operation = operation
        self.resourcePath = resourcePath
        self.ruleID = ruleID
        self.oneTimeUse = oneTimeUse
    }
}

public struct SecurityEvaluationResult: Equatable, Sendable {
    public let responseAction: HarnessResponseAction
    public let matchedRule: GuardRule?
    public let matchedExceptionID: String?
    public let precedenceTier: RulePrecedenceTier
    public let severity: RuleSeverity?
    public let actionState: IncidentActionState
    public let outcome: IncidentOutcome
    public let evidenceQuality: EvidenceQuality
    public let reason: String
    public let resourceKey: String?
    public let operationLabel: String

    public var isDenied: Bool {
        if case .deny = responseAction { return true }
        return false
    }
}
