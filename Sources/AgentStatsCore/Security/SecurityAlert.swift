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

public enum SecurityEnforcementLayer: String, Codable, Equatable, Sendable {
    case harnessHook = "harness_hook"
    case observedPostExecution = "observed_post_execution"
    case osEndpointSecurity = "os_endpoint_security"
}

public enum PermissionGrantState: String, Codable, Equatable, Sendable {
    case none
    case grantedOneTime = "granted_one_time"
    case grantedSession = "granted_session"
    case revoked
    case expired

    public var displayName: String {
        switch self {
        case .none: return "None"
        case .grantedOneTime: return "One-time permission"
        case .grantedSession: return "Session permission"
        case .revoked: return "Revoked"
        case .expired: return "Expired"
        }
    }
}

public struct IncidentRetryRecord: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public let attemptedAt: Date
    public let actionState: IncidentActionState
    public let outcome: IncidentOutcome
    public let exceptionID: String?
    public let eventID: UUID?
    public let detail: String

    public init(
        id: String = UUID().uuidString,
        attemptedAt: Date = Date(),
        actionState: IncidentActionState,
        outcome: IncidentOutcome,
        exceptionID: String? = nil,
        eventID: UUID? = nil,
        detail: String
    ) {
        self.id = id
        self.attemptedAt = attemptedAt
        self.actionState = actionState
        self.outcome = outcome
        self.exceptionID = exceptionID
        self.eventID = eventID
        self.detail = detail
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
    public var originalOutcome: IncidentOutcome
    public var originalActionState: IncidentActionState
    public var latestOutcome: IncidentOutcome
    public var permissionState: PermissionGrantState
    public var retryTrail: [IncidentRetryRecord]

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
        evidenceEventIDs: [UUID] = [],
        originalOutcome: IncidentOutcome? = nil,
        originalActionState: IncidentActionState? = nil,
        latestOutcome: IncidentOutcome? = nil,
        permissionState: PermissionGrantState = .none,
        retryTrail: [IncidentRetryRecord] = []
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
        self.originalOutcome = originalOutcome ?? outcome
        self.originalActionState = originalActionState ?? actionState
        self.latestOutcome = latestOutcome ?? outcome
        self.permissionState = permissionState
        self.retryTrail = retryTrail
    }

    private enum CodingKeys: String, CodingKey {
        case incidentID, ruleID, policyVersion, agent, sessionID, severity, category
        case evidenceQuality, outcome, actionState, operationLabel, sourceLabel
        case title, summary, resourceKey, exceptionOperation, workspacePath
        case firstSeenAt, lastSeenAt, occurrenceCount, status, evidenceEventIDs
        case originalOutcome, originalActionState, latestOutcome, permissionState, retryTrail
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let outcome = try c.decode(IncidentOutcome.self, forKey: .outcome)
        let actionState = try c.decode(IncidentActionState.self, forKey: .actionState)
        self.init(
            incidentID: try c.decode(String.self, forKey: .incidentID),
            ruleID: try c.decode(String.self, forKey: .ruleID),
            policyVersion: try c.decode(Int.self, forKey: .policyVersion),
            agent: try c.decode(AgentKind.self, forKey: .agent),
            sessionID: try c.decodeIfPresent(String.self, forKey: .sessionID),
            severity: try c.decode(RuleSeverity.self, forKey: .severity),
            category: try c.decode(RuleCategory.self, forKey: .category),
            evidenceQuality: try c.decode(EvidenceQuality.self, forKey: .evidenceQuality),
            outcome: outcome,
            actionState: actionState,
            operationLabel: try c.decode(String.self, forKey: .operationLabel),
            sourceLabel: try c.decode(String.self, forKey: .sourceLabel),
            title: try c.decode(String.self, forKey: .title),
            summary: try c.decode(String.self, forKey: .summary),
            resourceKey: try c.decodeIfPresent(String.self, forKey: .resourceKey),
            exceptionOperation: try c.decodeIfPresent(RuleOperation.self, forKey: .exceptionOperation),
            workspacePath: try c.decodeIfPresent(String.self, forKey: .workspacePath),
            firstSeenAt: try c.decode(Date.self, forKey: .firstSeenAt),
            lastSeenAt: try c.decode(Date.self, forKey: .lastSeenAt),
            occurrenceCount: try c.decode(Int.self, forKey: .occurrenceCount),
            status: try c.decode(IncidentStatus.self, forKey: .status),
            evidenceEventIDs: try c.decodeIfPresent([UUID].self, forKey: .evidenceEventIDs) ?? [],
            originalOutcome: try c.decodeIfPresent(IncidentOutcome.self, forKey: .originalOutcome) ?? outcome,
            originalActionState: try c.decodeIfPresent(IncidentActionState.self, forKey: .originalActionState) ?? actionState,
            latestOutcome: try c.decodeIfPresent(IncidentOutcome.self, forKey: .latestOutcome) ?? outcome,
            permissionState: try c.decodeIfPresent(PermissionGrantState.self, forKey: .permissionState) ?? .none,
            retryTrail: try c.decodeIfPresent([IncidentRetryRecord].self, forKey: .retryTrail) ?? []
        )
    }

    public mutating func appendRetry(_ retry: IncidentRetryRecord, newPermissionState: PermissionGrantState? = nil) {
        retryTrail.append(retry)
        latestOutcome = retry.outcome
        lastSeenAt = max(lastSeenAt, retry.attemptedAt)
        if let newPermissionState {
            permissionState = newPermissionState
        }
    }

    public var canGrantException: Bool {
        !ruleID.hasPrefix("destination-block-") && actionState == .blockedByRule && exceptionOperation != nil &&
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
    public let actorExecutable: String?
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
        actorExecutable: String? = nil,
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
        self.actorExecutable = actorExecutable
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
        let lowerTool = resolvedToolName.lowercased()
        let isMCP = envelope.category == .mcp || lowerTool.hasPrefix("mcp__") || lowerTool == "call_mcp_tool"
        let operation = Self.ruleOperation(category: envelope.category, toolName: resolvedToolName)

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

        let rawCommand: String? = (envelope.category == .shell || envelope.formattedCommand != nil)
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
            mcpServer: isMCP ? Self.extractMCPServer(from: resolvedToolName) : nil,
            mcpTool: resolvedToolName,
            networkDestination: envelope.reportedHostname ?? (envelope.category == .web ? envelope.summary : nil),
            eventID: envelope.id,
            timestamp: envelope.receivedAt,
            homeDirectory: homeDirectory
        )
    }

    public static func ruleOperation(category: ToolCategory, toolName: String) -> RuleOperation {
        let lower = toolName.lowercased()
        if category == .mcp || lower.hasPrefix("mcp__") || lower == "call_mcp_tool" {
            return .mcp
        }
        switch category {
        case .file:
            if lower.contains("delete") || lower.contains("remove") || lower.contains("rm") {
                return .delete
            } else if lower.contains("edit") || lower.contains("write") || lower.contains("patch") || lower.contains("create") || lower.contains("replace") {
                return .write
            }
            return .read
        case .shell, .computerUse, .screenCapture, .media, .automation:
            return .execute
        case .clipboard:
            return (lower.contains("read") || lower.contains("get") || lower == "pbpaste") ? .read : .execute
        case .web, .browser, .remote:
            return .network
        case .mcp:
            return .mcp
        case .subagent, .systemSecurity, .other:
            return .process
        }
    }

    public static func extractMCPServer(from toolName: String) -> String? {
        if toolName.lowercased().hasPrefix("mcp__") {
            let parts = toolName.dropFirst(5).components(separatedBy: "__")
            if let server = parts.first, !server.isEmpty { return server }
        }
        return toolName.split(separator: ":").first.map(String.init)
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
    public let enforcementLayer: SecurityEnforcementLayer
    public let reason: String
    public let resourceKey: String?
    public let operationLabel: String

    public init(
        responseAction: HarnessResponseAction,
        matchedRule: GuardRule? = nil,
        matchedExceptionID: String? = nil,
        precedenceTier: RulePrecedenceTier,
        severity: RuleSeverity? = nil,
        actionState: IncidentActionState,
        outcome: IncidentOutcome,
        evidenceQuality: EvidenceQuality,
        enforcementLayer: SecurityEnforcementLayer = .harnessHook,
        reason: String,
        resourceKey: String? = nil,
        operationLabel: String
    ) {
        self.responseAction = responseAction
        self.matchedRule = matchedRule
        self.matchedExceptionID = matchedExceptionID
        self.precedenceTier = precedenceTier
        self.severity = severity
        self.actionState = actionState
        self.outcome = outcome
        self.evidenceQuality = evidenceQuality
        self.enforcementLayer = enforcementLayer
        self.reason = reason
        self.resourceKey = resourceKey
        self.operationLabel = operationLabel
    }

    public var isDenied: Bool {
        if case .deny = responseAction { return true }
        return false
    }
}
