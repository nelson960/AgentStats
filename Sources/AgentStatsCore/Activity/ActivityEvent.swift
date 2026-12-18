import Foundation

public enum ActivityRecordKind: String, Codable, CaseIterable, Sendable {
    case toolCall = "tool_call"
    case processObservation = "process_observation"
    case socketObservation = "socket_observation"
    case securityIncident = "security_incident"
    case userControl = "user_control"

    public var displayName: String {
        switch self {
        case .toolCall: return "Tool call"
        case .processObservation: return "Process"
        case .socketObservation: return "Network"
        case .securityIncident: return "Security"
        case .userControl: return "Control"
        }
    }
}

public enum SecuritySeverity: Int, Codable, CaseIterable, Comparable, Sendable {
    case normal = 0
    case notice = 1
    case warning = 2
    case critical = 3

    public static func < (lhs: SecuritySeverity, rhs: SecuritySeverity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .normal: return "Normal"
        case .notice: return "Notice"
        case .warning: return "Warning"
        case .critical: return "Critical"
        }
    }
}

public enum ResourceKind: String, Codable, CaseIterable, Sendable {
    case file
    case executable
    case domain
    case endpoint
    case mcpTool = "mcp_tool"

    public var displayName: String {
        switch self {
        case .file: return "Files"
        case .executable: return "Executables"
        case .domain: return "Domains"
        case .endpoint: return "Endpoints"
        case .mcpTool: return "MCP Tools"
        }
    }
}

public struct ActivityResourceRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(resourceKind.rawValue)|\(operation.rawValue)|\(resourceKey)" }
    public let resourceKind: ResourceKind
    public let resourceKey: String
    public let operation: FileOperationKind
    public let isOutsideWorkspace: Bool
    public let destinationClass: DestinationClass?

    public init(
        resourceKind: ResourceKind,
        resourceKey: String,
        operation: FileOperationKind = .unknown,
        isOutsideWorkspace: Bool = false,
        destinationClass: DestinationClass? = nil
    ) {
        self.resourceKind = resourceKind
        self.resourceKey = resourceKey
        self.operation = operation
        self.isOutsideWorkspace = isOutsideWorkspace
        self.destinationClass = destinationClass
    }
}

public enum OperationVerificationState: String, Codable, Equatable, Sendable {
    case reportedOnly = "reported_only"
    case osObserved = "os_observed"
    case corroborated = "corroborated"
    case inferred = "inferred"

    public var displayName: String {
        switch self {
        case .reportedOnly: return "Agent reported"
        case .osObserved: return "OS observed"
        case .corroborated: return "Corroborated (Hook + OS)"
        case .inferred: return "Inferred"
        }
    }

    var rank: Int {
        switch self {
        case .corroborated: return 4
        case .osObserved: return 3
        case .reportedOnly: return 2
        case .inferred: return 1
        }
    }
}

public enum AttributionConfidence: String, Codable, Equatable, Sendable {
    case exactLineage = "exact_lineage"
    case seededTree = "seeded_tree"
    case anchoredByPID = "anchored_by_pid"
    case anchoredByWorkspace = "anchored_by_workspace"
    case singleActiveSession = "single_active_session"
    case bundleAmbiguous = "bundle_ambiguous"
    case ambiguousAgentPool = "ambiguous_agent_pool"

    public var displayName: String {
        switch self {
        case .exactLineage: return "Exact process lineage"
        case .seededTree: return "Seeded process tree"
        case .anchoredByPID: return "PID-anchored session"
        case .anchoredByWorkspace: return "Workspace-matched"
        case .singleActiveSession: return "Single active session"
        case .bundleAmbiguous: return "Shared app host"
        case .ambiguousAgentPool: return "Unattributed (multiple sessions)"
        }
    }
}

public struct ActivityHistoryItem: Codable, Equatable, Sendable, Identifiable {
    public let id: String
    public let idempotencyKey: String
    public let recordKind: ActivityRecordKind
    public let timestamp: Date
    public var completedAt: Date?
    public var duration: Double?
    public let agent: AgentKind
    public let sessionID: String
    public let turnID: String?
    public let invocationID: String?
    public let parentSessionID: String?
    public let surface: SessionSurface?
    public let workingDirectory: String?
    public let category: ToolCategory
    public let toolName: String
    public let title: String
    public internal(set) var summary: String
    public let model: ReportedModel?
    public let argumentsSummary: String?
    public var status: ToolStatus
    public let source: EventSource
    public let severity: SecuritySeverity
    public let isBlocked: Bool
    public let ruleID: String?
    public let incidentID: String?
    public internal(set) var fileOperations: [FileOperationRecord]
    public let executable: String?
    public let domain: String?
    public let endpoint: String?
    public let destinationClass: DestinationClass?
    public let mcpTool: String?
    public let exitCode: Int?
    public let errorMessage: String?
    public let processID: Int32?
    public var verificationState: OperationVerificationState?
    public var agentConfidence: AttributionConfidence?
    public var sessionConfidence: AttributionConfidence?
    public var parentToolCallID: String?
    public var supportingObservationCount: Int
    public var observedByteCount: UInt64?

    public init(
        id: String,
        idempotencyKey: String,
        recordKind: ActivityRecordKind,
        timestamp: Date,
        completedAt: Date? = nil,
        duration: Double? = nil,
        agent: AgentKind,
        sessionID: String,
        turnID: String? = nil,
        invocationID: String? = nil,
        parentSessionID: String? = nil,
        surface: SessionSurface? = nil,
        workingDirectory: String? = nil,
        category: ToolCategory,
        toolName: String,
        title: String,
        summary: String,
        model: ReportedModel? = nil,
        argumentsSummary: String? = nil,
        status: ToolStatus,
        source: EventSource,
        severity: SecuritySeverity = .normal,
        isBlocked: Bool = false,
        ruleID: String? = nil,
        incidentID: String? = nil,
        fileOperations: [FileOperationRecord] = [],
        executable: String? = nil,
        domain: String? = nil,
        endpoint: String? = nil,
        destinationClass: DestinationClass? = nil,
        mcpTool: String? = nil,
        exitCode: Int? = nil,
        errorMessage: String? = nil,
        processID: Int32? = nil,
        verificationState: OperationVerificationState? = nil,
        agentConfidence: AttributionConfidence? = nil,
        sessionConfidence: AttributionConfidence? = nil,
        parentToolCallID: String? = nil,
        supportingObservationCount: Int = 0,
        observedByteCount: UInt64? = nil
    ) {
        self.id = id
        self.idempotencyKey = idempotencyKey
        self.recordKind = recordKind
        self.timestamp = timestamp
        self.completedAt = completedAt
        self.duration = duration
        self.agent = agent
        self.sessionID = sessionID
        self.turnID = turnID
        self.invocationID = invocationID
        self.parentSessionID = parentSessionID
        self.surface = surface
        self.workingDirectory = workingDirectory
        self.category = category
        self.toolName = toolName
        self.title = title
        self.summary = summary
        self.model = model
        self.argumentsSummary = argumentsSummary
        self.status = status
        self.source = source
        self.severity = severity
        self.isBlocked = isBlocked
        self.ruleID = ruleID
        self.incidentID = incidentID
        self.fileOperations = fileOperations
        self.executable = executable
        self.domain = domain
        self.endpoint = endpoint
        self.destinationClass = destinationClass
        self.mcpTool = mcpTool
        self.exitCode = exitCode
        self.errorMessage = errorMessage
        self.processID = processID
        self.verificationState = verificationState
        self.agentConfidence = agentConfidence
        self.sessionConfidence = sessionConfidence
        self.parentToolCallID = parentToolCallID
        self.supportingObservationCount = supportingObservationCount
        self.observedByteCount = observedByteCount
    }

    public var resources: [ActivityResourceRecord] {
        var list: [ActivityResourceRecord] = []
        for fileOp in fileOperations {
            list.append(
                ActivityResourceRecord(
                    resourceKind: .file,
                    resourceKey: fileOp.path,
                    operation: fileOp.operation,
                    isOutsideWorkspace: fileOp.isOutsideWorkspace
                )
            )
        }
        if let executable, !executable.isEmpty {
            list.append(ActivityResourceRecord(resourceKind: .executable, resourceKey: executable, operation: .execute))
        }
        if let domain, !domain.isEmpty {
            list.append(ActivityResourceRecord(resourceKind: .domain, resourceKey: domain, operation: .read))
        }
        if let endpoint, !endpoint.isEmpty {
            list.append(
                ActivityResourceRecord(
                    resourceKind: .endpoint,
                    resourceKey: endpoint,
                    operation: .execute,
                    destinationClass: destinationClass
                )
            )
        }
        if let mcpTool, !mcpTool.isEmpty {
            list.append(ActivityResourceRecord(resourceKind: .mcpTool, resourceKey: mcpTool, operation: .execute))
        }
        return list
    }

    public var filePathsSearchText: String {
        fileOperations.map(\.path).joined(separator: " ")
    }

    public static func fromToolEvent(
        _ event: ToolEvent,
        isBlocked: Bool? = nil,
        severity: SecuritySeverity = .normal,
        ruleID: String? = nil,
        incidentID: String? = nil
    ) -> ActivityHistoryItem {
        let stableKey: String = {
            if let callID = event.toolCallID, !callID.isEmpty {
                return toolKey(agent: event.agent, sessionID: event.sessionID, callID: callID)
            }
            if event.agent == .codex, event.toolName == "model_invocation", let turnID = event.turnID, !turnID.isEmpty {
                return "turn|\(event.agent.rawValue)|\(event.sessionID)|\(turnID)"
            }
            return "tool|\(event.id.uuidString)"
        }()

        let exec = event.formattedCommand?.executable
        let lowerTool = event.toolName.lowercased()
        let mcp = (event.category == .mcp || lowerTool.hasPrefix("mcp__") || lowerTool == "call_mcp_tool")
            ? event.summary
            : nil
        let resolvedBlocked = isBlocked ?? event.securityBlocked
        let resolvedRuleID = ruleID ?? event.securityRuleID
        let resolvedIncidentID = incidentID ?? event.securityIncidentID

        return ActivityHistoryItem(
            id: event.id.uuidString,
            idempotencyKey: stableKey,
            recordKind: .toolCall,
            timestamp: event.timestamp,
            completedAt: event.completedAt,
            duration: event.duration,
            agent: event.agent,
            sessionID: event.sessionID,
            turnID: event.turnID,
            invocationID: event.invocationID,
            parentSessionID: event.parentSessionID,
            surface: event.surface,
            workingDirectory: event.workingDirectory,
            category: event.category,
            toolName: event.toolName,
            title: event.displayTitle,
            summary: event.summary,
            model: event.model,
            argumentsSummary: event.argumentsSummary,
            status: event.status,
            source: event.source,
            severity: resolvedBlocked && severity == .normal ? .critical : severity,
            isBlocked: resolvedBlocked,
            ruleID: resolvedRuleID,
            incidentID: resolvedIncidentID,
            fileOperations: event.fileOperations ?? [],
            executable: exec,
            domain: event.reportedHostname,
            mcpTool: mcp,
            exitCode: event.exitCode,
            errorMessage: event.errorMessage,
            processID: event.processID,
            verificationState: event.verificationState ?? (event.source == .processObservation ? .osObserved : .reportedOnly),
            agentConfidence: event.agentConfidence,
            sessionConfidence: event.sessionConfidence,
            supportingObservationCount: event.supportingObservationCount
        )
    }

    public static func toolKey(agent: AgentKind, sessionID: String, callID: String) -> String {
        "tool|\(agent.rawValue)|\(sessionID)|\(callID)"
    }

    public var resolvedToolCallID: String? {
        let prefix = "tool|\(agent.rawValue)|\(sessionID)|"
        guard idempotencyKey.hasPrefix(prefix) else { return nil }
        let suffix = String(idempotencyKey.dropFirst(prefix.count))
        return suffix.isEmpty ? nil : suffix
    }
}

public struct JournalRecord: Codable, Equatable, Sendable {
    public let version: Int
    public let idempotencyKey: String
    public let timestamp: Date
    public let kind: ActivityRecordKind
    public let item: ActivityHistoryItem
    public let incident: SecurityIncident?

    public init(version: Int = 1, item: ActivityHistoryItem, incident: SecurityIncident? = nil) {
        self.version = version
        self.idempotencyKey = item.idempotencyKey
        self.timestamp = item.timestamp
        self.kind = item.recordKind
        self.item = item
        self.incident = incident
    }
}
