import Foundation

public struct ObservedProcess: Codable, Identifiable, Equatable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let parentPID: Int32
    public let name: String
    public let executablePath: String?
    public let commandLine: String?
    public let workingDirectory: String?
    public let cpuPercent: Double
    public let memoryBytes: UInt64
    public let depth: Int
    public let isRuntimeHelper: Bool

    public init(
        pid: Int32,
        parentPID: Int32,
        name: String,
        executablePath: String? = nil,
        commandLine: String? = nil,
        workingDirectory: String? = nil,
        cpuPercent: Double = 0,
        memoryBytes: UInt64 = 0,
        depth: Int = 0,
        isRuntimeHelper: Bool = false
    ) {
        self.pid = pid
        self.parentPID = parentPID
        self.name = name
        self.executablePath = executablePath
        self.commandLine = commandLine
        self.workingDirectory = workingDirectory
        self.cpuPercent = cpuPercent
        self.memoryBytes = memoryBytes
        self.depth = depth
        self.isRuntimeHelper = isRuntimeHelper
    }

    public var displayPath: String? {
        if let cwd = workingDirectory, !cwd.isEmpty, cwd != "/" {
            return SecretRedactor.shortenPath(cwd)
        }
        if let cmd = commandLine, !cmd.isEmpty {
            return cmd
        }
        if let exec = executablePath, !exec.isEmpty {
            return SecretRedactor.shortenPath(exec)
        }
        return nil
    }
}

public struct ObservedNetworkConnection: Codable, Identifiable, Equatable, Sendable {
    public var id: String { "\(pid)-\(remoteAddress):\(remotePort)-\(state)" }
    public let pid: Int32
    public let processName: String
    public let protocolName: String
    public let remoteAddress: String
    public let remotePort: UInt16
    public let state: String

    public init(
        pid: Int32,
        processName: String,
        protocolName: String,
        remoteAddress: String,
        remotePort: UInt16,
        state: String
    ) {
        self.pid = pid
        self.processName = processName
        self.protocolName = protocolName
        self.remoteAddress = remoteAddress
        self.remotePort = remotePort
        self.state = state
    }

    public var destination: String {
        "\(remoteAddress):\(remotePort)"
    }
}

public struct AgentProcessSnapshot: Equatable, Sendable {
    public let agent: AgentKind
    public let rootPIDs: [Int32]
    public let rootProcesses: [ObservedProcess]
    public let childProcesses: [ObservedProcess]
    public let networkConnections: [ObservedNetworkConnection]
    public let totalCPUPercent: Double
    public let totalMemoryBytes: UInt64
    public let isRunning: Bool

    public var workChildProcesses: [ObservedProcess] {
        childProcesses.filter { !$0.isRuntimeHelper }
    }

    public init(
        agent: AgentKind,
        rootPIDs: [Int32] = [],
        rootProcesses: [ObservedProcess] = [],
        childProcesses: [ObservedProcess] = [],
        networkConnections: [ObservedNetworkConnection] = [],
        totalCPUPercent: Double = 0,
        totalMemoryBytes: UInt64 = 0,
        isRunning: Bool = false
    ) {
        self.agent = agent
        self.rootPIDs = rootPIDs
        self.rootProcesses = rootProcesses
        self.childProcesses = childProcesses
        self.networkConnections = networkConnections
        self.totalCPUPercent = totalCPUPercent
        self.totalMemoryBytes = totalMemoryBytes
        self.isRunning = isRunning
    }
}

public enum AgentRuntimeStatus: String, Sendable {
    case executingTools = "executing_tools"
    case generating = "generating"
    case waitingForPermission = "waiting_for_permission"
    case backgroundActivity = "background_activity"
    case idle = "idle"
    case monitoringIncomplete = "monitoring_incomplete"
    case disconnected = "disconnected"

    public var displayName: String {
        switch self {
        case .executingTools: return "Executing tools"
        case .generating: return "Generating"
        case .waitingForPermission: return "Waiting for permission"
        case .backgroundActivity: return "Background activity"
        case .idle: return "Idle"
        case .monitoringIncomplete: return "Monitoring incomplete"
        case .disconnected: return "Disconnected"
        }
    }

    public var shortLabel: String {
        switch self {
        case .executingTools: return "Running"
        case .generating: return "Generating"
        case .waitingForPermission: return "Permission"
        case .backgroundActivity: return "Background"
        case .idle: return "Idle"
        case .monitoringIncomplete: return "Partial"
        case .disconnected: return "Disconnected"
        }
    }
}

public enum IntegrationHealthBadge: String, Equatable, Sendable {
    case hooksConnected = "Hooks connected"
    case partialCoverage = "Partial coverage"
    case ready = "Ready"
    case disconnected = "Disconnected"
}

public struct AgentHealthSummary: Identifiable, Equatable, Sendable {
    public var id: String { agent.rawValue }
    public let agent: AgentKind
    public let badge: IntegrationHealthBadge
    public let hookStatus: IntegrationInstallStatus
    public let isProcessRunning: Bool
    public let activeSessionCount: Int
    public let lastEventAt: Date?
    public let lastEventSource: EventSource?

    public init(
        agent: AgentKind,
        badge: IntegrationHealthBadge,
        hookStatus: IntegrationInstallStatus,
        isProcessRunning: Bool,
        activeSessionCount: Int,
        lastEventAt: Date?,
        lastEventSource: EventSource?
    ) {
        self.agent = agent
        self.badge = badge
        self.hookStatus = hookStatus
        self.isProcessRunning = isProcessRunning
        self.activeSessionCount = activeSessionCount
        self.lastEventAt = lastEventAt
        self.lastEventSource = lastEventSource
    }
}

public struct AgentCardState: Identifiable, Equatable, Sendable {
    public var id: String { agent.rawValue }
    public let agent: AgentKind
    public let status: AgentRuntimeStatus
    public let activeSessionCount: Int
    public let inFlightTools: [ToolEvent]
    public let generatingStartedAt: Date?
    public let generatingModel: String?
    public let waitingReason: String?
    public let waitingSince: Date?
    public let lastCompletedTool: ToolEvent?
    public let lastActivityAt: Date?
    public let processSnapshot: AgentProcessSnapshot?
    public let health: AgentHealthSummary?

    public init(
        agent: AgentKind,
        status: AgentRuntimeStatus,
        activeSessionCount: Int = 0,
        inFlightTools: [ToolEvent] = [],
        generatingStartedAt: Date? = nil,
        generatingModel: String? = nil,
        waitingReason: String? = nil,
        waitingSince: Date? = nil,
        lastCompletedTool: ToolEvent? = nil,
        lastActivityAt: Date? = nil,
        processSnapshot: AgentProcessSnapshot? = nil,
        health: AgentHealthSummary? = nil
    ) {
        self.agent = agent
        self.status = status
        self.activeSessionCount = activeSessionCount
        self.inFlightTools = inFlightTools
        self.generatingStartedAt = generatingStartedAt
        self.generatingModel = generatingModel
        self.waitingReason = waitingReason
        self.waitingSince = waitingSince
        self.lastCompletedTool = lastCompletedTool
        self.lastActivityAt = lastActivityAt
        self.processSnapshot = processSnapshot
        self.health = health
    }
}
