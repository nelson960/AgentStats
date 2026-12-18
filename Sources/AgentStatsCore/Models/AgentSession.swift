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
    public let startTimeSeconds: UInt64
    public let startTimeMicroseconds: UInt64
    public let userID: UInt32
    public let diskReadBytes: UInt64
    public let diskWrittenBytes: UInt64
    public let diskReadBytesPerSec: Double?
    public let diskWriteBytesPerSec: Double?
    public let rssBytes: UInt64
    public let isCPUSampled: Bool
    public let isMemoryAvailable: Bool
    public let isDiskIOAvailable: Bool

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
        isRuntimeHelper: Bool = false,
        startTimeSeconds: UInt64 = 0,
        startTimeMicroseconds: UInt64 = 0,
        userID: UInt32 = 0,
        diskReadBytes: UInt64 = 0,
        diskWrittenBytes: UInt64 = 0,
        diskReadBytesPerSec: Double? = nil,
        diskWriteBytesPerSec: Double? = nil,
        rssBytes: UInt64 = 0,
        isCPUSampled: Bool = true,
        isMemoryAvailable: Bool = true,
        isDiskIOAvailable: Bool = true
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
        self.startTimeSeconds = startTimeSeconds
        self.startTimeMicroseconds = startTimeMicroseconds
        self.userID = userID
        self.diskReadBytes = diskReadBytes
        self.diskWrittenBytes = diskWrittenBytes
        self.diskReadBytesPerSec = diskReadBytesPerSec
        self.diskWriteBytesPerSec = diskWriteBytesPerSec
        self.rssBytes = rssBytes
        self.isCPUSampled = isCPUSampled
        self.isMemoryAvailable = isMemoryAvailable
        self.isDiskIOAvailable = isDiskIOAvailable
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
    public var id: String { observationKey ?? "\(pid)-\(protocolName)-\(remoteAddress):\(remotePort)" }
    public let observationKey: String?
    public let pid: Int32
    public let processName: String
    public let executablePath: String?
    public let protocolName: String
    public let remoteAddress: String
    public let remotePort: UInt16
    public let state: String
    public let destinationClass: DestinationClass
    public let direction: ConnectionDirection
    public let firstObservedAt: Date
    public let lastObservedAt: Date
    public let isActive: Bool
    public let hostname: String?
    public let bytesCount: UInt64?

    /// Descriptor presence is distinct from a live TCP connection or listener.
    public var isConnectionActive: Bool {
        guard isActive else { return false }
        if protocolName == "TCP" {
            return ["LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED"].contains(state)
        }
        return true
    }

    public init(
        pid: Int32,
        processName: String,
        executablePath: String? = nil,
        protocolName: String,
        remoteAddress: String,
        remotePort: UInt16,
        state: String,
        destinationClass: DestinationClass? = nil,
        direction: ConnectionDirection? = nil,
        firstObservedAt: Date = Date(),
        lastObservedAt: Date = Date(),
        isActive: Bool = true,
        hostname: String? = nil,
        observationKey: String? = nil,
        bytesCount: UInt64? = nil
    ) {
        self.observationKey = observationKey
        self.pid = pid
        self.processName = processName
        self.executablePath = executablePath
        self.protocolName = protocolName
        self.remoteAddress = remoteAddress
        self.remotePort = remotePort
        self.state = state
        self.destinationClass = destinationClass ?? SocketClassifier.classifyIP(remoteAddress)
        if let direction {
            self.direction = direction
        } else if state == "LISTEN" {
            self.direction = .inboundListening
        } else if remotePort > 0 {
            self.direction = .outbound
        } else {
            self.direction = .unknown
        }
        self.firstObservedAt = firstObservedAt
        self.lastObservedAt = lastObservedAt
        self.isActive = isActive
        self.hostname = hostname
        self.bytesCount = bytesCount
    }

    public var destination: String {
        remoteAddress.contains(":") ? "[\(remoteAddress)]:\(remotePort)" : "\(remoteAddress):\(remotePort)"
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
    public let totalDiskReadBytes: UInt64
    public let totalDiskWrittenBytes: UInt64
    public let diskReadBytesPerSec: Double
    public let diskWriteBytesPerSec: Double
    public let isCPUSampled: Bool
    public let isMemoryAvailable: Bool
    public let isDiskIOAvailable: Bool
    public let isNetworkSampled: Bool
    public let isRunning: Bool

    public var workChildProcesses: [ObservedProcess] {
        childProcesses.filter { !$0.isRuntimeHelper }
    }

    /// Non-helper worker children excluding bare idle interactive shells (`-zsh`, `-bash`).
    public var activeWorkerProcesses: [ObservedProcess] {
        workChildProcesses.filter { proc in
            let lowerName = proc.name.lowercased()
            let strippedName = lowerName.hasPrefix("-") ? String(lowerName.dropFirst()) : lowerName
            let isShell = ["zsh", "bash", "sh", "fish"].contains(strippedName)
            guard isShell else { return true }
            let cmd = (proc.commandLine ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return cmd.contains(" -c ") || (proc.isCPUSampled && proc.cpuPercent >= 1.0)
        }
    }

    /// Distinct top-level active worker command trees (collapses `zsh -c swift -> swift` to 1 execution).
    public var activeWorkerRootCount: Int {
        let workers = activeWorkerProcesses
        let workerPIDs = Set(workers.map(\.pid))
        return workers.filter { !workerPIDs.contains($0.parentPID) }.count
    }

    public var allObservedProcesses: [ObservedProcess] {
        rootProcesses + childProcesses
    }

    private var hasNonDesktopCLIWorkload: Bool {
        let nonHelperRoots = rootProcesses.filter { proc in
            let lowerPath = (proc.executablePath ?? "").lowercased()
            let lowerName = proc.name.lowercased()
            let isGUIHost = proc.isRuntimeHelper
                || lowerPath.contains("/antigravity.app/")
                || lowerPath.contains("/chatgpt.app/")
                || lowerName == "antigravity"
                || lowerName == "chatgpt"
                || lowerName == "electron"
            return !isGUIHost
        }
        let rootCPU = nonHelperRoots.reduce(0.0) { $0 + ($1.isCPUSampled ? $1.cpuPercent : 0) }
        let rootReadRate = nonHelperRoots.reduce(0.0) { $0 + ($1.diskReadBytesPerSec ?? 0) }
        let rootWriteRate = nonHelperRoots.reduce(0.0) { $0 + ($1.diskWriteBytesPerSec ?? 0) }
        return rootCPU >= 2.0 || rootReadRate >= 10_240 || rootWriteRate >= 10_240
    }

    /// True when non-helper active worker subprocesses are running OR a headless CLI agent binary is actively computing.
    public var hasActiveWorkload: Bool {
        !activeWorkerProcesses.isEmpty || hasNonDesktopCLIWorkload
    }

    public init(
        agent: AgentKind,
        rootPIDs: [Int32] = [],
        rootProcesses: [ObservedProcess] = [],
        childProcesses: [ObservedProcess] = [],
        networkConnections: [ObservedNetworkConnection] = [],
        totalCPUPercent: Double = 0,
        totalMemoryBytes: UInt64 = 0,
        totalDiskReadBytes: UInt64 = 0,
        totalDiskWrittenBytes: UInt64 = 0,
        diskReadBytesPerSec: Double = 0,
        diskWriteBytesPerSec: Double = 0,
        isCPUSampled: Bool = true,
        isMemoryAvailable: Bool = true,
        isDiskIOAvailable: Bool = true,
        isNetworkSampled: Bool = true,
        isRunning: Bool = false
    ) {
        self.agent = agent
        self.rootPIDs = rootPIDs
        self.rootProcesses = rootProcesses
        self.childProcesses = childProcesses
        self.networkConnections = networkConnections
        self.totalCPUPercent = totalCPUPercent
        self.totalMemoryBytes = totalMemoryBytes
        self.totalDiskReadBytes = totalDiskReadBytes
        self.totalDiskWrittenBytes = totalDiskWrittenBytes
        self.diskReadBytesPerSec = diskReadBytesPerSec
        self.diskWriteBytesPerSec = diskWriteBytesPerSec
        self.isCPUSampled = isCPUSampled
        self.isMemoryAvailable = isMemoryAvailable
        self.isDiskIOAvailable = isDiskIOAvailable
        self.isNetworkSampled = isNetworkSampled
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
    case hooksConnected = "Hook event received"
    case hooksInstalled = "Hooks installed"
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
    public let lastHookEventAt: Date?
    public let sessionLogAvailable: Bool

    public init(
        agent: AgentKind,
        badge: IntegrationHealthBadge,
        hookStatus: IntegrationInstallStatus,
        isProcessRunning: Bool,
        activeSessionCount: Int,
        lastEventAt: Date?,
        lastEventSource: EventSource?,
        lastHookEventAt: Date? = nil,
        sessionLogAvailable: Bool = false
    ) {
        self.agent = agent
        self.badge = badge
        self.hookStatus = hookStatus
        self.isProcessRunning = isProcessRunning
        self.activeSessionCount = activeSessionCount
        self.lastEventAt = lastEventAt
        self.lastEventSource = lastEventSource
        self.lastHookEventAt = lastHookEventAt
        self.sessionLogAvailable = sessionLogAvailable
    }
}

public struct AgentCardState: Identifiable, Equatable, Sendable {
    public var id: String { agent.rawValue }
    public let agent: AgentKind
    public let status: AgentRuntimeStatus
    public let activeSessionCount: Int
    public let inFlightTools: [ToolEvent]
    public let pendingTurnCount: Int
    public let generatingStartedAt: Date?
    public let activeModels: [SessionModelActivity]
    public let latestModel: SessionModelActivity?
    public let waitingReason: String?
    public let waitingSince: Date?
    public let lastCompletedTool: ToolEvent?
    public let lastActivityAt: Date?
    public let processSnapshot: AgentProcessSnapshot?
    public let health: AgentHealthSummary?

    /// Count reported work first, then fall back to observed workers when its source is unknown.
    public var activeInFlightCount: Int {
        let reportedCount = inFlightTools.count + pendingTurnCount
        if reportedCount > 0 { return reportedCount }
        guard status == .backgroundActivity, let processSnapshot else { return 0 }
        return max(1, processSnapshot.activeWorkerRootCount)
    }

    public init(
        agent: AgentKind,
        status: AgentRuntimeStatus,
        activeSessionCount: Int = 0,
        inFlightTools: [ToolEvent] = [],
        pendingTurnCount: Int = 0,
        generatingStartedAt: Date? = nil,
        activeModels: [SessionModelActivity] = [],
        latestModel: SessionModelActivity? = nil,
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
        self.pendingTurnCount = pendingTurnCount
        self.generatingStartedAt = generatingStartedAt
        self.activeModels = activeModels
        self.latestModel = latestModel
        self.waitingReason = waitingReason
        self.waitingSince = waitingSince
        self.lastCompletedTool = lastCompletedTool
        self.lastActivityAt = lastActivityAt
        self.processSnapshot = processSnapshot
        self.health = health
    }
}
