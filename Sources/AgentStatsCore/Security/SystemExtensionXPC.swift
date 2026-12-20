import Foundation

/// Canonical identifiers, Mach service names, and authenticated XPC contracts
/// shared between AgentStats.app, AgentStatsEndpointSecurity, and AgentStatsNetworkFilter.
public enum SystemExtensionConstants {
    public static let teamID = "G3ZVF4UD2K"
    public static let hostBundleID = "com.agentstats.app"
    public static let esBundleID = "com.agentstats.app.endpoint-security"
    public static let esMachServiceName = "G3ZVF4UD2K.com.agentstats.app.es"
    public static let neBundleID = "com.agentstats.app.network-filter"
    public static let neMachServiceName: String = {
        let bundle: Bundle? = Bundle.main.bundleIdentifier == neBundleID ? Bundle.main : Bundle(url: Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/SystemExtensions/\(neBundleID).systemextension"))
        let settings = bundle?.infoDictionary?["NetworkExtension"] as? [String: Any]
        return settings?["NEMachServiceName"] as? String ?? "\(teamID).\(hostBundleID).ne"
    }()

    public static func codeSigningRequirement(bundleIdentifier: String) -> String {
        "anchor apple generic and identifier \"\(bundleIdentifier)\" and certificate leaf[subject.OU] = \(teamID)"
    }
}

public enum ESClientHealthState: String, Codable, Equatable, Sendable {
    case active
    case missingFullDiskAccess = "missing_full_disk_access"
    case missingEntitlement = "missing_entitlement"
    case failed
}

public enum OSObservationStream: String, Sendable { case es, ne }

public struct OSObservationCursor: Equatable, Sendable {
    public let instanceID: UUID
    public let sequence: UInt64

    public init(instanceID: UUID, sequence: UInt64) {
        self.instanceID = instanceID
        self.sequence = sequence
    }
}

public struct ESProcessObservation: Codable, Equatable, Sendable, Identifiable {
    public var id: String { seq > 0 ? "\(seq)-\(pid)-\(eventKind)" : "\(timestampMs)-\(pid)-\(eventKind)" }
    public let seq: UInt64
    public let timestampMs: Int64
    public let eventKind: String
    public let pid: Int32
    public let pidVersion: Int32
    public let parentPID: Int32
    public let parentPIDVersion: Int32
    public let rootPID: Int32
    public let rootPIDVersion: Int32
    public let agent: String?
    public let executablePath: String
    public let commandLine: String?
    public let workingDirectory: String?
    public let signingID: String?
    public let startedAtMs: Int64?
    public let exitCode: Int32?

    public init(
        seq: UInt64 = 0,
        timestampMs: Int64,
        eventKind: String,
        pid: Int32,
        pidVersion: Int32,
        parentPID: Int32,
        parentPIDVersion: Int32 = 0,
        rootPID: Int32 = 0,
        rootPIDVersion: Int32 = 0,
        agent: String? = nil,
        executablePath: String,
        commandLine: String? = nil,
        workingDirectory: String? = nil,
        signingID: String?,
        startedAtMs: Int64? = nil,
        exitCode: Int32? = nil
    ) {
        self.seq = seq
        self.timestampMs = timestampMs
        self.eventKind = eventKind
        self.pid = pid
        self.pidVersion = pidVersion
        self.parentPID = parentPID
        self.parentPIDVersion = parentPIDVersion
        self.rootPID = rootPID
        self.rootPIDVersion = rootPIDVersion
        self.agent = agent
        self.executablePath = executablePath
        self.commandLine = commandLine
        self.workingDirectory = workingDirectory
        self.signingID = signingID
        self.startedAtMs = startedAtMs
        self.exitCode = exitCode
    }
}

public struct ESFileObservation: Codable, Equatable, Sendable, Identifiable {
    public var id: String { seq > 0 ? "file-\(seq)-\(pid)" : "file-\(timestampMs)-\(pid)-\(operation)-\(path)" }
    public let seq: UInt64
    public let timestampMs: Int64
    public let operation: String
    public let path: String
    public let destinationPath: String?
    public let pid: Int32
    public let pidVersion: Int32
    public let rootPID: Int32
    public let agent: String?
    public let signingID: String?
    public let isSensitivePath: Bool
    public let detail: String?

    public init(
        seq: UInt64 = 0,
        timestampMs: Int64,
        operation: String,
        path: String,
        destinationPath: String? = nil,
        pid: Int32,
        pidVersion: Int32 = 0,
        rootPID: Int32 = 0,
        agent: String? = nil,
        signingID: String? = nil,
        isSensitivePath: Bool = false,
        detail: String? = nil
    ) {
        self.seq = seq
        self.timestampMs = timestampMs
        self.operation = operation
        self.path = path
        self.destinationPath = destinationPath
        self.pid = pid
        self.pidVersion = pidVersion
        self.rootPID = rootPID
        self.agent = agent
        self.signingID = signingID
        self.isSensitivePath = isSensitivePath
        self.detail = detail
    }
}

public struct ESSystemSecurityObservation: Codable, Equatable, Sendable, Identifiable {
    public var id: String { seq > 0 ? "sec-\(seq)-\(pid)" : "sec-\(timestampMs)-\(pid)-\(kind)" }
    public let seq: UInt64
    public let timestampMs: Int64
    public let kind: String
    public let pid: Int32
    public let pidVersion: Int32
    public let targetPID: Int32?
    public let agent: String?
    public let actorPath: String
    public let targetPathOrService: String?
    public let detail: String?
    public let signingID: String?
    public let authorizationRuleID: String?
    public let authorizationOperation: RuleOperation?
    public let authorizationPolicyVersion: Int?
    public let authorizationEventID: UUID?

    public init(
        seq: UInt64 = 0,
        timestampMs: Int64,
        kind: String,
        pid: Int32,
        pidVersion: Int32 = 0,
        targetPID: Int32? = nil,
        agent: String? = nil,
        actorPath: String,
        targetPathOrService: String? = nil,
        detail: String? = nil,
        signingID: String? = nil,
        authorizationRuleID: String? = nil,
        authorizationOperation: RuleOperation? = nil,
        authorizationPolicyVersion: Int? = nil,
        authorizationEventID: UUID? = nil
    ) {
        self.seq = seq
        self.timestampMs = timestampMs
        self.kind = kind
        self.pid = pid
        self.pidVersion = pidVersion
        self.targetPID = targetPID
        self.agent = agent
        self.actorPath = actorPath
        self.targetPathOrService = targetPathOrService
        self.detail = detail
        self.signingID = signingID
        self.authorizationRuleID = authorizationRuleID
        self.authorizationOperation = authorizationOperation
        self.authorizationPolicyVersion = authorizationPolicyVersion
        self.authorizationEventID = authorizationEventID
    }
}

public struct ESTrackedProcessSeed: Codable, Equatable, Sendable {
    public let pid: Int32
    public let startTimeSeconds: UInt64
    public let startTimeMicroseconds: UInt64
    public let agent: String

    public init(
        pid: Int32,
        startTimeSeconds: UInt64,
        startTimeMicroseconds: UInt64,
        agent: String
    ) {
        self.pid = pid
        self.startTimeSeconds = startTimeSeconds
        self.startTimeMicroseconds = startTimeMicroseconds
        self.agent = agent
    }
}

public struct ESObservationSeedBundle: Codable, Equatable, Sendable {
    public let seeds: [ESTrackedProcessSeed]
    public let userHomeDirectory: String?
    public let sensitivePatterns: [String]

    public init(
        seeds: [ESTrackedProcessSeed],
        userHomeDirectory: String? = nil,
        sensitivePatterns: [String] = []
    ) {
        self.seeds = seeds
        self.userHomeDirectory = userHomeDirectory
        self.sensitivePatterns = sensitivePatterns
    }
}

public struct ESExtensionStatusSnapshot: Codable, Equatable, Sendable {
    public let state: ESClientHealthState
    public let statusDetail: String
    public let extensionPID: Int32
    public let totalEventsReceived: UInt64
    public let forkCount: UInt64
    public let execCount: UInt64
    public let exitCount: UInt64
    public let fileEventsObserved: UInt64
    public let securityEventsObserved: UInt64
    public let shortLivedProcessesObserved: UInt64
    public let trackedProcessCount: Int
    public let sequenceDropCount: UInt64
    public let authenticatedXPCConnections: UInt64
    public let residentBytes: UInt64
    public let physicalFootprintBytes: UInt64
    public let recentProcesses: [ESProcessObservation]
    public let supportsProtectedPolicy: Bool?
    public let authorizationActive: Bool?
    public let processAuthorizationActive: Bool?
    public let instanceID: UUID?

    public init(
        state: ESClientHealthState,
        statusDetail: String,
        extensionPID: Int32,
        totalEventsReceived: UInt64 = 0,
        forkCount: UInt64 = 0,
        execCount: UInt64 = 0,
        exitCount: UInt64 = 0,
        fileEventsObserved: UInt64 = 0,
        securityEventsObserved: UInt64 = 0,
        shortLivedProcessesObserved: UInt64 = 0,
        trackedProcessCount: Int = 0,
        sequenceDropCount: UInt64 = 0,
        authenticatedXPCConnections: UInt64 = 0,
        residentBytes: UInt64 = 0,
        physicalFootprintBytes: UInt64 = 0,
        recentProcesses: [ESProcessObservation] = [],
        supportsProtectedPolicy: Bool? = nil,
        authorizationActive: Bool? = nil,
        processAuthorizationActive: Bool? = nil,
        instanceID: UUID? = nil
    ) {
        self.state = state
        self.statusDetail = statusDetail
        self.extensionPID = extensionPID
        self.totalEventsReceived = totalEventsReceived
        self.forkCount = forkCount
        self.execCount = execCount
        self.exitCount = exitCount
        self.fileEventsObserved = fileEventsObserved
        self.securityEventsObserved = securityEventsObserved
        self.shortLivedProcessesObserved = shortLivedProcessesObserved
        self.trackedProcessCount = trackedProcessCount
        self.sequenceDropCount = sequenceDropCount
        self.authenticatedXPCConnections = authenticatedXPCConnections
        self.residentBytes = residentBytes
        self.physicalFootprintBytes = physicalFootprintBytes
        self.recentProcesses = recentProcesses
        self.supportsProtectedPolicy = supportsProtectedPolicy
        self.authorizationActive = authorizationActive
        self.processAuthorizationActive = processAuthorizationActive
        self.instanceID = instanceID
    }
}

public struct ESObservationBatch: Codable, Equatable, Sendable {
    public let snapshot: ESExtensionStatusSnapshot
    public let nextSeq: UInt64
    public let droppedBeforeSeq: UInt64?
    public let processEvents: [ESProcessObservation]
    public let fileEvents: [ESFileObservation]
    public let securityEvents: [ESSystemSecurityObservation]

    public init(
        snapshot: ESExtensionStatusSnapshot,
        nextSeq: UInt64,
        droppedBeforeSeq: UInt64? = nil,
        processEvents: [ESProcessObservation] = [],
        fileEvents: [ESFileObservation] = [],
        securityEvents: [ESSystemSecurityObservation] = []
    ) {
        self.snapshot = snapshot
        self.nextSeq = nextSeq
        self.droppedBeforeSeq = droppedBeforeSeq
        self.processEvents = processEvents
        self.fileEvents = fileEvents
        self.securityEvents = securityEvents
    }
}

public enum NEFilterHealthState: String, Codable, Equatable, Sendable {
    case active
    case stopped
    case failed
}

public struct OSObservationCoverage: Equatable, Sendable {
    public let endpointSecurityActive: Bool
    public let networkFilterActive: Bool

    public init(esEnabled: Bool, esState: ESClientHealthState?, esConnectionHealthy: Bool,
                neEnabled: Bool, filterEnabled: Bool, neState: NEFilterHealthState?, neConnectionHealthy: Bool) {
        endpointSecurityActive = esEnabled && esConnectionHealthy && esState == .active
        networkFilterActive = neEnabled && filterEnabled && neConnectionHealthy && neState == .active
    }

    public var fullyActive: Bool { endpointSecurityActive && networkFilterActive }
}

public enum OSObservationStatus: String, Hashable, Sendable {
    case off = "Off"
    case checking = "Checking…"
    case awaitingApproval = "Approval needed"
    case accessRequired = "Access required"
    case active = "Active"
    case restartRequired = "Restart needed"
    case unavailable = "Unavailable"

    // Persist only verified activity; an explicit disable clears the expectation.
    public func previouslyActive(after previous: Bool) -> Bool {
        switch self {
        case .active: return true
        case .off: return false
        default: return previous
        }
    }

    public func isInterruption(previouslyActive: Bool) -> Bool {
        previouslyActive && (self == .accessRequired || self == .unavailable || self == .restartRequired)
    }
}

public struct NEFlowObservation: Codable, Equatable, Sendable, Identifiable {
    public var id: String {
        seq > 0
            ? "flow-\(seq)-\(sourcePID)"
            : "\(timestampMs)-\(sourcePID)-\(remoteEndpoint ?? remoteHostname ?? "unknown")"
    }
    public let seq: UInt64
    public let timestampMs: Int64
    public let sourcePID: Int32
    public let sourcePIDVersion: Int32
    public let appPID: Int32
    public let appPIDVersion: Int32
    public let agent: String?
    public let remoteHostname: String?
    public let remoteEndpoint: String?
    public let socketProtocol: Int32
    public let direction: String
    public let bytesInbound: UInt64?
    public let bytesOutbound: UInt64?
    public let durationMs: Int64?
    public let authorizationRuleID: String?
    public let authorizationPolicyVersion: Int?
    public let authorizationEventID: UUID?

    public var totalBytes: UInt64? {
        guard let bytesInbound, let bytesOutbound else {
            return bytesInbound ?? bytesOutbound
        }
        return bytesInbound &+ bytesOutbound
    }

    public init(
        seq: UInt64 = 0,
        timestampMs: Int64,
        sourcePID: Int32,
        sourcePIDVersion: Int32,
        appPID: Int32,
        appPIDVersion: Int32 = 0,
        agent: String? = nil,
        remoteHostname: String?,
        remoteEndpoint: String?,
        socketProtocol: Int32,
        direction: String,
        bytesInbound: UInt64? = nil,
        bytesOutbound: UInt64? = nil,
        durationMs: Int64? = nil,
        authorizationRuleID: String? = nil,
        authorizationPolicyVersion: Int? = nil,
        authorizationEventID: UUID? = nil
    ) {
        self.seq = seq
        self.timestampMs = timestampMs
        self.sourcePID = sourcePID
        self.sourcePIDVersion = sourcePIDVersion
        self.appPID = appPID
        self.appPIDVersion = appPIDVersion
        self.agent = agent
        self.remoteHostname = remoteHostname
        self.remoteEndpoint = remoteEndpoint
        self.socketProtocol = socketProtocol
        self.direction = direction
        self.bytesInbound = bytesInbound
        self.bytesOutbound = bytesOutbound
        self.durationMs = durationMs
        self.authorizationRuleID = authorizationRuleID
        self.authorizationPolicyVersion = authorizationPolicyVersion
        self.authorizationEventID = authorizationEventID
    }
}

/// The OS-managed filter configuration carries the protected policy for each local user.
public enum NENetworkPolicyConfiguration {
    public static let key = "AgentStatsGuardPolicies"

    public static func decode(_ data: Data) throws -> GuardPolicySnapshot {
        guard data.count <= 1_048_576 else { throw CocoaError(.fileReadCorruptFile) }
        guard let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              ["schemaVersion", "policyVersion", "mode", "isProtectionPaused", "rules", "trustedDestinations"].allSatisfy({ fields[$0] != nil && !(fields[$0] is NSNull) }) else { throw CocoaError(.fileReadCorruptFile) }
        let policy = try JSONDecoder().decode(GuardPolicySnapshot.self, from: data)
        guard policy.policyVersion > 0, policy.policyVersion < Int.max,
              (1...GuardPolicySnapshot.currentSchemaVersion).contains(policy.schemaVersion),
              Set(policy.rules.map(\.id)).count == policy.rules.count else { throw CocoaError(.fileReadCorruptFile) }
        return policy
    }

    public static func needsDestinationMetadata(policy: GuardPolicySnapshot, address: String?, hostname: String?, port: Int?) -> Bool {
        guard policy.globalProtectionActive else { return false }
        return policy.trustedDestinations.contains { rule in
            guard rule.isEnabled, rule.action == .block,
                  port == nil || rule.port == nil || rule.port == port else { return false }
            if address == nil { return true }
            return (hostname?.isEmpty ?? true) && SocketClassifier.classifyIP(rule.destination) == .unknown
        }
    }

    public static func blockedDestination(policy: GuardPolicySnapshot, address: String, hostname: String?, port: Int?) -> TrustedDestinationRule? {
        guard policy.globalProtectionActive else { return nil }
        return policy.trustedDestinations.first { $0.action == .block && $0.matches(address: address, hostname: hostname, port: port) }
    }
}

public struct NETrackedAgentSeed: Codable, Equatable, Sendable {
    public let pid: Int32
    public let pidVersion: Int32
    public let startTimeSeconds: UInt64
    public let startTimeMicroseconds: UInt64
    public let agent: String

    public init(
        pid: Int32,
        pidVersion: Int32 = 0,
        startTimeSeconds: UInt64 = 0,
        startTimeMicroseconds: UInt64 = 0,
        agent: String
    ) {
        self.pid = pid
        self.pidVersion = pidVersion
        self.startTimeSeconds = startTimeSeconds
        self.startTimeMicroseconds = startTimeMicroseconds
        self.agent = agent
    }
}

public struct NEExtensionStatusSnapshot: Codable, Equatable, Sendable {
    public let state: NEFilterHealthState
    public let statusDetail: String
    public let extensionPID: Int32
    public let totalFlowsObserved: UInt64
    public let flowsWithHostname: UInt64
    public let flowsWithoutHostname: UInt64
    public let authenticatedXPCConnections: UInt64
    public let residentBytes: UInt64
    public let physicalFootprintBytes: UInt64
    public let recentFlows: [NEFlowObservation]
    public let policyVersion: Int?
    public let destinationBlockingActive: Bool?
    public let instanceID: UUID?

    public init(
        state: NEFilterHealthState,
        statusDetail: String,
        extensionPID: Int32,
        totalFlowsObserved: UInt64 = 0,
        flowsWithHostname: UInt64 = 0,
        flowsWithoutHostname: UInt64 = 0,
        authenticatedXPCConnections: UInt64 = 0,
        residentBytes: UInt64 = 0,
        physicalFootprintBytes: UInt64 = 0,
        recentFlows: [NEFlowObservation] = [],
        policyVersion: Int? = nil,
        destinationBlockingActive: Bool? = nil,
        instanceID: UUID? = nil
    ) {
        self.state = state
        self.statusDetail = statusDetail
        self.extensionPID = extensionPID
        self.totalFlowsObserved = totalFlowsObserved
        self.flowsWithHostname = flowsWithHostname
        self.flowsWithoutHostname = flowsWithoutHostname
        self.authenticatedXPCConnections = authenticatedXPCConnections
        self.residentBytes = residentBytes
        self.physicalFootprintBytes = physicalFootprintBytes
        self.recentFlows = recentFlows
        self.policyVersion = policyVersion
        self.destinationBlockingActive = destinationBlockingActive
        self.instanceID = instanceID
    }
}

public struct NEFlowBatch: Codable, Equatable, Sendable {
    public let snapshot: NEExtensionStatusSnapshot
    public let nextSeq: UInt64
    public let droppedBeforeSeq: UInt64?
    public let flows: [NEFlowObservation]

    public init(
        snapshot: NEExtensionStatusSnapshot,
        nextSeq: UInt64,
        droppedBeforeSeq: UInt64? = nil,
        flows: [NEFlowObservation] = []
    ) {
        self.snapshot = snapshot
        self.nextSeq = nextSeq
        self.droppedBeforeSeq = droppedBeforeSeq
        self.flows = flows
    }
}

public struct ESProtectedPolicyUpdate: Codable, Sendable {
    public let expectedVersion: Int?
    public let policy: GuardPolicySnapshot

    public init(expectedVersion: Int?, policy: GuardPolicySnapshot) {
        self.expectedVersion = expectedVersion
        self.policy = policy
    }
}

@objc public protocol AgentStatsESXPCProtocol {
    func fetchStatus(reply: @escaping (Data?, NSError?) -> Void)
    func recheckClient(reply: @escaping (Data?, NSError?) -> Void)
    func fetchObservations(sinceSeq: UInt64, seedsData: Data?, reply: @escaping (Data?, NSError?) -> Void)
    @objc optional func fetchProtectedPolicy(reply: @escaping (Data?, NSError?) -> Void)
    @objc optional func commitProtectedPolicy(_ update: Data, reply: @escaping (Data?, NSError?) -> Void)
}

@objc public protocol AgentStatsNEXPCProtocol {
    func fetchStatus(reply: @escaping (Data?, NSError?) -> Void)
    func fetchFlows(sinceSeq: UInt64, seedsData: Data?, reply: @escaping (Data?, NSError?) -> Void)
}

public enum XPCConnectionHelper {
    public static func configureIncomingHostConnection(_ connection: NSXPCConnection) {
        connection.setCodeSigningRequirement(
            SystemExtensionConstants.codeSigningRequirement(bundleIdentifier: SystemExtensionConstants.hostBundleID)
        )
    }

    public static func configureOutgoingExtensionConnection(
        _ connection: NSXPCConnection,
        extensionBundleID: String
    ) {
        connection.setCodeSigningRequirement(
            SystemExtensionConstants.codeSigningRequirement(bundleIdentifier: extensionBundleID)
        )
    }

    public static func currentProcessMemoryBytes() -> (resident: UInt64, footprint: UInt64) {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return (0, 0) }
        return (UInt64(info.resident_size), UInt64(info.phys_footprint))
    }

    /// Obtains a live kernel audit token; callers can reject PID reuse rather than trusting a stale PID.
    public static func liveAuditToken(forPID pid: Int32) -> audit_token_t? {
        var taskPort: mach_port_t = 0
        guard pid > 0, task_name_for_pid(mach_task_self_, pid, &taskPort) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, taskPort) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(taskPort, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard result == KERN_SUCCESS, audit_token_to_pid(token) == pid else { return nil }
        return token
    }

    public static func auditTokenIDs(from tokenData: Data?) -> (pid: Int32, pidVersion: Int32) {
        guard let token = auditToken(from: tokenData) else { return (0, 0) }
        return (audit_token_to_pid(token), audit_token_to_pidversion(token))
    }

    public static func auditToken(from tokenData: Data?) -> audit_token_t? {
        guard let tokenData, tokenData.count == MemoryLayout<audit_token_t>.size else { return nil }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { dst in
            tokenData.copyBytes(to: dst)
        }
        return token
    }
}
