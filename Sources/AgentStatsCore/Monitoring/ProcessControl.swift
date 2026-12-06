import Foundation
import Darwin

public enum StopScope: String, Codable, Sendable {
    case singleWorker = "single_worker"
    case agentWorkers = "agent_workers"
    case emergencyStopAgent = "emergency_stop_agent"
    case emergencyStopAll = "emergency_stop_all"

    public var displayName: String {
        switch self {
        case .singleWorker: return "Stop worker process"
        case .agentWorkers: return "Stop worker processes"
        case .emergencyStopAgent: return "Emergency stop agent"
        case .emergencyStopAll: return "Emergency stop all agents"
        }
    }
}

public struct ProcessStopTarget: Identifiable, Equatable, Sendable {
    public var id: Int32 { pid }
    public let agent: AgentKind
    public let pid: Int32
    public let parentPID: Int32
    public let name: String
    public let executablePath: String?
    public let startTimeSeconds: UInt64
    public let startTimeMicroseconds: UInt64
    public let userID: UInt32
    public let isRoot: Bool
    public let isRuntimeHelper: Bool

    public init(
        agent: AgentKind,
        pid: Int32,
        parentPID: Int32,
        name: String,
        executablePath: String?,
        startTimeSeconds: UInt64,
        startTimeMicroseconds: UInt64,
        userID: UInt32,
        isRoot: Bool,
        isRuntimeHelper: Bool
    ) {
        self.agent = agent
        self.pid = pid
        self.parentPID = parentPID
        self.name = name
        self.executablePath = executablePath
        self.startTimeSeconds = startTimeSeconds
        self.startTimeMicroseconds = startTimeMicroseconds
        self.userID = userID
        self.isRoot = isRoot
        self.isRuntimeHelper = isRuntimeHelper
    }

    public init(agent: AgentKind, process: ObservedProcess, isRoot: Bool) {
        self.init(
            agent: agent,
            pid: process.pid,
            parentPID: process.parentPID,
            name: process.name,
            executablePath: process.executablePath,
            startTimeSeconds: process.startTimeSeconds,
            startTimeMicroseconds: process.startTimeMicroseconds,
            userID: process.userID,
            isRoot: isRoot,
            isRuntimeHelper: process.isRuntimeHelper
        )
    }
}

public struct ProcessStopExclusion: Identifiable, Equatable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let name: String
    public let reason: String
}

public struct ProcessStopPlan: Equatable, Identifiable, Sendable {
    public var id: String { "\(scope.rawValue)-\(agent?.rawValue ?? "all")-\(targets.map(\.pid))" }
    public let scope: StopScope
    public let agent: AgentKind?
    public let targets: [ProcessStopTarget]
    public let excluded: [ProcessStopExclusion]
    public let blockNewToolsFirst: Bool
}

public struct ProcessStopFailure: Identifiable, Equatable, Sendable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let name: String
    public let reason: String
}

public struct ProcessStopResult: Equatable, Sendable {
    public let scope: StopScope
    public let agent: AgentKind?
    public let emergencyPolicySaved: Bool
    public let terminatedPIDs: [Int32]
    public let stillRunning: [ProcessStopTarget]
    public let failedOrSkipped: [ProcessStopFailure]
    public let blockErrorMessage: String?
    public let blockCoverageMessage: String?

    public var isFullyStopped: Bool {
        stillRunning.isEmpty && failedOrSkipped.isEmpty && blockErrorMessage == nil && blockCoverageMessage == nil
    }
}

/// Verified Darwin process control service.
/// Never sends SIGSTOP, never signals system/own/IDE host processes or mismatched start-times,
/// blocks new tool requests before terminating on Emergency Stop, and verifies actual process exit.
public enum ProcessControl {
    public static func buildPlan(
        scope: StopScope,
        agent: AgentKind? = nil,
        snapshots: [AgentKind: AgentProcessSnapshot],
        singleProcess: ObservedProcess? = nil,
        ownPID: Int32 = ProcessInfo.processInfo.processIdentifier,
        currentUID: UInt32 = geteuid()
    ) -> ProcessStopPlan {
        var targets: [ProcessStopTarget] = []
        var excluded: [ProcessStopExclusion] = []

        func inspect(_ proc: ObservedProcess, ownerAgent: AgentKind, isRoot: Bool) {
            if let exclusionReason = safetyExclusionReason(
                pid: proc.pid,
                name: proc.name,
                executablePath: proc.executablePath,
                commandLine: proc.commandLine,
                userID: proc.userID,
                isRuntimeHelper: proc.isRuntimeHelper,
                scope: scope,
                ownPID: ownPID,
                currentUID: currentUID
            ) {
                excluded.append(ProcessStopExclusion(pid: proc.pid, name: proc.name, reason: exclusionReason))
                return
            }

            guard proc.startTimeSeconds > 0, let executable = proc.executablePath, !executable.isEmpty else {
                excluded.append(ProcessStopExclusion(pid: proc.pid, name: proc.name, reason: "Process identity is unavailable"))
                return
            }

            let target = ProcessStopTarget(agent: ownerAgent, process: proc, isRoot: isRoot)
            if !targets.contains(where: { $0.pid == target.pid }) {
                targets.append(target)
            }
        }

        switch scope {
        case .singleWorker:
            if let proc = singleProcess, let targetAgent = agent {
                guard let snapshot = snapshots[targetAgent],
                      let current = snapshot.childProcesses.first(where: { $0.pid == proc.pid }),
                      current.startTimeSeconds == proc.startTimeSeconds,
                      current.startTimeMicroseconds == proc.startTimeMicroseconds,
                      current.executablePath == proc.executablePath else {
                    excluded.append(ProcessStopExclusion(pid: proc.pid, name: proc.name, reason: "Process is no longer a verified agent worker"))
                    break
                }
                let descendants = collectDescendantProcesses(of: current.pid, in: snapshot.childProcesses)
                for child in descendants.reversed() {
                    inspect(child, ownerAgent: targetAgent, isRoot: false)
                }
                inspect(current, ownerAgent: targetAgent, isRoot: false)
            }

        case .agentWorkers:
            if let targetAgent = agent, let snap = snapshots[targetAgent] {
                for child in snap.childProcesses.reversed() {
                    inspect(child, ownerAgent: targetAgent, isRoot: false)
                }
                for root in snap.rootProcesses {
                    excluded.append(ProcessStopExclusion(pid: root.pid, name: root.name, reason: "Agent root session preserved when stopping workers"))
                }
            }

        case .emergencyStopAgent:
            if let targetAgent = agent, let snap = snapshots[targetAgent] {
                for child in snap.childProcesses.reversed() {
                    inspect(child, ownerAgent: targetAgent, isRoot: false)
                }
                for root in snap.rootProcesses {
                    inspect(root, ownerAgent: targetAgent, isRoot: true)
                }
            }

        case .emergencyStopAll:
            for (kind, snap) in snapshots.sorted(by: { $0.key.rawValue < $1.key.rawValue }) where kind != .other {
                for child in snap.childProcesses.reversed() {
                    inspect(child, ownerAgent: kind, isRoot: false)
                }
                for root in snap.rootProcesses {
                    inspect(root, ownerAgent: kind, isRoot: true)
                }
            }
        }

        return ProcessStopPlan(
            scope: scope,
            agent: agent,
            targets: targets,
            excluded: excluded,
            blockNewToolsFirst: scope == .emergencyStopAgent || scope == .emergencyStopAll
        )
    }

    /// Reads current `proc_bsdinfo` + `proc_pidpath` directly from Darwin to verify identity before signaling.
    public static func verifyTargetIdentity(
        _ target: ProcessStopTarget,
        ownPID: Int32 = ProcessInfo.processInfo.processIdentifier,
        currentUID: UInt32 = geteuid()
    ) -> Result<(startSec: UInt64, startUsec: UInt64, executablePath: String?), ProcessControlVerificationError> {
        guard target.pid > 1 else {
            return .failure(.protectedPID(reason: "Refusing system PID \(target.pid)"))
        }
        guard target.pid != ownPID else {
            return .failure(.protectedPID(reason: "Refusing self PID \(target.pid)"))
        }
        guard target.startTimeSeconds != 0, let expectedExec = target.executablePath, !expectedExec.isEmpty else {
            return .failure(.protectedPID(reason: "Process identity is unavailable"))
        }

        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(target.pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize else {
            return kill(target.pid, 0) != 0 && errno == ESRCH ? .failure(.alreadyExited)
                : .failure(.protectedPID(reason: "Cannot verify current process identity"))
        }

        if bsd.pbi_uid != currentUID || bsd.pbi_uid != target.userID {
            return .failure(.uidMismatch(expected: target.userID, actual: bsd.pbi_uid))
        }

        let liveStartSec = UInt64(bsd.pbi_start_tvsec)
        let liveStartUsec = UInt64(bsd.pbi_start_tvusec)
        if liveStartSec != target.startTimeSeconds || liveStartUsec != target.startTimeMicroseconds {
            return .failure(.startTimeMismatch)
        }

        let executable = readExecutablePath(pid: target.pid)
        guard let liveExec = executable, expectedExec == liveExec else {
            return .failure(.executableMismatch(expected: expectedExec, actual: executable ?? "unavailable"))
        }

        if let reason = safetyExclusionReason(
            pid: target.pid,
            name: target.name,
            executablePath: liveExec,
            commandLine: nil,
            userID: bsd.pbi_uid,
            isRuntimeHelper: target.isRuntimeHelper,
            scope: .emergencyStopAgent,
            ownPID: ownPID,
            currentUID: currentUID
        ) {
            return .failure(.protectedPID(reason: reason))
        }

        return .success((liveStartSec, liveStartUsec, liveExec))
    }

    /// Executes a pre-built stop plan:
    /// 1. For Emergency Stop, atomically persists `blockNewTools` FIRST via `GuardPolicyStore`.
    /// 2. Re-verifies every PID's start-time, UID, and executable path right before sending `SIGTERM`.
    /// 3. Polls until exit (`graceTimeoutSeconds`), optionally escalating to `SIGKILL` when `forceKill == true`.
    public static func executePlan(
        _ plan: ProcessStopPlan,
        forceKill: Bool = false,
        graceTimeoutSeconds: TimeInterval = 1.2,
        policyStore: GuardPolicyStore? = nil,
        livenessLease: AppLivenessLease? = nil,
        installer: IntegrationInstaller = IntegrationInstaller(),
        currentSnapshots: [AgentKind: AgentProcessSnapshot]? = nil
    ) -> ProcessStopResult {
        var policySaved = false
        var blockError: String?
        var blockCoverage: String?

        if plan.blockNewToolsFirst {
            if let policyStore, let livenessLease,
               livenessLease.lockFileURL == SecureStorage.appLiveLockURL(root: policyStore.rootDirectory) {
                do {
                    _ = try livenessLease.whileActive {
                        try policyStore.update { snapshot in
                            if plan.scope == .emergencyStopAll {
                                snapshot.blockNewTools = true
                            } else if let agent = plan.agent, !snapshot.blockedNewToolsAgents.contains(agent) {
                                snapshot.blockedNewToolsAgents.append(agent)
                            }
                        }
                    }
                    policySaved = true
                    let agents = plan.agent.map { [$0] } ?? HarnessDecisionEncoder.coverageMatrix.map(\.agent).filter { agent in
                        currentSnapshots?[agent]?.isRunning == true || plan.targets.contains { $0.agent == agent }
                            || installer.status(for: agent) != .notInstalled
                    }
                    let unavailable = agents.filter { agent in
                        !HarnessDecisionEncoder.supportsPreToolBlocking(for: agent)
                            || !installer.status(for: agent, requiresPreToolHook: true).isInstalled
                    }
                    if agents.isEmpty {
                        blockCoverage = "No supported pre-tool hooks could be verified."
                    } else if !unavailable.isEmpty {
                        blockCoverage = "Blocking unavailable or unverified for \(unavailable.map(\.displayName).joined(separator: ", "))."
                    }
                } catch {
                    blockError = error.localizedDescription
                }
            } else {
                blockError = "Agent Guard could not activate the emergency policy."
            }
        }

        var verifiedTargets: [ProcessStopTarget] = []
        var terminatedPIDs: [Int32] = []
        var failedOrSkipped: [ProcessStopFailure] = []

        guard blockError == nil else {
            return ProcessStopResult(scope: plan.scope, agent: plan.agent, emergencyPolicySaved: false,
                                     terminatedPIDs: [], stillRunning: plan.targets, failedOrSkipped: [],
                                     blockErrorMessage: blockError, blockCoverageMessage: nil)
        }

        let currentPlan: ProcessStopPlan? = currentSnapshots.map { snapshots in
            let worker = plan.scope == .singleWorker ? plan.targets.last.flatMap { target in
                snapshots[target.agent]?.childProcesses.first { $0.pid == target.pid && $0.startTimeSeconds == target.startTimeSeconds &&
                    $0.startTimeMicroseconds == target.startTimeMicroseconds && $0.executablePath == target.executablePath }
            } : nil
            return buildPlan(scope: plan.scope, agent: plan.agent, snapshots: snapshots, singleProcess: worker)
        }
        let currentByPID = currentPlan.map { Dictionary(uniqueKeysWithValues: $0.targets.map { ($0.pid, $0) }) }
        let approvedPIDs = Set(plan.targets.map(\.pid))
        for current in currentPlan?.targets ?? [] where !approvedPIDs.contains(current.pid) {
            failedOrSkipped.append(ProcessStopFailure(pid: current.pid, name: current.name, reason: "Process appeared after confirmation"))
        }

        for target in plan.targets {
            switch verifyTargetIdentity(target) {
            case .success:
                if let currentByPID, currentByPID[target.pid] != target {
                    failedOrSkipped.append(ProcessStopFailure(pid: target.pid, name: target.name, reason: "Agent process attribution changed after confirmation"))
                    continue
                }
                if kill(target.pid, SIGTERM) == 0 {
                    verifiedTargets.append(target)
                } else {
                    let err = errno
                    if err == ESRCH {
                        terminatedPIDs.append(target.pid)
                    } else {
                        failedOrSkipped.append(ProcessStopFailure(
                            pid: target.pid,
                            name: target.name,
                            reason: String(cString: strerror(err))
                        ))
                    }
                }
            case .failure(.alreadyExited):
                terminatedPIDs.append(target.pid)
            case .failure(let err):
                failedOrSkipped.append(ProcessStopFailure(
                    pid: target.pid,
                    name: target.name,
                    reason: err.localizedDescription
                ))
            }
        }

        // Verify graceful termination up to graceTimeoutSeconds
        var pending = verifiedTargets
        let deadline = DispatchTime.now() + max(0.1, graceTimeoutSeconds)
        while !pending.isEmpty && DispatchTime.now() < deadline {
            var remaining: [ProcessStopTarget] = []
            for target in pending {
                if isTargetStillAlive(target) {
                    remaining.append(target)
                } else {
                    terminatedPIDs.append(target.pid)
                }
            }
            pending = remaining
            if !pending.isEmpty {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }

        if forceKill && !pending.isEmpty {
            var afterKillPending: [ProcessStopTarget] = []
            for target in pending {
                switch verifyTargetIdentity(target) {
                case .success:
                    if kill(target.pid, SIGKILL) == 0 { afterKillPending.append(target) }
                    else if errno == ESRCH { terminatedPIDs.append(target.pid) }
                    else {
                        failedOrSkipped.append(ProcessStopFailure(pid: target.pid, name: target.name, reason: String(cString: strerror(errno))))
                        afterKillPending.append(target)
                    }
                case .failure(.alreadyExited), .failure(.startTimeMismatch):
                    terminatedPIDs.append(target.pid)
                case .failure(let error):
                    failedOrSkipped.append(ProcessStopFailure(pid: target.pid, name: target.name, reason: error.localizedDescription))
                    afterKillPending.append(target)
                }
            }
            let killDeadline = DispatchTime.now() + 0.4
            while !afterKillPending.isEmpty && DispatchTime.now() < killDeadline {
                var remaining: [ProcessStopTarget] = []
                for target in afterKillPending {
                    if isTargetStillAlive(target) {
                        remaining.append(target)
                    } else {
                        terminatedPIDs.append(target.pid)
                    }
                }
                afterKillPending = remaining
                if !afterKillPending.isEmpty {
                    Thread.sleep(forTimeInterval: 0.05)
                }
            }
            pending = afterKillPending
        }

        return ProcessStopResult(
            scope: plan.scope,
            agent: plan.agent,
            emergencyPolicySaved: policySaved,
            terminatedPIDs: Array(Set(terminatedPIDs)).sorted(),
            stillRunning: pending,
            failedOrSkipped: failedOrSkipped,
            blockErrorMessage: blockError,
            blockCoverageMessage: blockCoverage
        )
    }

    private static func isTargetStillAlive(_ target: ProcessStopTarget) -> Bool {
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(target.pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize else {
            return false
        }
        if target.startTimeSeconds > 0 &&
            (UInt64(bsd.pbi_start_tvsec) != target.startTimeSeconds || UInt64(bsd.pbi_start_tvusec) != target.startTimeMicroseconds)
        {
            return false
        }
        return true
    }

    private static func collectDescendantProcesses(of parentPID: Int32, in pool: [ObservedProcess]) -> [ObservedProcess] {
        var result: [ObservedProcess] = []
        var queue = [parentPID]
        let childrenByParent = Dictionary(grouping: pool, by: \.parentPID)
        var seen: Set<Int32> = [parentPID]
        while let current = queue.popLast() {
            for proc in childrenByParent[current] ?? [] where seen.insert(proc.pid).inserted {
                result.append(proc)
                queue.append(proc.pid)
            }
        }
        return result
    }

    private static func safetyExclusionReason(
        pid: Int32,
        name: String,
        executablePath: String?,
        commandLine: String?,
        userID: UInt32,
        isRuntimeHelper: Bool,
        scope: StopScope,
        ownPID: Int32,
        currentUID: UInt32
    ) -> String? {
        if pid <= 1 {
            return "System process protected"
        }
        if pid == ownPID {
            return "AgentStats process protected"
        }
        if userID != currentUID {
            return "Owned by another user"
        }

        let lowerName = name.lowercased()
        let lowerPath = (executablePath ?? "").lowercased()
        let lowerCmd = (commandLine ?? "").lowercased()

        let protectedBinaries: Set<String> = [
            "launchd", "windowserver", "loginwindow", "finder", "dock", "systemuiserver", "event-forwarder"
        ]
        let binaryName = URL(fileURLWithPath: lowerPath).lastPathComponent
        if protectedBinaries.contains(lowerName) || protectedBinaries.contains(binaryName) {
            return "Protected system or monitor executable"
        }

        // Exclude top-level IDE / terminal UI hosts so stopping an agent worker never crashes the user's editor
        if lowerPath.contains("antigravity.app/contents/macos/electron")
            || lowerPath.contains("visual studio code.app/contents/macos/electron")
            || lowerPath.contains("cursor.app/contents/macos/cursor")
            || lowerPath.contains("xcode.app/contents/macos/xcode")
            || lowerPath.contains("terminal.app/")
            || lowerPath.contains("iterm.app/")
        {
            return "IDE or terminal host window protected"
        }

        if isRuntimeHelper &&
            (lowerCmd.contains("mcp") || lowerCmd.contains("language-server") ||
             lowerPath.contains("language_server"))
        {
            return "Shared MCP / language-server daemon preserved"
        }

        return nil
    }

    private static func readExecutablePath(pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }
}

public enum ProcessControlVerificationError: LocalizedError, Equatable, Sendable {
    case alreadyExited
    case startTimeMismatch
    case uidMismatch(expected: UInt32, actual: UInt32)
    case executableMismatch(expected: String, actual: String)
    case protectedPID(reason: String)

    public var errorDescription: String? {
        switch self {
        case .alreadyExited:
            return "Process already exited before signaling"
        case .startTimeMismatch:
            return "Process start time changed (PID reused); signaling aborted"
        case .uidMismatch(let expected, let actual):
            return "Process UID mismatch (expected \(expected), got \(actual))"
        case .executableMismatch(let expected, let actual):
            return "Executable identity changed from \(URL(fileURLWithPath: expected).lastPathComponent) to \(URL(fileURLWithPath: actual).lastPathComponent)"
        case .protectedPID(let reason):
            return reason
        }
    }
}
