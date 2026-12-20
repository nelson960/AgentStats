import Foundation
import Darwin

public struct RawProcessRecord: Equatable, Sendable {
    public let pid: Int32
    public let parentPID: Int32
    public let name: String
    public let executablePath: String?
    public let commandLine: String?
    public let workingDirectory: String?
    public let cpuTimeNanoseconds: UInt64
    public let residentBytes: UInt64
    public let startTimeSeconds: UInt64
    public let startTimeMicroseconds: UInt64
    public let userID: UInt32
    public let diskReadBytes: UInt64
    public let diskWrittenBytes: UInt64
    public let rssBytes: UInt64
    public let isMemoryAvailable: Bool
    public let isDiskIOAvailable: Bool

    public init(
        pid: Int32,
        parentPID: Int32,
        name: String,
        executablePath: String? = nil,
        commandLine: String? = nil,
        workingDirectory: String? = nil,
        cpuTimeNanoseconds: UInt64 = 0,
        residentBytes: UInt64 = 0,
        startTimeSeconds: UInt64 = 0,
        startTimeMicroseconds: UInt64 = 0,
        userID: UInt32 = 0,
        diskReadBytes: UInt64 = 0,
        diskWrittenBytes: UInt64 = 0,
        rssBytes: UInt64 = 0,
        isMemoryAvailable: Bool = true,
        isDiskIOAvailable: Bool = true
    ) {
        self.pid = pid
        self.parentPID = parentPID
        self.name = name
        self.executablePath = executablePath
        self.commandLine = commandLine
        self.workingDirectory = workingDirectory
        self.cpuTimeNanoseconds = cpuTimeNanoseconds
        self.residentBytes = residentBytes
        self.startTimeSeconds = startTimeSeconds
        self.startTimeMicroseconds = startTimeMicroseconds
        self.userID = userID
        self.diskReadBytes = diskReadBytes
        self.diskWrittenBytes = diskWrittenBytes
        self.rssBytes = rssBytes
        self.isMemoryAvailable = isMemoryAvailable
        self.isDiskIOAvailable = isDiskIOAvailable
    }
}

/// Lightweight macOS process & child-process monitor backed by Darwin `libproc` (`proc_pid_rusage` V4 + `sysctl`).
/// Never counts OS-observed subprocesses as harness tool calls.
public final class ProcessMonitor: @unchecked Sendable {
    public struct PIDMetricSample: Equatable, Sendable {
        public let cpuNanoseconds: UInt64
        public let diskReadBytes: UInt64
        public let diskWrittenBytes: UInt64
        public let startTimeSeconds: UInt64
        public let startTimeMicroseconds: UInt64
        public let timestamp: Date

        public init(
            cpuNanoseconds: UInt64,
            diskReadBytes: UInt64 = 0,
            diskWrittenBytes: UInt64 = 0,
            startTimeSeconds: UInt64 = 0,
            startTimeMicroseconds: UInt64 = 0,
            timestamp: Date
        ) {
            self.cpuNanoseconds = cpuNanoseconds
            self.diskReadBytes = diskReadBytes
            self.diskWrittenBytes = diskWrittenBytes
            self.startTimeSeconds = startTimeSeconds
            self.startTimeMicroseconds = startTimeMicroseconds
            self.timestamp = timestamp
        }
    }

    private static let machTimebaseScale: Double = {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        guard info.denom != 0 else { return 1.0 }
        return Double(info.numer) / Double(info.denom)
    }()

    private var previousSamples: [Int32: PIDMetricSample] = [:]
    private var processMetadataCache: [Int32: (startSec: UInt64, startUsec: UInt64, execPath: String?, cmdLine: String?)] = [:]
    private var measuredCommandCache: [Int32: (startSec: UInt64, startUsec: UInt64, cmdLine: String?)] = [:]
    private let socketTracker = SocketTracker()
    private let lock = NSLock()
    private let ownPID = ProcessInfo.processInfo.processIdentifier

    public init() {}

    public func sampleAgents(
        networkAgents: Set<AgentKind> = [],
        classifier: ((RawProcessRecord) -> AgentKind?) = ProcessMonitor.classifyAgent
    ) -> [AgentKind: AgentProcessSnapshot] {
        let now = Date()
        let raw = collectRawProcesses()
        let metricTimestamp = Date(timeIntervalSinceReferenceDate: ProcessInfo.processInfo.systemUptime)
        let baseSnapshots = lock.withLock {
            let (snapshots, nextSamples) = Self.buildSnapshots(
                from: raw,
                previousSamples: previousSamples,
                now: metricTimestamp,
                ownPID: ownPID,
                classifier: classifier,
                measuredBy: measureProcess
            )
            previousSamples = nextSamples
            let livePIDs = Set(raw.map(\.pid))
            measuredCommandCache = measuredCommandCache.filter { livePIDs.contains($0.key) }
            return snapshots
        }

        var sampledSocketsByAgent: [AgentKind: [ObservedNetworkConnection]] = [:]
        for (agent, snap) in baseSnapshots where snap.isRunning && networkAgents.contains(agent) {
            sampledSocketsByAgent[agent] = collectNetworkConnections(for: snap.allObservedProcesses, now: now)
        }

        for agent in networkAgents where sampledSocketsByAgent[agent] == nil {
            sampledSocketsByAgent[agent] = []
        }
        let trackedSockets = socketTracker.mergeSample(sampledSocketsByAgent, now: now)

        var enriched = baseSnapshots
        for (agent, snap) in baseSnapshots where snap.isRunning {
            let networkSampled = networkAgents.contains(agent)
            enriched[agent] = AgentProcessSnapshot(
                agent: snap.agent,
                rootPIDs: snap.rootPIDs,
                rootProcesses: snap.rootProcesses,
                childProcesses: snap.childProcesses,
                networkConnections: networkSampled ? (trackedSockets[agent] ?? []) : [],
                totalCPUPercent: snap.totalCPUPercent,
                totalMemoryBytes: snap.totalMemoryBytes,
                totalDiskReadBytes: snap.totalDiskReadBytes,
                totalDiskWrittenBytes: snap.totalDiskWrittenBytes,
                diskReadBytesPerSec: snap.diskReadBytesPerSec,
                diskWriteBytesPerSec: snap.diskWriteBytesPerSec,
                isCPUSampled: snap.isCPUSampled,
                isMemoryAvailable: snap.isMemoryAvailable,
                isDiskIOAvailable: snap.isDiskIOAvailable,
                isNetworkSampled: networkSampled,
                isRunning: snap.isRunning
            )
        }
        return enriched
    }

    /// Merges Network Extension flow observations into existing sampled snapshots, preserving
    /// resolved `remoteHostname`s on active sockets and surfacing short-lived connections.
    public func mergeNEFlows(
        _ flowsByAgent: [AgentKind: [NEFlowObservation]],
        into snapshots: [AgentKind: AgentProcessSnapshot],
        now: Date = Date()
    ) -> [AgentKind: AgentProcessSnapshot] {
        guard !flowsByAgent.isEmpty else { return snapshots }
        let merged = socketTracker.mergeNetworkFlows(flowsByAgent, existingSnapshots: snapshots, now: now)
        guard !merged.isEmpty else { return snapshots }

        var output = snapshots
        for (agent, connections) in merged {
            if let snap = output[agent] {
                output[agent] = AgentProcessSnapshot(
                    agent: snap.agent,
                    rootPIDs: snap.rootPIDs,
                    rootProcesses: snap.rootProcesses,
                    childProcesses: snap.childProcesses,
                    networkConnections: connections,
                    totalCPUPercent: snap.totalCPUPercent,
                    totalMemoryBytes: snap.totalMemoryBytes,
                    totalDiskReadBytes: snap.totalDiskReadBytes,
                    totalDiskWrittenBytes: snap.totalDiskWrittenBytes,
                    diskReadBytesPerSec: snap.diskReadBytesPerSec,
                    diskWriteBytesPerSec: snap.diskWriteBytesPerSec,
                    isCPUSampled: snap.isCPUSampled,
                    isMemoryAvailable: snap.isMemoryAvailable,
                    isDiskIOAvailable: snap.isDiskIOAvailable,
                    isNetworkSampled: true,
                    isRunning: snap.isRunning
                )
            }
        }
        return output
    }

    public static func buildSnapshots(
        from processes: [RawProcessRecord],
        previousSamples: [Int32: (cpuNs: UInt64, date: Date)] = [:],
        now: Date = Date(),
        ownPID: Int32 = -1
    ) -> ([AgentKind: AgentProcessSnapshot], [Int32: (cpuNs: UInt64, date: Date)]) {
        let mapped = previousSamples.mapValues {
            PIDMetricSample(cpuNanoseconds: $0.cpuNs, timestamp: $0.date)
        }
        let (snapshots, nextMapped) = buildSnapshotsWithRates(
            from: processes,
            previousSamples: mapped,
            now: now,
            ownPID: ownPID
        )
        let reverted = nextMapped.mapValues { ($0.cpuNanoseconds, $0.timestamp) }
        return (snapshots, reverted)
    }

    /// Pure deterministic builder calculating CPU %, physical memory footprint, Disk R/W totals & throughput rates.
    public static func buildSnapshotsWithRates(
        from processes: [RawProcessRecord],
        previousSamples: [Int32: PIDMetricSample] = [:],
        now: Date = Date(),
        ownPID: Int32 = -1,
        classifier: (RawProcessRecord) -> AgentKind? = ProcessMonitor.classifyAgent
    ) -> ([AgentKind: AgentProcessSnapshot], [Int32: PIDMetricSample]) {
        buildSnapshots(from: processes, previousSamples: previousSamples, now: now, ownPID: ownPID,
                       classifier: classifier, measuredBy: { $0 })
    }

    private static func buildSnapshots(
        from processes: [RawProcessRecord],
        previousSamples: [Int32: PIDMetricSample],
        now: Date,
        ownPID: Int32,
        classifier: (RawProcessRecord) -> AgentKind?,
        measuredBy: (RawProcessRecord) -> RawProcessRecord?
    ) -> ([AgentKind: AgentProcessSnapshot], [Int32: PIDMetricSample]) {
        let byPID = Dictionary(processes.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })
        var childrenByPPID: [Int32: [RawProcessRecord]] = [:]
        for proc in processes where proc.pid != proc.parentPID && proc.pid != ownPID {
            childrenByPPID[proc.parentPID, default: []].append(proc)
        }

        var classified: [Int32: AgentKind] = [:]
        for proc in processes where proc.pid != ownPID {
            classified[proc.pid] = classifier(proc)
        }

        var rootsByAgent: [AgentKind: [RawProcessRecord]] = [:]
        for proc in processes {
            guard let agent = classified[proc.pid] else { continue }
            var ancestorPID = proc.parentPID
            var ancestors: Set<Int32> = [proc.pid]
            var owner: AgentKind?
            while let ancestor = byPID[ancestorPID], ancestors.insert(ancestorPID).inserted {
                if let ancestorAgent = classified[ancestorPID] {
                    owner = ancestorAgent
                    break
                }
                ancestorPID = ancestor.parentPID
            }
            if owner != agent {
                rootsByAgent[agent, default: []].append(proc)
            }
        }
        let rootPIDs = Set(rootsByAgent.values.flatMap { $0.map(\.pid) })
        var result: [AgentKind: AgentProcessSnapshot] = [:]
        var nextSamples: [Int32: PIDMetricSample] = [:]

        for agent in [AgentKind.claudeCode, .codex, .antigravity] {
            let roots = (rootsByAgent[agent] ?? []).sorted { $0.pid < $1.pid }
            var stack = roots.reversed().map { (process: $0, depth: -1) }
            var visited: Set<Int32> = []
            var rootProcesses: [ObservedProcess] = []
            var childProcesses: [ObservedProcess] = []
            var readRate = 0.0
            var writeRate = 0.0

            while let (candidate, depth) = stack.popLast() {
                guard visited.insert(candidate.pid).inserted else { continue }
                let children = (childrenByPPID[candidate.pid] ?? []).filter { !rootPIDs.contains($0.pid) }
                stack.append(contentsOf: children.sorted { $0.pid > $1.pid }.map { ($0, depth + 1) })
                guard candidate.pid != ownPID,
                      candidate.executablePath.map({ URL(fileURLWithPath: $0).lastPathComponent }) != "event-forwarder",
                      let process = measuredBy(candidate) else { continue }
                let sample = PIDMetricSample(
                    cpuNanoseconds: process.cpuTimeNanoseconds,
                    diskReadBytes: process.diskReadBytes,
                    diskWrittenBytes: process.diskWrittenBytes,
                    startTimeSeconds: process.startTimeSeconds,
                    startTimeMicroseconds: process.startTimeMicroseconds,
                    timestamp: now
                )
                var cpu: Double?
                var processReadRate: Double?
                var processWriteRate: Double?
                if let previous = previousSamples[process.pid],
                   previous.startTimeSeconds == 0 || (
                       previous.startTimeSeconds == sample.startTimeSeconds &&
                       previous.startTimeMicroseconds == sample.startTimeMicroseconds
                   ) {
                    let elapsed = now.timeIntervalSince(previous.timestamp)
                    if elapsed > 0.05 {
                        if process.isMemoryAvailable && sample.cpuNanoseconds >= previous.cpuNanoseconds {
                            cpu = Double(sample.cpuNanoseconds - previous.cpuNanoseconds) / elapsed / 10_000_000
                        }
                        if process.isDiskIOAvailable && sample.diskReadBytes >= previous.diskReadBytes {
                            processReadRate = Double(sample.diskReadBytes - previous.diskReadBytes) / elapsed
                        }
                        if process.isDiskIOAvailable && sample.diskWrittenBytes >= previous.diskWrittenBytes {
                            processWriteRate = Double(sample.diskWrittenBytes - previous.diskWrittenBytes) / elapsed
                        }
                    }
                }
                readRate += processReadRate ?? 0
                writeRate += processWriteRate ?? 0
                if process.isMemoryAvailable || process.isDiskIOAvailable { nextSamples[process.pid] = sample }
                let observed = ObservedProcess(
                    pid: process.pid,
                    parentPID: process.parentPID,
                    name: process.name,
                    executablePath: process.executablePath,
                    commandLine: process.commandLine.map { SecretRedactor.truncate($0, maxLength: 140) },
                    workingDirectory: process.workingDirectory,
                    cpuPercent: cpu ?? 0,
                    memoryBytes: process.residentBytes,
                    depth: max(0, depth),
                    isRuntimeHelper: isRuntimeHelperProcess(name: process.name, executablePath: process.executablePath, commandLine: process.commandLine),
                    startTimeSeconds: process.startTimeSeconds,
                    startTimeMicroseconds: process.startTimeMicroseconds,
                    userID: process.userID,
                    diskReadBytes: process.diskReadBytes,
                    diskWrittenBytes: process.diskWrittenBytes,
                    diskReadBytesPerSec: processReadRate,
                    diskWriteBytesPerSec: processWriteRate,
                    rssBytes: process.rssBytes,
                    isCPUSampled: cpu != nil,
                    isMemoryAvailable: process.isMemoryAvailable,
                    isDiskIOAvailable: process.isDiskIOAvailable
                )
                if depth < 0 { rootProcesses.append(observed) }
                else { childProcesses.append(observed) }
            }

            let observed = rootProcesses + childProcesses
            result[agent] = AgentProcessSnapshot(
                agent: agent,
                rootPIDs: rootProcesses.map(\.pid),
                rootProcesses: rootProcesses,
                childProcesses: childProcesses,
                totalCPUPercent: observed.reduce(0) { $0 + $1.cpuPercent },
                totalMemoryBytes: observed.reduce(0) { $0 + $1.memoryBytes },
                totalDiskReadBytes: observed.reduce(0) { $0 + $1.diskReadBytes },
                totalDiskWrittenBytes: observed.reduce(0) { $0 + $1.diskWrittenBytes },
                diskReadBytesPerSec: readRate,
                diskWriteBytesPerSec: writeRate,
                isCPUSampled: observed.contains(where: \.isCPUSampled),
                isMemoryAvailable: observed.contains(where: \.isMemoryAvailable),
                isDiskIOAvailable: observed.contains(where: \.isDiskIOAvailable),
                isNetworkSampled: false,
                isRunning: !rootProcesses.isEmpty
            )
        }
        return (result, nextSamples)
    }

    public static func classifyAgent(_ proc: RawProcessRecord) -> AgentKind? {
        classifyAgent(name: proc.name, executablePath: proc.executablePath, commandLine: proc.commandLine)
    }

    public static func classifyAgent(name: String, executablePath: String?, commandLine: String?) -> AgentKind? {
        let nameLower = name.lowercased()
        let pathLower = (executablePath ?? "").lowercased()

        // Never match AgentStats itself, its hook forwarder, or web browsers
        if ["agentstats", "agentstatsendpointsecurity", "agentstatsnetworkfilter", "event-forwarder"].contains(nameLower) ||
            pathLower.contains("/agentstats.app/") {
            return nil
        }
        if pathLower.contains("/google chrome.app/") || pathLower.contains("/safari.app/") ||
            pathLower.contains("/firefox.app/") || pathLower.contains("/arc.app/") || pathLower.contains("/brave browser.app/") {
            return nil
        }

        let cmdLower = commandLine?.lowercased() ?? ""
        if nameLower == "claude" || pathLower.hasSuffix("/claude") || pathLower.contains("/claude.app/") || cmdLower.contains("@anthropic-ai/claude-code") {
            return .claudeCode
        }
        if nameLower == "codex" || pathLower.hasSuffix("/codex") || pathLower.contains("/codex.app/") ||
            pathLower.contains("/codexcli.app/") || pathLower.contains("/codex computer use.app/") ||
            nameLower.contains("codex-app") || nameLower.contains("codex (aperitif") ||
            nameLower == "codex-code-mode-host" || nameLower.hasPrefix("codex-") ||
            nameLower.contains("skycomputeruse") || nameLower == "bare-modifier-monitor" ||
            cmdLower.contains("@openai/codex") || cmdLower.contains("/cua_node/") ||
            (pathLower.contains("/chatgpt.app/") && (nameLower.contains("computer use") || cmdLower.contains("codex") || cmdLower.contains("artifact-sessions") || cmdLower.contains("cua_node"))) {
            return .codex
        }
        if nameLower == "antigravity" || pathLower.contains("/antigravity.app/") ||
            (nameLower.contains("language_server") && (pathLower.contains("antigravity") || cmdLower.contains("antigravity"))) {
            return .antigravity
        }
        return nil
    }

    /// An enrolled PID must still belong to the authenticated account and have the same birth and kernel identity.
    public static func verifiedObservationSeed(
        pid: Int32, userID: UInt32, startTimeSeconds: UInt64, startTimeMicroseconds: UInt64,
        expectedVersion: Int32 = 0
    ) -> (token: audit_token_t, info: proc_bsdinfo)? {
        guard userID != 0, pid > 1, startTimeSeconds > 0 else { return nil }
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        func readIdentity() -> proc_bsdinfo? {
            var info = proc_bsdinfo()
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
                  info.pbi_ruid == userID, info.pbi_start_tvsec == startTimeSeconds,
                  info.pbi_start_tvusec == startTimeMicroseconds else { return nil }
            return info
        }
        guard readIdentity() != nil,
              let token = XPCConnectionHelper.liveAuditToken(forPID: pid),
              audit_token_to_ruid(token) == userID,
              audit_token_to_pidversion(token) > 0,
              expectedVersion == 0 || audit_token_to_pidversion(token) == expectedVersion,
              let current = readIdentity() else { return nil }
        return (token, current)
    }

    /// Bounded live ancestry lookup for authorization when fork notifications have not arrived.
    /// Rechecks every observed parent and birth time before trusting an executable classification.
    public static func verifiedAgentLineage(startPID: Int32, userID: UInt32,
                                            expectedBirth: (seconds: UInt64, microseconds: UInt64)? = nil,
                                            expectedVersion: Int32? = nil, expectedParentPID: Int32? = nil,
                                            deadlineUptime: UInt64) -> AgentKind? {
        func identity(_ pid: Int32) -> proc_bsdinfo? {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
                  info.pbi_ruid == userID, info.pbi_start_tvsec > 0 else { return nil }
            return info
        }
        func same(_ lhs: proc_bsdinfo, _ rhs: proc_bsdinfo) -> Bool {
            lhs.pbi_pid == rhs.pbi_pid && lhs.pbi_ppid == rhs.pbi_ppid &&
            lhs.pbi_start_tvsec == rhs.pbi_start_tvsec && lhs.pbi_start_tvusec == rhs.pbi_start_tvusec &&
            lhs.pbi_ruid == rhs.pbi_ruid
        }
        guard startPID > 1, DispatchTime.now().uptimeNanoseconds < deadlineUptime,
              let initial = identity(startPID) else { return nil }
        if let expectedBirth {
            guard initial.pbi_start_tvsec == expectedBirth.seconds,
                  initial.pbi_start_tvusec == expectedBirth.microseconds else { return nil }
        } else {
            guard let expectedVersion, expectedVersion > 0,
                  let token = XPCConnectionHelper.liveAuditToken(forPID: startPID),
                  audit_token_to_pidversion(token) == expectedVersion,
                  audit_token_to_ruid(token) == userID else { return nil }
        }
        if let expectedParentPID, expectedParentPID > 0, initial.pbi_ppid != UInt32(expectedParentPID) { return nil }
        var ancestry: [(Int32, proc_bsdinfo)] = []
        var pid = startPID
        for _ in 0..<16 {
            guard pid > 1, DispatchTime.now().uptimeNanoseconds < deadlineUptime,
                  let current = identity(pid) else { return nil }
            if let previous = ancestry.last?.1 {
                // A recycled parent born after its child cannot establish this ancestry.
                guard current.pbi_start_tvsec < previous.pbi_start_tvsec ||
                    (current.pbi_start_tvsec == previous.pbi_start_tvsec && current.pbi_start_tvusec <= previous.pbi_start_tvusec) else { return nil }
            } else if !same(initial, current) { return nil }
            ancestry.append((pid, current))
            if let path = executablePath(forPID: pid),
               let agent = classifyAgent(name: URL(fileURLWithPath: path).lastPathComponent, executablePath: path, commandLine: nil) {
                for (observedPID, observed) in ancestry.reversed() {
                    guard DispatchTime.now().uptimeNanoseconds < deadlineUptime,
                          let verified = identity(observedPID), same(observed, verified) else { return nil }
                }
                return agent
            }
            let parent = Int32(current.pbi_ppid)
            guard parent != pid else { return nil }
            pid = parent
        }
        return nil
    }

    public static func isRuntimeHelperProcess(name: String, executablePath: String?, commandLine: String? = nil) -> Bool {
        let lowerName = name.lowercased()
        let lowerPath = (executablePath ?? "").lowercased()
        let lowerCmd = (commandLine ?? "").lowercased()
        if lowerName.contains("helper") || lowerName.contains("crashpad") || lowerName == "shipit" ||
            lowerName == "electron" || lowerName.contains("aperitif") {
            return true
        }
        if lowerName.contains("language_server") || lowerPath.contains("chrome_crashpad_handler") ||
            lowerName == "bare-modifier-monitor" || lowerName.contains("skycomputeruse") ||
            lowerName == "codex-code-mode-host" || lowerName == "node_repl" || lowerName == "spawn-helper" {
            return true
        }
        // Bundled desktop host sub-runtimes and helper services (Frameworks/Resources/Helpers inside .app bundles)
        if lowerPath.contains("/contents/frameworks/") || lowerPath.contains("/contents/resources/") ||
            lowerPath.contains("/contents/helpers/") || lowerPath.contains("/codex computer use.app/") ||
            lowerPath.contains("/codex/artifact-sessions/") || lowerPath.contains("/cua_node/") ||
            lowerPath.contains("/codex-cli/") {
            return true
        }
        if (lowerName == "codex" || lowerPath.hasSuffix("/codex")) && lowerCmd.contains("app-server") {
            return true
        }
        if lowerName.hasSuffix("-lsp") || lowerName == "rust-analyzer" || lowerName == "clangd" || lowerName == "pyright" {
            return true
        }
        // Persistent MCP / extension-host / language-server daemons
        if lowerCmd.contains("mcp-server") || lowerCmd.contains("mcp_server") ||
            lowerCmd.contains("@modelcontextprotocol") || lowerCmd.contains("chrome-devtools-mcp") ||
            lowerCmd.contains("playwright-mcp") || lowerCmd.contains("language-server") ||
            lowerCmd.contains("analysis-server") || lowerCmd.contains("--lsp") ||
            lowerCmd.contains("tooling-daemon") || lowerCmd.contains("extensionhost") ||
            lowerCmd.contains("extension-host") || lowerCmd.contains("ptyhost") || lowerCmd.contains("pty-host") {
            return true
        }
        if lowerName == "dart" && (lowerCmd.isEmpty || lowerCmd.contains("mcp") || lowerCmd.contains("language-server") || lowerCmd.contains("devtools")) {
            return true
        }
        // A versioned interpreter can run an installed MCP entry point from a virtual environment.
        if lowerName.hasPrefix("python"),
           lowerName.range(of: #"^python(?:[0-9]+(?:\.[0-9]+)*)?$"#, options: .regularExpression) != nil,
           lowerCmd.range(of: #"(?:^|[\s/])[a-z0-9_.-]+-mcp(?:[\s"']|$)"#, options: .regularExpression) != nil {
            return true
        }
        // Persistent MCP / stdio server launchers spawned by agents
        if (lowerName == "uv" || lowerName == "uvx" || lowerName == "npx" || lowerName == "node" ||
            lowerName == "python" || lowerName == "python3" || lowerName == "bun" || lowerName == "deno") &&
            (lowerCmd.contains("mcp") || lowerCmd.contains("--stdio") || lowerCmd.contains("tool run") ||
             lowerCmd.contains("language-server") || lowerCmd.contains("@modelcontextprotocol")) {
            return true
        }
        if (lowerName == "uv" || lowerName == "uvx") && lowerCmd.isEmpty {
            return true
        }
        return false
    }

    private func measureProcess(_ process: RawProcessRecord) -> RawProcessRecord? {
        var identity = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(process.pid, PROC_PIDTBSDINFO, 0, &identity, size) == size,
              identity.pbi_start_tvsec == process.startTimeSeconds,
              identity.pbi_start_tvusec == process.startTimeMicroseconds,
              identity.pbi_uid == process.userID else { return nil }

        let usage = readResourceUsage(pid: process.pid)
        let resolvedCmdLine: String?
        if let existing = process.commandLine {
            resolvedCmdLine = existing
        } else if let cached = measuredCommandCache[process.pid],
                  cached.startSec == process.startTimeSeconds,
                  cached.startUsec == process.startTimeMicroseconds {
            resolvedCmdLine = cached.cmdLine
        } else {
            let cmd = autoreleasepool { readCommandLine(pid: process.pid) }
            measuredCommandCache[process.pid] = (process.startTimeSeconds, process.startTimeMicroseconds, cmd)
            resolvedCmdLine = cmd
        }
        return RawProcessRecord(
            pid: process.pid,
            parentPID: process.parentPID,
            name: process.name,
            executablePath: process.executablePath,
            commandLine: resolvedCmdLine,
            workingDirectory: readWorkingDirectory(pid: process.pid),
            cpuTimeNanoseconds: usage.cpuNanoseconds,
            residentBytes: usage.memoryBytes,
            startTimeSeconds: process.startTimeSeconds,
            startTimeMicroseconds: process.startTimeMicroseconds,
            userID: process.userID,
            diskReadBytes: usage.diskReadBytes,
            diskWrittenBytes: usage.diskWrittenBytes,
            rssBytes: usage.rssBytes,
            isMemoryAvailable: usage.isMemoryAvailable,
            isDiskIOAvailable: usage.isDiskIOAvailable
        )
    }

    private func readResourceUsage(pid: Int32) -> (
        cpuNanoseconds: UInt64,
        memoryBytes: UInt64,
        rssBytes: UInt64,
        diskReadBytes: UInt64,
        diskWrittenBytes: UInt64,
        isMemoryAvailable: Bool,
        isDiskIOAvailable: Bool
    ) {
        var taskInfo = proc_taskinfo()
        let taskSize = Int32(MemoryLayout<proc_taskinfo>.size)
        let hasTaskInfo = proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &taskInfo, taskSize) == taskSize
        let rss = hasTaskInfo ? taskInfo.pti_resident_size : 0

        var rusage = rusage_info_v4()
        let rusageRC = withUnsafeMutablePointer(to: &rusage) { ptr in
            proc_pid_rusage(pid, RUSAGE_INFO_V4, UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: rusage_info_t?.self))
        }
        if rusageRC == 0 {
            let ticks = rusage.ri_user_time &+ rusage.ri_system_time
            let cpuNs = UInt64(Double(ticks) * Self.machTimebaseScale)
            let footprint = rusage.ri_phys_footprint > 0 ? rusage.ri_phys_footprint : rss
            return (cpuNs, footprint, rss, rusage.ri_diskio_bytesread, rusage.ri_diskio_byteswritten, footprint > 0 || hasTaskInfo, true)
        }

        if hasTaskInfo {
            let ticks = taskInfo.pti_total_user &+ taskInfo.pti_total_system
            let cpuNs = UInt64(Double(ticks) * Self.machTimebaseScale)
            return (cpuNs, rss, rss, 0, 0, true, false)
        }
        return (0, 0, 0, 0, 0, false, false)
    }

    private func readWorkingDirectory(pid: Int32) -> String? {
        var vnodeInfo = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vnodeInfo, size) == size else {
            return nil
        }
        let path = withUnsafePointer(to: vnodeInfo.pvi_cdir.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) {
                String(cString: $0)
            }
        }
        return path.isEmpty ? nil : path
    }

    // MARK: - Darwin sysctl + libproc Enumeration

    private func collectRawProcesses() -> [RawProcessRecord] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0]
        var bufferSize: size_t = 0
        guard sysctl(&mib, 4, nil, &bufferSize, nil, 0) == 0, bufferSize > 0 else {
            return []
        }

        // Allocate headroom in case new processes spawn between sizing and reading.
        let stride = MemoryLayout<kinfo_proc>.stride
        let allocatedCount = (bufferSize / stride) + 64
        var actualSize = allocatedCount * stride
        var kprocs = [kinfo_proc](repeating: kinfo_proc(), count: allocatedCount)
        guard sysctl(&mib, 4, &kprocs, &actualSize, nil, 0) == 0 else {
            return []
        }
        let pidCount = actualSize / stride

        let cachedSnapshot = lock.withLock { processMetadataCache }
        var nextCache: [Int32: (startSec: UInt64, startUsec: UInt64, execPath: String?, cmdLine: String?)] = [:]
        nextCache.reserveCapacity(pidCount)

        var records: [RawProcessRecord] = []
        records.reserveCapacity(pidCount)

        for index in 0..<pidCount {
            let kp = kprocs[index]
            let pid = kp.kp_proc.p_pid
            guard pid > 1, pid != ownPID, kp.kp_eproc.e_ucred.cr_uid == geteuid() else { continue }

            var bsdInfo = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
            let hasBsd = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, bsdSize) == bsdSize

            let startSec = hasBsd ? UInt64(bsdInfo.pbi_start_tvsec) : UInt64(kp.kp_proc.p_starttime.tv_sec)
            let startUsec = hasBsd ? UInt64(bsdInfo.pbi_start_tvusec) : UInt64(kp.kp_proc.p_starttime.tv_usec)

            let execPath: String?
            let cachedCmdLine: String?
            let hasCached: Bool
            if let entry = cachedSnapshot[pid], entry.startSec == startSec, entry.startUsec == startUsec {
                execPath = entry.execPath
                cachedCmdLine = entry.cmdLine
                hasCached = true
            } else {
                execPath = Self.executablePath(forPID: pid)
                cachedCmdLine = nil
                hasCached = false
            }

            let commName: String = hasBsd ? withUnsafePointer(to: bsdInfo.pbi_name) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) * 2) {
                    String(cString: $0)
                }
            } : ""

            var kComm = kp.kp_proc.p_comm
            let kCommName = withUnsafePointer(to: &kComm) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) {
                    String(cString: $0)
                }
            }

            let resolvedName: String
            if !commName.isEmpty {
                resolvedName = commName
            } else if !kCommName.isEmpty {
                resolvedName = kCommName
            } else if let execPath {
                resolvedName = URL(fileURLWithPath: execPath).lastPathComponent
            } else {
                continue
            }

            let parentPID = hasBsd ? Int32(bsdInfo.pbi_ppid) : Int32(kp.kp_eproc.e_ppid)
            let userID = hasBsd ? bsdInfo.pbi_uid : kp.kp_eproc.e_ucred.cr_uid

            let cmdLine: String?
            if hasCached {
                cmdLine = cachedCmdLine
            } else {
                // Only invoke sysctl KERN_PROCARGS2 when the process name/path might belong to an agent
                let lowerName = resolvedName.lowercased()
                let lowerPath = (execPath ?? "").lowercased()
                let needsCmdLine = lowerName.contains("claude") || lowerName.contains("codex") ||
                    lowerName.contains("chatgpt") || lowerName.contains("skycomputeruse") ||
                    lowerName.contains("antigravity") || lowerName.contains("language_server") ||
                    lowerName == "node" || lowerName.hasPrefix("python") || lowerName == "electron" ||
                    lowerPath.contains("antigravity") || lowerPath.contains("codex") ||
                    lowerPath.contains("chatgpt") || lowerPath.contains("claude")
                cmdLine = needsCmdLine ? autoreleasepool { readCommandLine(pid: pid) } : nil
            }
            nextCache[pid] = (startSec, startUsec, execPath, cmdLine)
            records.append(
                RawProcessRecord(
                    pid: pid,
                    parentPID: parentPID,
                    name: resolvedName,
                    executablePath: execPath,
                    commandLine: cmdLine,
                    workingDirectory: nil,
                    startTimeSeconds: startSec,
                    startTimeMicroseconds: startUsec,
                    userID: userID
                )
            )
        }

        lock.withLock { processMetadataCache = nextCache }
        return records
    }

    public static func executablePath(forPID pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096) // PROC_PIDPATHINFO_MAXSIZE
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    private func readCommandLine(pid: Int32) -> String? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: size_t = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size, size <= 32_768 else {
            return nil
        }

        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0 else {
            return nil
        }

        let argc = buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        guard argc > 0 else { return nil }

        var cursor = MemoryLayout<Int32>.size
        // Skip executable path + trailing NULs
        while cursor < size && buffer[cursor] != 0 { cursor += 1 }
        while cursor < size && buffer[cursor] == 0 { cursor += 1 }

        var args: [String] = []
        while cursor < size && args.count < Int(argc) {
            let start = cursor
            while cursor < size && buffer[cursor] != 0 { cursor += 1 }
            args.append(String(decoding: buffer[start..<cursor], as: UTF8.self))
            cursor += 1
        }
        guard !args.isEmpty else { return nil }
        // Classify from the redacted arguments before shortening the UI preview.
        return SecretRedactor.redact(args.joined(separator: " "), maxLength: Int.max)
    }

    // MARK: - Adaptive libproc Socket Inspection

    private func collectNetworkConnections(
        for targets: [ObservedProcess],
        now: Date = Date()
    ) -> [ObservedNetworkConnection] {
        var rows: [ObservedNetworkConnection] = []
        var seenKeys: Set<String> = []

        for target in targets {
            let pid = target.pid
            var bsd = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize,
                  bsd.pbi_start_tvsec == target.startTimeSeconds,
                  bsd.pbi_start_tvusec == target.startTimeMicroseconds else { continue }
            let bufferSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard bufferSize > 0 else { continue }

            let fdStride = MemoryLayout<proc_fdinfo>.stride
            let count = Int(bufferSize) / fdStride
            var fdInfos = [proc_fdinfo](repeating: proc_fdinfo(), count: count)
            let bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fdInfos, bufferSize)
            guard bytes > 0 else { continue }

            let actualCount = Int(bytes) / fdStride
            for idx in 0..<actualCount {
                let fdInfo = fdInfos[idx]
                guard fdInfo.proc_fdtype == PROX_FDTYPE_SOCKET else { continue }

                var sockInfo = socket_fdinfo()
                let sockSize = Int32(MemoryLayout<socket_fdinfo>.stride)
                guard proc_pidfdinfo(pid, fdInfo.proc_fd, PROC_PIDFDSOCKETINFO, &sockInfo, sockSize) == sockSize else {
                    continue
                }

                let psi = sockInfo.psi
                let family = psi.soi_family
                guard family == AF_INET || family == AF_INET6 else { continue }

                let protoName: String
                let stateName: String
                let ini: in_sockinfo

                if psi.soi_kind == SOCKINFO_TCP {
                    protoName = "TCP"
                    ini = psi.soi_proto.pri_tcp.tcpsi_ini
                    stateName = tcpStateName(psi.soi_proto.pri_tcp.tcpsi_state)
                } else if psi.soi_kind == SOCKINFO_IN {
                    protoName = "UDP"
                    ini = psi.soi_proto.pri_in
                    stateName = "UDP"
                } else {
                    continue
                }

                let remotePort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport))
                let localPort = UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_lport))

                let address: String
                let port: UInt16
                let direction: ConnectionDirection
                if remotePort > 0 {
                    address = formatAddress(ini: ini, family: family, remote: true)
                    port = remotePort
                    direction = stateName == "SYN_SENT" ? .outbound : (stateName == "SYN_RCVD" ? .inbound : .unknown)
                } else if (stateName == "LISTEN" || protoName == "UDP") && localPort > 0 {
                    address = formatAddress(ini: ini, family: family, remote: false)
                    port = localPort
                    direction = .inboundListening
                } else {
                    continue
                }

                guard !address.isEmpty else { continue }
                let localAddress = formatAddress(ini: ini, family: family, remote: false)
                let dedupKey = "\(pid)|\(target.startTimeSeconds).\(target.startTimeMicroseconds)|\(protoName)|\(fdInfo.proc_fd)|\(localAddress)|\(localPort)|\(address)|\(port)"
                guard !seenKeys.contains(dedupKey) else { continue }
                seenKeys.insert(dedupKey)

                rows.append(
                    ObservedNetworkConnection(
                        pid: pid,
                        processName: target.name,
                        executablePath: target.executablePath,
                        protocolName: protoName,
                        remoteAddress: address,
                        remotePort: port,
                        state: stateName,
                        destinationClass: SocketClassifier.classifyIP(address),
                        direction: direction,
                        firstObservedAt: now,
                        lastObservedAt: now,
                        isActive: true,
                        observationKey: dedupKey
                    )
                )
            }
        }

        return rows
    }

    private func formatAddress(ini: in_sockinfo, family: Int32, remote: Bool) -> String {
        if family == AF_INET {
            var addr = remote ? ini.insi_faddr.ina_46.i46a_addr4 : ini.insi_laddr.ina_46.i46a_addr4
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return ""
            }
            return String(cString: buf)
        } else {
            var addr = remote ? ini.insi_faddr.ina_6 : ini.insi_laddr.ina_6
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return ""
            }
            return String(cString: buf)
        }
    }

    private func tcpStateName(_ state: Int32) -> String {
        switch state {
        case TSI_S_CLOSED: return "CLOSED"
        case TSI_S_LISTEN: return "LISTEN"
        case TSI_S_SYN_SENT: return "SYN_SENT"
        case TSI_S_SYN_RECEIVED: return "SYN_RCVD"
        case TSI_S_ESTABLISHED: return "ESTABLISHED"
        case TSI_S__CLOSE_WAIT: return "CLOSE_WAIT"
        case TSI_S_FIN_WAIT_1: return "FIN_WAIT_1"
        case TSI_S_CLOSING: return "CLOSING"
        case TSI_S_LAST_ACK: return "LAST_ACK"
        case TSI_S_FIN_WAIT_2: return "FIN_WAIT_2"
        case TSI_S_TIME_WAIT: return "TIME_WAIT"
        default: return "UNKNOWN"
        }
    }
}
