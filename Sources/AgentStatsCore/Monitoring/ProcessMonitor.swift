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

    public init(
        pid: Int32,
        parentPID: Int32,
        name: String,
        executablePath: String? = nil,
        commandLine: String? = nil,
        workingDirectory: String? = nil,
        cpuTimeNanoseconds: UInt64 = 0,
        residentBytes: UInt64 = 0
    ) {
        self.pid = pid
        self.parentPID = parentPID
        self.name = name
        self.executablePath = executablePath
        self.commandLine = commandLine
        self.workingDirectory = workingDirectory
        self.cpuTimeNanoseconds = cpuTimeNanoseconds
        self.residentBytes = residentBytes
    }
}

/// Lightweight macOS process & child-process monitor backed by Darwin `libproc` and `sysctl`.
/// Never counts OS-observed subprocesses as harness tool calls.
public final class ProcessMonitor: @unchecked Sendable {
    private struct CPUSample {
        let cpuNanoseconds: UInt64
        let timestamp: Date
    }

    private var previousSamples: [Int32: CPUSample] = [:]
    private let lock = NSLock()
    private let ownPID = ProcessInfo.processInfo.processIdentifier

    public init() {}

    public func sampleAgents(networkAgents: Set<AgentKind> = []) -> [AgentKind: AgentProcessSnapshot] {
        let now = Date()
        let raw = collectRawProcesses()

        lock.lock()
        let (baseSnapshots, nextSamples) = Self.buildSnapshots(
            from: raw,
            previousSamples: previousSamples,
            now: now,
            ownPID: ownPID
        )
        previousSamples = nextSamples
        lock.unlock()

        var enriched = baseSnapshots
        for (agent, snap) in baseSnapshots where snap.isRunning {
            let enrichedRoots = snap.rootProcesses.map { enrichProcessMetadata($0) }
            let enrichedChildren = snap.childProcesses.map { enrichProcessMetadata($0) }
            var sockets: [ObservedNetworkConnection] = []
            if networkAgents.contains(agent) {
                var pidsAndNames: [(pid: Int32, name: String)] = enrichedRoots.map { ($0.pid, $0.name) }
                pidsAndNames.append(contentsOf: enrichedChildren.map { ($0.pid, $0.name) })
                sockets = collectNetworkConnections(for: pidsAndNames)
            }
            enriched[agent] = AgentProcessSnapshot(
                agent: snap.agent,
                rootPIDs: snap.rootPIDs,
                rootProcesses: enrichedRoots,
                childProcesses: enrichedChildren,
                networkConnections: sockets,
                totalCPUPercent: snap.totalCPUPercent,
                totalMemoryBytes: snap.totalMemoryBytes,
                isRunning: snap.isRunning
            )
        }
        return enriched
    }

    public func sampleSelfMetrics() -> (cpuPercent: Double, residentBytes: UInt64) {
        var taskInfo = proc_taskinfo()
        let taskSize = Int32(MemoryLayout<proc_taskinfo>.size)
        guard proc_pidinfo(ownPID, PROC_PIDTASKINFO, 0, &taskInfo, taskSize) == taskSize else {
            return (0, 0)
        }
        let now = Date()
        let cpuNs = taskInfo.pti_total_user + taskInfo.pti_total_system
        var cpuPct: Double = 0

        lock.lock()
        if let prev = previousSamples[ownPID] {
            let wallDelta = now.timeIntervalSince(prev.timestamp)
            if wallDelta > 0.05 && cpuNs >= prev.cpuNanoseconds {
                let cpuDeltaSec = Double(cpuNs - prev.cpuNanoseconds) / 1_000_000_000.0
                cpuPct = min(1600.0, max(0, (cpuDeltaSec / wallDelta) * 100.0))
            }
        }
        previousSamples[ownPID] = CPUSample(cpuNanoseconds: cpuNs, timestamp: now)
        lock.unlock()

        return (cpuPct, taskInfo.pti_resident_size)
    }

    /// Pure deterministic builder used by both live sampling and unit tests.
    public static func buildSnapshots(
        from processes: [RawProcessRecord],
        previousSamples: [Int32: (cpuNs: UInt64, date: Date)] = [:],
        now: Date = Date(),
        ownPID: Int32 = -1
    ) -> ([AgentKind: AgentProcessSnapshot], [Int32: (cpuNs: UInt64, date: Date)]) {
        // Adapt internal tuple helper
        var nextSamples: [Int32: (cpuNs: UInt64, date: Date)] = [:]
        var cpuByPID: [Int32: Double] = [:]

        for proc in processes {
            nextSamples[proc.pid] = (proc.cpuTimeNanoseconds, now)
            if let prev = previousSamples[proc.pid] {
                let wallDelta = now.timeIntervalSince(prev.date)
                if wallDelta > 0.05 && proc.cpuTimeNanoseconds >= prev.cpuNs {
                    let cpuDeltaSec = Double(proc.cpuTimeNanoseconds - prev.cpuNs) / 1_000_000_000.0
                    cpuByPID[proc.pid] = min(1600.0, max(0, (cpuDeltaSec / wallDelta) * 100.0))
                }
            }
        }

        let byPID = Dictionary(uniqueKeysWithValues: processes.map { ($0.pid, $0) })
        var childrenByPPID: [Int32: [RawProcessRecord]] = [:]
        for proc in processes where proc.pid != proc.parentPID && proc.pid != ownPID {
            childrenByPPID[proc.parentPID, default: []].append(proc)
        }

        // Identify root agent PIDs
        var rootsByAgent: [AgentKind: [RawProcessRecord]] = [:]
        for proc in processes where proc.pid != ownPID {
            if let agent = classifyAgent(proc) {
                // Skip if parent is already classified as the same agent (avoid duplicate tree roots)
                if let parent = byPID[proc.parentPID], classifyAgent(parent) == agent {
                    continue
                }
                rootsByAgent[agent, default: []].append(proc)
            }
        }

        var result: [AgentKind: AgentProcessSnapshot] = [:]
        for agent in [AgentKind.claudeCode, .codex, .antigravity] {
            let roots = rootsByAgent[agent] ?? []
            guard !roots.isEmpty else {
                result[agent] = AgentProcessSnapshot(agent: agent, isRunning: false)
                continue
            }

            var visited: Set<Int32> = []
            var rootProcs: [ObservedProcess] = []
            var childList: [ObservedProcess] = []
            var totalCPU: Double = 0
            var totalMem: UInt64 = 0

            for root in roots {
                visited.insert(root.pid)
                let rootCPU = cpuByPID[root.pid] ?? 0
                totalCPU += rootCPU
                totalMem += root.residentBytes

                rootProcs.append(
                    ObservedProcess(
                        pid: root.pid,
                        parentPID: root.parentPID,
                        name: root.name,
                        executablePath: root.executablePath,
                        commandLine: root.commandLine,
                        workingDirectory: root.workingDirectory,
                        cpuPercent: rootCPU,
                        memoryBytes: root.residentBytes,
                        depth: 0,
                        isRuntimeHelper: isRuntimeHelperProcess(name: root.name, executablePath: root.executablePath, commandLine: root.commandLine)
                    )
                )

                // Traverse descendants up to depth 3
                collectChildren(
                    parentPID: root.pid,
                    depth: 0,
                    maxDepth: 3,
                    childrenByPPID: childrenByPPID,
                    cpuByPID: cpuByPID,
                    visited: &visited,
                    output: &childList,
                    totalCPU: &totalCPU,
                    totalMem: &totalMem
                )
            }

            result[agent] = AgentProcessSnapshot(
                agent: agent,
                rootPIDs: roots.map(\.pid),
                rootProcesses: rootProcs,
                childProcesses: Array(childList.prefix(16)),
                networkConnections: [],
                totalCPUPercent: totalCPU,
                totalMemoryBytes: totalMem,
                isRunning: true
            )
        }

        return (result, nextSamples)
    }

    private static func buildSnapshots(
        from processes: [RawProcessRecord],
        previousSamples: [Int32: CPUSample],
        now: Date,
        ownPID: Int32
    ) -> ([AgentKind: AgentProcessSnapshot], [Int32: CPUSample]) {
        let converted = previousSamples.mapValues { ($0.cpuNanoseconds, $0.timestamp) }
        let (snapshots, nextRaw) = buildSnapshots(
            from: processes,
            previousSamples: converted,
            now: now,
            ownPID: ownPID
        )
        let nextSamples = nextRaw.mapValues { CPUSample(cpuNanoseconds: $0.cpuNs, timestamp: $0.date) }
        return (snapshots, nextSamples)
    }

    private static func collectChildren(
        parentPID: Int32,
        depth: Int,
        maxDepth: Int,
        childrenByPPID: [Int32: [RawProcessRecord]],
        cpuByPID: [Int32: Double],
        visited: inout Set<Int32>,
        output: inout [ObservedProcess],
        totalCPU: inout Double,
        totalMem: inout UInt64
    ) {
        guard depth < maxDepth else { return }
        let direct = (childrenByPPID[parentPID] ?? []).sorted { $0.pid < $1.pid }
        for child in direct {
            guard !visited.contains(child.pid) else { continue }
            visited.insert(child.pid)

            let cpu = cpuByPID[child.pid] ?? 0
            totalCPU += cpu
            totalMem += child.residentBytes

            // Skip agentstats's own forwarder
            if !child.name.lowercased().contains("event-forwarder") {
                output.append(
                    ObservedProcess(
                        pid: child.pid,
                        parentPID: child.parentPID,
                        name: child.name,
                        executablePath: child.executablePath,
                        commandLine: child.commandLine,
                        workingDirectory: child.workingDirectory,
                        cpuPercent: cpu,
                        memoryBytes: child.residentBytes,
                        depth: depth,
                        isRuntimeHelper: isRuntimeHelperProcess(name: child.name, executablePath: child.executablePath, commandLine: child.commandLine)
                    )
                )
            }

            collectChildren(
                parentPID: child.pid,
                depth: depth + 1,
                maxDepth: maxDepth,
                childrenByPPID: childrenByPPID,
                cpuByPID: cpuByPID,
                visited: &visited,
                output: &output,
                totalCPU: &totalCPU,
                totalMem: &totalMem
            )
        }
    }

    public static func classifyAgent(_ proc: RawProcessRecord) -> AgentKind? {
        let nameLower = proc.name.lowercased()
        let pathLower = (proc.executablePath ?? "").lowercased()
        let cmdLower = (proc.commandLine ?? "").lowercased()

        // Never match AgentStats itself or its hook forwarder
        if nameLower.contains("agentstats") || nameLower.contains("event-forwarder") || pathLower.contains("agentstats") {
            return nil
        }

        if nameLower == "claude" || pathLower.hasSuffix("/claude") || cmdLower.contains("@anthropic-ai/claude-code") {
            return .claudeCode
        }
        if nameLower == "codex" || pathLower.hasSuffix("/codex") || pathLower.contains("/codex.app/") ||
            nameLower.contains("codex-app") || cmdLower.contains("@openai/codex") {
            return .codex
        }
        if nameLower == "antigravity" || pathLower.contains("/antigravity.app/") ||
            (nameLower.contains("language_server") && (pathLower.contains("antigravity") || cmdLower.contains("antigravity"))) {
            return .antigravity
        }
        return nil
    }

    public static func isRuntimeHelperProcess(name: String, executablePath: String?, commandLine: String? = nil) -> Bool {
        let lowerName = name.lowercased()
        let lowerPath = (executablePath ?? "").lowercased()
        let lowerCmd = (commandLine ?? "").lowercased()
        if lowerName.contains("helper") || lowerName.contains("crashpad") || lowerName == "shipit" || lowerName == "electron" {
            return true
        }
        if lowerName.contains("language_server") || lowerPath.contains("chrome_crashpad_handler") {
            return true
        }
        if lowerName.hasSuffix("-lsp") || lowerName == "rust-analyzer" || lowerName == "clangd" || lowerName == "pyright" {
            return true
        }
        // Persistent MCP / language-server daemons (e.g. Flutter/Dart MCP server)
        if lowerCmd.contains("mcp-server") || lowerCmd.contains("mcp_server") ||
            lowerCmd.contains("language-server") || lowerCmd.contains("analysis-server") ||
            lowerCmd.contains("--lsp") || lowerCmd.contains("tooling-daemon") {
            return true
        }
        if lowerName == "dart" && (lowerCmd.isEmpty || lowerCmd.contains("mcp") || lowerCmd.contains("language-server") || lowerCmd.contains("devtools")) {
            return true
        }
        // Persistent MCP / stdio server launchers spawned by agents (e.g. `uv`, `uvx`, `npx`)
        if (lowerName == "uv" || lowerName == "uvx" || lowerName == "npx" || lowerName == "node" || lowerName == "python" || lowerName == "python3") &&
            (lowerCmd.contains("mcp") || lowerCmd.contains("--stdio") || lowerCmd.contains("tool run") || lowerCmd.contains("language-server")) {
            return true
        }
        if (lowerName == "uv" || lowerName == "uvx") && lowerCmd.isEmpty {
            return true
        }
        return false
    }

    private func enrichProcessMetadata(_ proc: ObservedProcess) -> ObservedProcess {
        let cwd = proc.workingDirectory ?? readWorkingDirectory(pid: proc.pid)
        let cmd = proc.commandLine ?? readCommandLine(pid: proc.pid)
        let isHelper = proc.isRuntimeHelper || Self.isRuntimeHelperProcess(
            name: proc.name,
            executablePath: proc.executablePath,
            commandLine: cmd
        )
        return ObservedProcess(
            pid: proc.pid,
            parentPID: proc.parentPID,
            name: proc.name,
            executablePath: proc.executablePath,
            commandLine: cmd,
            workingDirectory: cwd,
            cpuPercent: proc.cpuPercent,
            memoryBytes: proc.memoryBytes,
            depth: proc.depth,
            isRuntimeHelper: isHelper
        )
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

    // MARK: - Darwin libproc Enumeration

    private func collectRawProcesses() -> [RawProcessRecord] {
        var pidCount = proc_listallpids(nil, 0)
        guard pidCount > 0 else { return [] }

        var pids = [pid_t](repeating: 0, count: Int(pidCount) + 64)
        let bytesWritten = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        guard bytesWritten > 0 else { return [] }
        pidCount = bytesWritten / Int32(MemoryLayout<pid_t>.size)

        var records: [RawProcessRecord] = []
        records.reserveCapacity(Int(pidCount))

        for index in 0..<Int(pidCount) {
            let pid = pids[index]
            guard pid > 0 else { continue }

            var bsdInfo = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsdInfo, bsdSize) == bsdSize else {
                continue
            }

            let commName = withUnsafePointer(to: bsdInfo.pbi_name) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) * 2) {
                    String(cString: $0)
                }
            }
            let fallbackName = withUnsafePointer(to: bsdInfo.pbi_comm) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) {
                    String(cString: $0)
                }
            }

            let execPath = readExecutablePath(pid: pid)
            let resolvedName: String
            if !commName.isEmpty {
                resolvedName = commName
            } else if !fallbackName.isEmpty {
                resolvedName = fallbackName
            } else if let execPath {
                resolvedName = URL(fileURLWithPath: execPath).lastPathComponent
            } else {
                continue
            }

            var taskInfo = proc_taskinfo()
            let taskSize = Int32(MemoryLayout<proc_taskinfo>.size)
            var cpuNs: UInt64 = 0
            var rss: UInt64 = 0
            if proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &taskInfo, taskSize) == taskSize {
                cpuNs = taskInfo.pti_total_user + taskInfo.pti_total_system
                rss = taskInfo.pti_resident_size
            }

            // Only invoke sysctl KERN_PROCARGS2 when the process name/path might belong to an agent
            let lowerName = resolvedName.lowercased()
            let lowerPath = (execPath ?? "").lowercased()
            let needsCmdLine = lowerName.contains("claude") || lowerName.contains("codex") ||
                lowerName.contains("antigravity") || lowerName.contains("language_server") ||
                lowerName == "node" || lowerName.hasPrefix("python") || lowerName == "electron" ||
                lowerPath.contains("antigravity") || lowerPath.contains("codex") || lowerPath.contains("claude")
            let cmdLine = needsCmdLine ? readCommandLine(pid: pid) : nil
            records.append(
                RawProcessRecord(
                    pid: pid,
                    parentPID: Int32(bsdInfo.pbi_ppid),
                    name: resolvedName,
                    executablePath: execPath,
                    commandLine: cmdLine,
                    workingDirectory: nil,
                    cpuTimeNanoseconds: cpuNs,
                    residentBytes: rss
                )
            )
        }

        return records
    }

    private func readExecutablePath(pid: Int32) -> String? {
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

        let argc = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        guard argc > 0 else { return nil }

        var cursor = MemoryLayout<Int32>.size
        // Skip executable path + trailing NULs
        while cursor < size && buffer[cursor] != 0 { cursor += 1 }
        while cursor < size && buffer[cursor] == 0 { cursor += 1 }

        var args: [String] = []
        args.reserveCapacity(min(Int(argc), 8))
        while cursor < size && args.count < Int(argc) && args.count < 8 {
            let start = cursor
            while cursor < size && buffer[cursor] != 0 { cursor += 1 }
            if cursor > start, let arg = String(bytes: buffer[start..<cursor], encoding: .utf8) {
                args.append(arg)
            }
            cursor += 1
        }
        guard !args.isEmpty else { return nil }
        return SecretRedactor.redact(args.joined(separator: " "), maxLength: 140)
    }

    // MARK: - Adaptive libproc Socket Inspection

    private func collectNetworkConnections(for targets: [(pid: Int32, name: String)]) -> [ObservedNetworkConnection] {
        var results: [ObservedNetworkConnection] = []
        var seenKeys: Set<String> = []

        for target in targets {
            let pid = target.pid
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
                if remotePort > 0 {
                    address = formatAddress(ini: ini, family: family, remote: true)
                    port = remotePort
                } else if stateName == "LISTEN" && localPort > 0 {
                    address = formatAddress(ini: ini, family: family, remote: false)
                    port = localPort
                } else {
                    continue
                }

                guard !address.isEmpty else { continue }
                let dedupKey = "\(pid)-\(protoName)-\(address):\(port)-\(stateName)"
                guard !seenKeys.contains(dedupKey) else { continue }
                seenKeys.insert(dedupKey)

                results.append(
                    ObservedNetworkConnection(
                        pid: pid,
                        processName: target.name,
                        protocolName: protoName,
                        remoteAddress: address,
                        remotePort: port,
                        state: stateName
                    )
                )

                if results.count >= 24 {
                    return results
                }
            }
        }

        return results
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
