import AgentStatsCore
import Darwin
import Dispatch
import Foundation
import Network
import NetworkExtension
import OSLog

/// Phase 5C observation-only `NEFilterDataProvider` bridge.
/// Filters socket flows strictly to tracked AI agent PIDs/ancestors (never retaining system-wide
/// traffic), resolves `remoteHostname`, captures per-flow byte counts & duration via `NEFilterReport`,
/// and serves cursor-based deltas over XPC.
final class NEObservationBridge: NSObject, NSXPCListenerDelegate, AgentStatsNEXPCProtocol, @unchecked Sendable {
    static let shared = NEObservationBridge()

    private struct ProcessIdentity: Hashable {
        let pid: Int32
        let pidVersion: Int32
    }

    private struct TrackedAgentEntry {
        let pidVersion: Int32
        let agent: AgentKind
        let expiresAtMs: Int64
    }

    private struct FlowCoalesceKey: Hashable {
        let pid: Int32
        let pidVersion: Int32
        let destination: String
        let socketProtocol: Int32
        let direction: String
    }

    private struct ActiveFlowEntry {
        let agent: AgentKind
        let sourcePID: Int32
        let sourcePIDVersion: Int32
        let appPID: Int32
        let appPIDVersion: Int32
        let remoteHostname: String?
        let remoteEndpoint: String?
        let socketProtocol: Int32
        let direction: String
        let startedAtMs: Int64
    }

    private let logger = Logger(subsystem: SystemExtensionConstants.neBundleID, category: "ne")
    private let lock = NSLock()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private var listener: NSXPCListener?
    private let instanceID = UUID()

    private var filterState: NEFilterHealthState = .stopped
    private var statusDetail: String = "Waiting for NEFilterManager activation."
    private var totalFlowsObserved: UInt64 = 0
    private var flowsWithHostname: UInt64 = 0
    private var flowsWithoutHostname: UInt64 = 0
    private var authenticatedXPCConnections: UInt64 = 0
    private var didLogFirstFlow = false

    private var nextSeq: UInt64 = 1
    private var lowestRetainedSeq: UInt64 = 1
    private var flowBuffer: [NEFlowObservation] = []
    private var trackedByPID: [Int32: TrackedAgentEntry] = [:]
    private var nonAgentCache: [ProcessIdentity: Int64] = [:]
    private var recentFlowCoalesce: [FlowCoalesceKey: Int64] = [:]
    private var activeFlowsByUUID: [UUID: ActiveFlowEntry] = [:]
    private var protectedPolicies: [uid_t: GuardPolicySnapshot] = [:]

    private static let maxBufferSize = 4096
    private static let maxNonAgentCache = 2048
    private static let maxActiveFlows = 2048

    func startXPC() {
        lock.withLock {
            if listener != nil { return }
            let machListener = NSXPCListener(machServiceName: SystemExtensionConstants.neMachServiceName)
            machListener.delegate = self
            listener = machListener
            machListener.resume()
        }
        logger.info("NE observation XPC listener started on \(SystemExtensionConstants.neMachServiceName, privacy: .public)")
    }

    func markStarted() {
        lock.withLock {
            filterState = .active
            statusDetail = "Agent-scoped Network Filter active."
        }
    }

    func applyPolicyConfiguration(_ configuration: NEFilterProviderConfiguration?) {
        let policies = configuration?.vendorConfiguration?[NENetworkPolicyConfiguration.key] as? [String: Data] ?? [:]
        do {
            var decoded: [uid_t: GuardPolicySnapshot] = [:]
            for (key, data) in policies {
                guard let uid = uid_t(key), uid != 0 else { throw CocoaError(.fileReadCorruptFile) }
                decoded[uid] = try NENetworkPolicyConfiguration.decode(data)
            }
            lock.withLock {
                protectedPolicies = decoded
                if filterState == .active { statusDetail = "Agent-scoped Network Filter active." }
            }
        } catch {
            logger.error("Managed network policy rejected: \(error.localizedDescription, privacy: .public)")
            lock.withLock { statusDetail = "Managed network policy could not be verified." }
        }
    }

    /// Only a kernel-provided source identity and an independently verified lineage may authorize a drop.
    func blockSocketFlow(_ flow: NEFilterSocketFlow) -> Bool {
        guard flow.direction == .outbound,
              let token = XPCConnectionHelper.auditToken(from: flow.sourceProcessAuditToken) else { return false }
        let uid = audit_token_to_ruid(token)
        let pid = audit_token_to_pid(token)
        let version = audit_token_to_pidversion(token)
        guard pid > 1, version > 0, let policy = lock.withLock({ protectedPolicies[uid] }) else { return false }
        let endpoint = Self.describeEndpoint(flow)
        let parsed = SocketTracker.parseEndpoint(endpoint)
        let hostname = flow.remoteHostname
        guard let rule = NENetworkPolicyConfiguration.blockedDestination(policy: policy, address: parsed.address ?? "", hostname: hostname,
                                                                         port: parsed.port == 0 ? nil : Int(parsed.port)),
              let agent = ProcessMonitor.verifiedAgentLineage(startPID: pid, userID: uid, expectedVersion: version,
                                                              deadlineUptime: DispatchTime.now().uptimeNanoseconds + 10_000_000) else { return false }
        let app = XPCConnectionHelper.auditTokenIDs(from: flow.sourceAppAuditToken)
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        return lock.withLock {
            guard protectedPolicies[uid]?.policyVersion == policy.policyVersion else { return false }
            let observation = NEFlowObservation(seq: nextSeq, timestampMs: now, sourcePID: pid, sourcePIDVersion: version,
                appPID: app.pid, appPIDVersion: app.pidVersion, agent: agent.rawValue, remoteHostname: hostname,
                remoteEndpoint: endpoint, socketProtocol: flow.socketProtocol, direction: "outbound",
                authorizationRuleID: "destination-block-\(rule.id)", authorizationPolicyVersion: policy.policyVersion,
                authorizationEventID: UUID())
            nextSeq &+= 1
            totalFlowsObserved &+= 1
            if hostname?.isEmpty == false { flowsWithHostname &+= 1 } else { flowsWithoutHostname &+= 1 }
            appendFlowLocked(observation)
            return true
        }
    }

    func needsDestinationInspection(_ flow: NEFilterSocketFlow) -> Bool {
        guard flow.direction == .outbound, Self.describeEndpoint(flow) == nil,
              let token = XPCConnectionHelper.auditToken(from: flow.sourceProcessAuditToken) else { return false }
        let uid = audit_token_to_ruid(token)
        guard let policy = lock.withLock({ protectedPolicies[uid] }), policy.globalProtectionActive,
              policy.trustedDestinations.contains(where: { $0.isEnabled && $0.action == .block }) else { return false }
        return ProcessMonitor.verifiedAgentLineage(startPID: audit_token_to_pid(token), userID: uid,
            expectedVersion: audit_token_to_pidversion(token), deadlineUptime: DispatchTime.now().uptimeNanoseconds + 10_000_000) != nil
    }

    func markStopped(reason: NEProviderStopReason) {
        lock.withLock {
            filterState = .stopped
            statusDetail = "Filter stopped (reason: \(reason.rawValue))."
            activeFlowsByUUID.removeAll(keepingCapacity: false)
        }
    }

    /// Returns `true` if the flow belongs to a tracked agent (so the provider enables `shouldReport` + stats only for agent flows).
    func observeSocketFlow(_ socketFlow: NEFilterSocketFlow) -> Bool {
        let nowMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        let sourceIDs = XPCConnectionHelper.auditTokenIDs(from: socketFlow.sourceProcessAuditToken ?? socketFlow.sourceAppAuditToken)
        let appIDs = XPCConnectionHelper.auditTokenIDs(from: socketFlow.sourceAppAuditToken)
        guard sourceIDs.pid > 0 else { return false }

        guard let agent = resolveAgent(
            sourcePID: sourceIDs.pid,
            sourcePIDVersion: sourceIDs.pidVersion,
            appPID: appIDs.pid,
            appPIDVersion: appIDs.pidVersion,
            nowMs: nowMs
        ) else {
            return false
        }

        let endpointDesc = Self.describeEndpoint(socketFlow)
        let direction = socketFlow.direction == .inbound ? "inbound" : "outbound"
        let hostname = socketFlow.remoteHostname?.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHostname = (hostname?.isEmpty == false) ? hostname : nil
        let destKey = cleanHostname ?? endpointDesc ?? "unknown"
        let flowUUID = socketFlow.identifier
        let coalesceKey = FlowCoalesceKey(
            pid: sourceIDs.pid,
            pidVersion: sourceIDs.pidVersion,
            destination: destKey,
            socketProtocol: socketFlow.socketProtocol,
            direction: direction
        )

        let shouldLogFirst: Bool = lock.withLock {
            if activeFlowsByUUID.count >= Self.maxActiveFlows {
                let oldest = activeFlowsByUUID.sorted { $0.value.startedAtMs < $1.value.startedAtMs }.prefix(512)
                for (k, _) in oldest { activeFlowsByUUID.removeValue(forKey: k) }
            }
            activeFlowsByUUID[flowUUID] = ActiveFlowEntry(
                agent: agent,
                sourcePID: sourceIDs.pid,
                sourcePIDVersion: sourceIDs.pidVersion,
                appPID: appIDs.pid,
                appPIDVersion: appIDs.pidVersion,
                remoteHostname: cleanHostname,
                remoteEndpoint: endpointDesc,
                socketProtocol: socketFlow.socketProtocol,
                direction: direction,
                startedAtMs: nowMs
            )

            if let prev = recentFlowCoalesce[coalesceKey], nowMs - prev < 800 {
                return false
            }
            if recentFlowCoalesce.count >= Self.maxBufferSize {
                recentFlowCoalesce = recentFlowCoalesce.filter { nowMs - $0.value < 5000 }
            }
            recentFlowCoalesce[coalesceKey] = nowMs

            totalFlowsObserved &+= 1
            if cleanHostname != nil {
                flowsWithHostname &+= 1
            } else {
                flowsWithoutHostname &+= 1
            }

            let obs = NEFlowObservation(
                seq: nextSeq,
                timestampMs: nowMs,
                sourcePID: sourceIDs.pid,
                sourcePIDVersion: sourceIDs.pidVersion,
                appPID: appIDs.pid,
                appPIDVersion: appIDs.pidVersion,
                agent: agent.rawValue,
                remoteHostname: cleanHostname,
                remoteEndpoint: endpointDesc,
                socketProtocol: socketFlow.socketProtocol,
                direction: direction
            )
            nextSeq &+= 1
            appendFlowLocked(obs)

            if !didLogFirstFlow {
                didLogFirstFlow = true
                return true
            }
            return false
        }

        if shouldLogFirst {
            logger.info("First NE agent flow: agent=\(agent.rawValue, privacy: .public) pid=\(sourceIDs.pid) host=\(cleanHostname ?? "-", privacy: .public) endpoint=\(endpointDesc ?? "-", privacy: .public)")
        }
        return true
    }

    func observeFlowReport(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        let flowID = flow.identifier
        let nowMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        let isClosed = (report.event == .flowClosed)
        let isStats = (report.event == .statistics)
        guard isClosed || isStats else { return }

        let inbound = UInt64(max(0, report.bytesInboundCount))
        let outbound = UInt64(max(0, report.bytesOutboundCount))
        guard isClosed || (inbound + outbound) > 0 else { return }

        lock.withLock {
            guard let entry = isClosed ? activeFlowsByUUID.removeValue(forKey: flowID) : activeFlowsByUUID[flowID] else {
                return
            }
            let durationMs = max(1, nowMs - entry.startedAtMs)
            // Update resolved hostname if NEFilterFlow populated SNI later during handshake
            let reportHost = (flow as? NEFilterSocketFlow)?.remoteHostname?.trimmingCharacters(in: .whitespacesAndNewlines)
            let hostname = entry.remoteHostname ?? ((reportHost?.isEmpty == false) ? reportHost : nil)
            let obs = NEFlowObservation(
                seq: nextSeq,
                timestampMs: entry.startedAtMs,
                sourcePID: entry.sourcePID,
                sourcePIDVersion: entry.sourcePIDVersion,
                appPID: entry.appPID,
                appPIDVersion: entry.appPIDVersion,
                agent: entry.agent.rawValue,
                remoteHostname: hostname,
                remoteEndpoint: entry.remoteEndpoint,
                socketProtocol: entry.socketProtocol,
                direction: entry.direction,
                bytesInbound: inbound,
                bytesOutbound: outbound,
                durationMs: durationMs
            )
            nextSeq &+= 1
            appendFlowLocked(obs)
        }
    }

    // MARK: - NSXPCListenerDelegate & AgentStatsNEXPCProtocol

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        XPCConnectionHelper.configureIncomingHostConnection(newConnection)
        newConnection.exportedInterface = NSXPCInterface(with: AgentStatsNEXPCProtocol.self)
        newConnection.exportedObject = self
        lock.withLock {
            authenticatedXPCConnections &+= 1
        }
        newConnection.resume()
        return true
    }

    func fetchStatus(reply: @escaping (Data?, NSError?) -> Void) {
        encodeJSON(buildSnapshot(), reply: reply)
    }

    func fetchFlows(sinceSeq: UInt64, seedsData: Data?, reply: @escaping (Data?, NSError?) -> Void) {
        if let seedsData, let seeds = try? decoder.decode([NETrackedAgentSeed].self, from: seedsData) {
            applyTrackedSeeds(seeds)
        }
        let batch = drainBatch(sinceSeq: sinceSeq)
        encodeJSON(batch, reply: reply)
    }

    // MARK: - Agent Resolution & Seed Sync

    private func applyTrackedSeeds(_ seeds: [NETrackedAgentSeed]) {
        let nowMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        lock.withLock {
            trackedByPID = trackedByPID.filter { $0.value.expiresAtMs >= nowMs }
            for seed in seeds where seed.pid > 0 {
                guard let agent = AgentKind(rawValue: seed.agent) else { continue }
                if let existing = trackedByPID[seed.pid],
                   existing.pidVersion > 0, seed.pidVersion > 0, existing.pidVersion != seed.pidVersion {
                    trackedByPID.removeValue(forKey: seed.pid)
                }
                trackedByPID[seed.pid] = TrackedAgentEntry(
                    pidVersion: seed.pidVersion,
                    agent: agent,
                    expiresAtMs: nowMs + 10_000
                )
                if seed.pidVersion > 0 {
                    nonAgentCache.removeValue(forKey: ProcessIdentity(pid: seed.pid, pidVersion: seed.pidVersion))
                }
            }
        }
    }

    private func resolveAgent(
        sourcePID: Int32,
        sourcePIDVersion: Int32,
        appPID: Int32,
        appPIDVersion: Int32,
        nowMs: Int64
    ) -> AgentKind? {
        let sourceKey = ProcessIdentity(pid: sourcePID, pidVersion: sourcePIDVersion)
        let cachedResult: (matched: AgentKind?, isKnownNonAgent: Bool, trackedSnapshot: [Int32: TrackedAgentEntry]) = lock.withLock {
            if let entry = trackedByPID[sourcePID], entry.expiresAtMs >= nowMs,
               entry.pidVersion == 0 || sourcePIDVersion == 0 || entry.pidVersion == sourcePIDVersion {
                return (entry.agent, false, [:])
            }
            if appPID > 0, let appEntry = trackedByPID[appPID], appEntry.expiresAtMs >= nowMs,
               appEntry.pidVersion == 0 || appPIDVersion == 0 || entryVersionMatches(appEntry.pidVersion, appPIDVersion) {
                return (appEntry.agent, false, [:])
            }
            if let nonAgentExpiry = nonAgentCache[sourceKey], nonAgentExpiry >= nowMs {
                return (nil, true, [:])
            }
            return (nil, false, trackedByPID)
        }

        if let matched = cachedResult.matched {
            return matched
        }
        if cachedResult.isKnownNonAgent {
            return nil
        }

        // Best-effort parent & executable walk outside lock for processes spawned between polls.
        if let discovered = walkProcessLineageForAgent(startPID: sourcePID, trackedSnapshot: cachedResult.trackedSnapshot, nowMs: nowMs) {
            lock.withLock {
                trackedByPID[sourcePID] = TrackedAgentEntry(
                    pidVersion: sourcePIDVersion,
                    agent: discovered,
                    expiresAtMs: nowMs + 10_000
                )
            }
            return discovered
        }

        lock.withLock {
            if nonAgentCache.count >= Self.maxNonAgentCache {
                nonAgentCache = nonAgentCache.filter { $0.value >= nowMs }
                if nonAgentCache.count >= Self.maxNonAgentCache {
                    // 25% LRU eviction instead of discarding the entire cache
                    let evictCount = max(1, Self.maxNonAgentCache / 4)
                    let oldest = nonAgentCache.sorted { $0.value < $1.value }.prefix(evictCount)
                    for (k, _) in oldest { nonAgentCache.removeValue(forKey: k) }
                }
            }
            nonAgentCache[sourceKey] = nowMs + 30_000
        }
        return nil
    }

    private func entryVersionMatches(_ expected: Int32, _ actual: Int32) -> Bool {
        expected == 0 || actual == 0 || expected == actual
    }

    private func walkProcessLineageForAgent(
        startPID: Int32,
        trackedSnapshot: [Int32: TrackedAgentEntry],
        nowMs: Int64
    ) -> AgentKind? {
        var pid = startPID
        var visited: Set<Int32> = []
        for _ in 0..<8 {
            guard pid > 1, visited.insert(pid).inserted else { break }
            if let entry = trackedSnapshot[pid], entry.expiresAtMs >= nowMs {
                return entry.agent
            }
            if let path = Self.procPath(pid: pid) {
                let name = URL(fileURLWithPath: path).lastPathComponent
                if let direct = ProcessMonitor.classifyAgent(name: name, executablePath: path, commandLine: nil) {
                    return direct
                }
            }
            var bsd = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize else { break }
            pid = Int32(bsd.pbi_ppid)
        }
        return nil
    }

    private func appendFlowLocked(_ obs: NEFlowObservation) {
        flowBuffer.append(obs)
        if flowBuffer.count > Self.maxBufferSize {
            flowBuffer.removeFirst(flowBuffer.count - Self.maxBufferSize)
            if let first = flowBuffer.first {
                lowestRetainedSeq = max(lowestRetainedSeq, first.seq)
            }
        }
    }

    private func buildSnapshot() -> NEExtensionStatusSnapshot {
        let mem = XPCConnectionHelper.currentProcessMemoryBytes()
        return lock.withLock {
            NEExtensionStatusSnapshot(
                state: filterState,
                statusDetail: statusDetail,
                extensionPID: ProcessInfo.processInfo.processIdentifier,
                totalFlowsObserved: totalFlowsObserved,
                flowsWithHostname: flowsWithHostname,
                flowsWithoutHostname: flowsWithoutHostname,
                authenticatedXPCConnections: authenticatedXPCConnections,
                residentBytes: mem.resident,
                physicalFootprintBytes: mem.footprint,
                recentFlows: Array(flowBuffer.suffix(12).reversed()),
                policyVersion: NSXPCConnection.current().flatMap { protectedPolicies[$0.effectiveUserIdentifier]?.policyVersion },
                destinationBlockingActive: NSXPCConnection.current().flatMap { protectedPolicies[$0.effectiveUserIdentifier] }.map { $0.globalProtectionActive && $0.trustedDestinations.contains { $0.isEnabled && $0.action == .block } },
                instanceID: instanceID
            )
        }
    }

    private func drainBatch(sinceSeq: UInt64) -> NEFlowBatch {
        let mem = XPCConnectionHelper.currentProcessMemoryBytes()
        return lock.withLock {
            let delta = flowBuffer.filter { $0.seq > sinceSeq }
            let droppedBefore = (sinceSeq > 0 && sinceSeq + 1 < lowestRetainedSeq) ? lowestRetainedSeq : nil
            let snap = NEExtensionStatusSnapshot(
                state: filterState,
                statusDetail: statusDetail,
                extensionPID: ProcessInfo.processInfo.processIdentifier,
                totalFlowsObserved: totalFlowsObserved,
                flowsWithHostname: flowsWithHostname,
                flowsWithoutHostname: flowsWithoutHostname,
                authenticatedXPCConnections: authenticatedXPCConnections,
                residentBytes: mem.resident,
                physicalFootprintBytes: mem.footprint,
                recentFlows: Array(flowBuffer.suffix(12).reversed()),
                policyVersion: NSXPCConnection.current().flatMap { protectedPolicies[$0.effectiveUserIdentifier]?.policyVersion },
                destinationBlockingActive: NSXPCConnection.current().flatMap { protectedPolicies[$0.effectiveUserIdentifier] }.map { $0.globalProtectionActive && $0.trustedDestinations.contains { $0.isEnabled && $0.action == .block } },
                instanceID: instanceID
            )
            return NEFlowBatch(
                snapshot: snap,
                nextSeq: nextSeq &- 1,
                droppedBeforeSeq: droppedBefore,
                flows: delta
            )
        }
    }

    private func encodeJSON<T: Encodable>(_ value: T, reply: @escaping (Data?, NSError?) -> Void) {
        do {
            reply(try encoder.encode(value), nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    private static func procPath(pid: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        let len = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard len > 0 else { return nil }
        return String(cString: buf)
    }

    private static func describeEndpoint(_ flow: NEFilterSocketFlow) -> String? {
        if #available(macOS 15.0, *), let endpoint = flow.remoteFlowEndpoint {
            switch endpoint {
            case .hostPort(let host, let port):
                let address = String(describing: host)
                return address.contains(":") ? "[\(address)]:\(port)" : "\(address):\(port)"
            case .service(let name, let type, let domain, _):
                return "\(name).\(type).\(domain)"
            case .unix(let path):
                return path
            default:
                return "\(endpoint)"
            }
        }
        if let host = flow.remoteEndpoint as? NWHostEndpoint {
            return host.hostname.contains(":") ? "[\(host.hostname)]:\(host.port)" : "\(host.hostname):\(host.port)"
        }
        return nil
    }
}

/// Phase 5C observation-only `NEFilterDataProvider` delivering agent-scoped socket flows,
/// byte counts, and durations with audit token attribution and remote hostname resolution.
@objc(AgentStatsFilterDataProvider)
final class AgentStatsFilterDataProvider: NEFilterDataProvider {
    private let logger = Logger(subsystem: SystemExtensionConstants.neBundleID, category: "filter")
    private var configurationObservation: NSKeyValueObservation?

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        // Network Extension otherwise bypasses loopback even when its default action is filterData.
        let loopbackRules = [("127.0.0.1", 8), ("::1", 128)].map { address, prefix in
            let rule: NENetworkRule
            if #available(macOS 15.0, *) {
                rule = NENetworkRule(destinationNetworkEndpoint: .hostPort(host: NWEndpoint.Host(address), port: .any), prefix: prefix, protocol: .any)
            } else {
                rule = NENetworkRule(destinationNetwork: NWHostEndpoint(hostname: address, port: "0"), prefix: prefix, protocol: .any)
            }
            return NEFilterRule(networkRule: rule, action: .filterData)
        }
        apply(NEFilterSettings(rules: loopbackRules, defaultAction: .filterData)) { [weak self] error in
            if let error { completionHandler(error); return }
            guard let self else { completionHandler(CocoaError(.xpcConnectionInterrupted)); return }
            NEObservationBridge.shared.markStarted()
            self.configurationObservation = self.observe(\.filterConfiguration, options: [.initial, .new]) { provider, _ in
                NEObservationBridge.shared.applyPolicyConfiguration(provider.filterConfiguration)
            }
            self.logger.info("AgentStatsFilterDataProvider started.")
            completionHandler(nil)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        configurationObservation?.invalidate()
        configurationObservation = nil
        NEObservationBridge.shared.markStopped(reason: reason)
        logger.info("AgentStatsFilterDataProvider stopped (reason: \(reason.rawValue)).")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        if let socketFlow = flow as? NEFilterSocketFlow, NEObservationBridge.shared.blockSocketFlow(socketFlow) {
            return .drop()
        }
        if let socketFlow = flow as? NEFilterSocketFlow, NEObservationBridge.shared.needsDestinationInspection(socketFlow) {
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 1)
        }
        if let socketFlow = flow as? NEFilterSocketFlow,
           NEObservationBridge.shared.observeSocketFlow(socketFlow) {
            let verdict = NEFilterNewFlowVerdict.allow()
            verdict.shouldReport = true
            verdict.statisticsReportFrequency = .low
            return verdict
        }
        return .allow()
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow else { return .allow() }
        if NEObservationBridge.shared.blockSocketFlow(socketFlow) { return .drop() }
        let verdict = NEFilterDataVerdict.allow()
        if NEObservationBridge.shared.observeSocketFlow(socketFlow) {
            verdict.shouldReport = true
            verdict.statisticsReportFrequency = .low
        }
        return verdict
    }

    override func handle(_ report: NEFilterReport) {
        NEObservationBridge.shared.observeFlowReport(report)
    }
}

NEProvider.startSystemExtensionMode()
NEObservationBridge.shared.startXPC()
dispatchMain()
