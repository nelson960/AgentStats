import AgentStatsCore
import Darwin
import Dispatch
import EndpointSecurity
import Foundation
import OSLog

/// Phase 5C observation-only Endpoint Security system extension.
/// Tracks exact `(pid, pidVersion)` agent process lineage, captures short-lived `exec`/`exit`
/// executions, extended filesystem operations/permissions, and security/tamper events strictly for
/// tracked agent trees (and interference targeting AgentStats), serving cursor-based delta batches
/// over an authenticated XPC Mach service.
final class ESObservationDaemon: NSObject, NSXPCListenerDelegate, AgentStatsESXPCProtocol, @unchecked Sendable {
    private struct ProcessIdentity: Hashable {
        let pid: Int32
        let pidVersion: Int32
    }

    private struct TrackedProcess {
        let userID: uid_t
        let pid: Int32
        let pidVersion: Int32
        let parentPID: Int32
        let parentPIDVersion: Int32
        let rootPID: Int32
        let rootPIDVersion: Int32
        let agent: AgentKind
        let executablePath: String
        let startedAtMs: Int64
        var lastSeenAtMs: Int64
        var fileIOEnrolled = false
    }

    private struct RecentExitAttribution {
        let userID: uid_t
        let agent: AgentKind
        let rootPID: Int32
        let rootPIDVersion: Int32
        let expiresAtMs: Int64
    }

    private struct CoalesceKey: Hashable {
        let userID: uid_t
        let pid: Int32
        let pidVersion: Int32
        let operation: String
        let path: String
    }

    private final class UserState {
        var nextSeq: UInt64 = 1
        var totalEventsReceived: UInt64 = 0
        var forkCount: UInt64 = 0
        var execCount: UInt64 = 0
        var exitCount: UInt64 = 0
        var fileEventsObserved: UInt64 = 0
        var securityEventsObserved: UInt64 = 0
        var shortLivedProcessesObserved: UInt64 = 0
        var authenticatedXPCConnections: UInt64 = 0
        var homeDirectory: String?
        var sensitivePatterns: [String] = []
        var preparedPatterns: [ProtectedPaths.PreparedPattern] = []

        func allocateSequence() -> UInt64 {
            defer { nextSeq &+= 1 }
            return nextSeq
        }
    }

    private let logger = Logger(subsystem: SystemExtensionConstants.esBundleID, category: "es")
    private let lock = NSLock()
    private let esLifecycleLock = NSLock()
    private let encoder = JSONEncoder()
    private var listener: NSXPCListener?

    private var lifecycleClient: OpaquePointer?
    private var fileIOClient: OpaquePointer?
    private var authorizationClient: OpaquePointer?
    private let protectedAuthority = EndpointPolicyAuthority()
    private var authorizationRules: [uid_t: OSFileAuthorizationPolicy] = [:]
    private var clientState: ESClientHealthState = .failed
    private var statusDetail: String = "Initializing Endpoint Security client…"
    private var lastESAttemptDate: Date?
    private var didLogFirstEvent = false

    private var users: [uid_t: UserState] = [:]
    private var lastGlobalSeqNum: UInt64?
    private var lastSeqNumByEventType: [UInt32: UInt64] = [:]
    private var ioLastGlobalSeqNum: UInt64?
    private var ioLastSeqNumByEventType: [UInt32: UInt64] = [:]
    private var sequenceDropCount: UInt64 = 0
    // Bounded lineage & cursor-indexed delta ring buffers (max 4096 each)
    private var trackedByPID: [Int32: TrackedProcess] = [:]
    private var recentlyExited: [ProcessIdentity: RecentExitAttribution] = [:]
    private var processBuffer = UserObservationBuffer<ESProcessObservation>(capacity: maxBufferSize)
    private var fileBuffer = UserObservationBuffer<ESFileObservation>(capacity: maxBufferSize)
    private var securityBuffer = UserObservationBuffer<ESSystemSecurityObservation>(capacity: maxBufferSize)
    private var recentFileCoalesce: [CoalesceKey: Int64] = [:]
    private let ownPID = ProcessInfo.processInfo.processIdentifier
    private let instanceID = UUID()

    // CS_VALID from <sys/codesign.h> is not imported into Swift by the macOS SDK.
    private static let codeSignatureValid: UInt32 = 0x00000001
    private static let maxBufferSize = 4096
    private static let maxTrackedProcesses = 4096
    private static let maxRecentExits = 1024

    private func userStateLocked(_ userID: uid_t) -> UserState {
        if let state = users[userID] { return state }
        let state = UserState()
        users[userID] = state
        return state
    }

    func start() {
        let machListener = NSXPCListener(machServiceName: SystemExtensionConstants.esMachServiceName)
        machListener.delegate = self
        listener = machListener
        protectedAuthority.restore()
        refreshClients()
        machListener.resume()
        logger.info("ES observation XPC listener started on \(SystemExtensionConstants.esMachServiceName, privacy: .public)")
    }

    // MARK: - NSXPCListenerDelegate

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        let uid = newConnection.effectiveUserIdentifier
        guard uid != 0 else { return false }
        XPCConnectionHelper.configureIncomingHostConnection(newConnection)
        newConnection.exportedInterface = NSXPCInterface(with: AgentStatsESXPCProtocol.self)
        newConnection.exportedObject = self
        lock.withLock {
            userStateLocked(uid).authenticatedXPCConnections &+= 1
        }
        newConnection.resume()
        return true
    }

    // MARK: - AgentStatsESXPCProtocol

    func fetchProtectedPolicy(reply: @escaping (Data?, NSError?) -> Void) {
        do {
            guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier, uid != 0 else {
                throw CocoaError(.fileReadNoPermission)
            }
            if let policy = try protectedAuthority.read(for: uid) { encodeJSON(policy, reply: reply) }
            else { reply(nil, nil) }
        } catch { reply(nil, error as NSError) }
    }

    func commitProtectedPolicy(_ update: Data, reply: @escaping (Data?, NSError?) -> Void) {
        do {
            guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier, uid != 0,
                  update.count <= 1_048_576 else { throw CocoaError(.fileWriteNoPermission) }
            let request = try JSONDecoder().decode(ESProtectedPolicyUpdate.self, from: update)
            let saved = try protectedAuthority.commit(request, for: uid)
            guard refreshAuthorizationClient() else {
                throw NSError(
                    domain: "com.agentstats.es",
                    code: 5,
                    userInfo: [NSLocalizedDescriptionKey: "Saved policy v\(saved.policyVersion), but Endpoint Security could not activate its authorization client."]
                )
            }
            encodeJSON(saved, reply: reply)
        } catch { reply(nil, error as NSError) }
    }

    func fetchStatus(reply: @escaping (Data?, NSError?) -> Void) {
        guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier, uid != 0 else {
            reply(nil, CocoaError(.fileReadNoPermission) as NSError)
            return
        }
        autoRecheckIfMissingFDA()
        encodeJSON(buildSnapshot(for: uid), reply: reply)
    }

    func recheckClient(reply: @escaping (Data?, NSError?) -> Void) {
        guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier, uid != 0 else {
            reply(nil, CocoaError(.fileReadNoPermission) as NSError)
            return
        }
        refreshClients()
        encodeJSON(buildSnapshot(for: uid), reply: reply)
    }

    func fetchObservations(sinceSeq: UInt64, seedsData: Data?, reply: @escaping (Data?, NSError?) -> Void) {
        guard let uid = NSXPCConnection.current()?.effectiveUserIdentifier, uid != 0 else {
            reply(nil, CocoaError(.fileReadNoPermission) as NSError)
            return
        }
        autoRecheckIfMissingFDA()
        if let seedsData {
            guard seedsData.count <= 1_048_576 else {
                reply(nil, CocoaError(.fileReadTooLarge) as NSError)
                return
            }
            if let bundle = try? JSONDecoder().decode(ESObservationSeedBundle.self, from: seedsData) {
                do {
                    let cachedHome = lock.withLock { users[uid]?.homeDirectory }
                    let home = try cachedHome ?? protectedAuthority.homeDirectory(for: uid).path
                    let changed = lock.withLock { users[uid]?.sensitivePatterns != bundle.sensitivePatterns || users[uid]?.homeDirectory != home }
                    if changed {
                        let homeURL = URL(fileURLWithPath: home, isDirectory: true)
                        let prepared = bundle.sensitivePatterns.compactMap { ProtectedPaths.preparePattern($0, homeDirectory: homeURL) }
                        lock.withLock {
                            let state = userStateLocked(uid)
                            state.homeDirectory = home
                            state.sensitivePatterns = bundle.sensitivePatterns
                            state.preparedPatterns = prepared
                        }
                    }
                    applyTrackedSeeds(bundle.seeds, for: uid)
                } catch {
                    reply(nil, error as NSError)
                    return
                }
            } else if let seeds = try? JSONDecoder().decode([ESTrackedProcessSeed].self, from: seedsData) {
                applyTrackedSeeds(seeds, for: uid)
            } else {
                reply(nil, CocoaError(.fileReadCorruptFile) as NSError)
                return
            }
        }
        let batch = drainBatch(sinceSeq: sinceSeq, for: uid)
        encodeJSON(batch, reply: reply)
    }

    private func autoRecheckIfMissingFDA() {
        let shouldAutoRecheck: Bool = lock.withLock {
            guard lifecycleClient == nil, clientState == .missingFullDiskAccess else { return false }
            if let last = lastESAttemptDate, Date().timeIntervalSince(last) < 2.0 {
                return false
            }
            return true
        }
        if shouldAutoRecheck {
            refreshClients(quietIfSameError: true)
        }
    }

    private func encodeJSON<T: Encodable>(_ value: T, reply: @escaping (Data?, NSError?) -> Void) {
        do {
            reply(try encoder.encode(value), nil)
        } catch {
            reply(nil, error as NSError)
        }
    }

    // MARK: - Endpoint Security Clients (Observation-Only)

    private func refreshClients(quietIfSameError: Bool = false) {
        esLifecycleLock.withLock {
            ensureESClientStarted(quietIfSameError: quietIfSameError)
            refreshAuthorizationClientLocked()
        }
    }

    private func ensureESClientStarted(quietIfSameError: Bool) {

        let (alreadyActive, previousState) = lock.withLock {
            let active = lifecycleClient != nil
            lastESAttemptDate = Date()
            return (active, clientState)
        }
        if alreadyActive {
            // Creating a fresh, unsubscribed client checks the current TCC grant.
            var probe: OpaquePointer?
            let result = es_new_client(&probe) { _, _ in }
            if result == ES_NEW_CLIENT_RESULT_SUCCESS, let probe {
                es_delete_client(probe)
                lock.withLock {
                    clientState = .active
                    statusDetail = fileIOClient != nil
                        ? "Observation-only process, filesystem, I/O & system-security telemetry active."
                        : "Observation-only process, filesystem & system-security telemetry active."
                }
            } else if result == ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED {
                let clients = lock.withLock {
                    let clients = [lifecycleClient, fileIOClient, authorizationClient].compactMap { $0 }
                    lifecycleClient = nil
                    fileIOClient = nil
                    authorizationClient = nil
                    authorizationRules = [:]
                    clientState = .missingFullDiskAccess
                    statusDetail = "Grant Full Disk Access to AgentStats Endpoint Security in Privacy & Security."
                    lastGlobalSeqNum = nil
                    lastSeqNumByEventType.removeAll()
                    ioLastGlobalSeqNum = nil
                    ioLastSeqNumByEventType.removeAll()
                    return clients
                }
                for client in clients { es_delete_client(client) }
                lock.withLock {
                    trackedByPID.removeAll()
                    recentlyExited.removeAll()
                }
            } else {
                lock.withLock {
                    clientState = .failed
                    statusDetail = "Unable to verify Endpoint Security access (code \(result.rawValue))."
                }
            }
            return
        }

        var lcClient: OpaquePointer?
        let result = es_new_client(&lcClient) { [weak self] _, message in
            self?.handleESMessage(message, isFileIOClient: false)
        }

        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let lcClient else {
            let mapped: (ESClientHealthState, String) = {
                switch result {
                case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
                    return (.missingFullDiskAccess, "Grant Full Disk Access to AgentStats Endpoint Security in Privacy & Security.")
                case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
                    return (.missingEntitlement, "Binary lacks com.apple.developer.endpoint-security.client entitlement or matching profile.")
                case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
                    return (.failed, "Endpoint Security requires root System Extension execution.")
                case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
                    return (.failed, "Too many concurrent Endpoint Security clients.")
                default:
                    return (.failed, "es_new_client failed with code \(result.rawValue).")
                }
            }()
            lock.withLock {
                self.clientState = mapped.0
                self.statusDetail = mapped.1
            }
            if !quietIfSameError || previousState != mapped.0 {
                logger.error("es_new_client failed: \(mapped.1, privacy: .public)")
            }
            return
        }

        var lifecycleEvents: [es_event_type_t] = [
            // Process lifecycle
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_EXIT,
            // Filesystem structure, permissions, attributes & alternate mutations
            ES_EVENT_TYPE_NOTIFY_CREATE,
            ES_EVENT_TYPE_NOTIFY_RENAME,
            ES_EVENT_TYPE_NOTIFY_UNLINK,
            ES_EVENT_TYPE_NOTIFY_SETMODE,
            ES_EVENT_TYPE_NOTIFY_SETOWNER,
            ES_EVENT_TYPE_NOTIFY_SETFLAGS,
            ES_EVENT_TYPE_NOTIFY_SETACL,
            ES_EVENT_TYPE_NOTIFY_SETEXTATTR,
            ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR,
            ES_EVENT_TYPE_NOTIFY_TRUNCATE,
            ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA,
            ES_EVENT_TYPE_NOTIFY_CLONE,
            // Persistence, privileges, Gatekeeper & anti-tamper / IPC
            ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD,
            ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE,
            ES_EVENT_TYPE_NOTIFY_SUDO,
            ES_EVENT_TYPE_NOTIFY_SU,
            ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION,
            ES_EVENT_TYPE_NOTIFY_SIGNAL,
            ES_EVENT_TYPE_NOTIFY_GET_TASK,
            ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED,
            ES_EVENT_TYPE_NOTIFY_XPC_CONNECT
        ]
        if #available(macOS 15.0, *) {
            lifecycleEvents.append(ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE)
        }
        if #available(macOS 15.4, *) {
            lifecycleEvents.append(ES_EVENT_TYPE_NOTIFY_TCC_MODIFY)
        }

        let subResult = lifecycleEvents.withUnsafeBufferPointer { buf in
            es_subscribe(lcClient, buf.baseAddress!, UInt32(buf.count))
        }
        guard subResult == ES_RETURN_SUCCESS else {
            es_delete_client(lcClient)
            lock.withLock {
                self.clientState = .failed
                self.statusDetail = "es_subscribe failed for lifecycle/file/security events."
            }
            logger.error("es_subscribe failed for lifecycle client.")
            return
        }

        // Mute high-churn system prefixes for file mutations while keeping `/private/var/folders/` unmuted
        // so `$TMPDIR` scripts and staging writes by tracked agents remain observable.
        let fileMutationEvents: [es_event_type_t] = [
            ES_EVENT_TYPE_NOTIFY_CREATE,
            ES_EVENT_TYPE_NOTIFY_RENAME,
            ES_EVENT_TYPE_NOTIFY_UNLINK,
            ES_EVENT_TYPE_NOTIFY_SETMODE,
            ES_EVENT_TYPE_NOTIFY_SETOWNER,
            ES_EVENT_TYPE_NOTIFY_SETFLAGS,
            ES_EVENT_TYPE_NOTIFY_SETACL,
            ES_EVENT_TYPE_NOTIFY_SETEXTATTR,
            ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR,
            ES_EVENT_TYPE_NOTIFY_TRUNCATE,
            ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA,
            ES_EVENT_TYPE_NOTIFY_CLONE
        ]
        for prefix in ["/System/", "/private/var/db/", "/private/var/log/", "/Library/Caches/", "/Library/Logs/"] {
            _ = prefix.withCString { cPath in
                fileMutationEvents.withUnsafeBufferPointer { evBuf in
                    es_mute_path_events(lcClient, cPath, ES_MUTE_PATH_TYPE_PREFIX, evBuf.baseAddress!, evBuf.count)
                }
            }
        }

        // Secondary inverted-process client for OPEN/CLOSE/MMAP strictly on tracked agent PIDs.
        var ioClient: OpaquePointer?
        let ioResult = es_new_client(&ioClient) { [weak self] _, message in
            self?.handleESMessage(message, isFileIOClient: true)
        }
        if ioResult == ES_NEW_CLIENT_RESULT_SUCCESS, let validIO = ioClient {
            let inverted = es_invert_muting(validIO, ES_MUTE_INVERSION_TYPE_PROCESS)
            let ioEvents: [es_event_type_t] = [
                ES_EVENT_TYPE_NOTIFY_OPEN,
                ES_EVENT_TYPE_NOTIFY_CLOSE,
                ES_EVENT_TYPE_NOTIFY_MMAP
            ]
            let ioSub = ioEvents.withUnsafeBufferPointer { buf in
                es_subscribe(validIO, buf.baseAddress!, UInt32(buf.count))
            }
            if inverted == ES_RETURN_SUCCESS, ioSub == ES_RETURN_SUCCESS {
                ioClient = validIO
            } else {
                es_delete_client(validIO)
                ioClient = nil
                logger.warning("Secondary ES file I/O client unavailable; continuing with primary client coverage.")
            }
        } else {
            ioClient = nil
        }

        lock.withLock {
            self.lifecycleClient = lcClient
            self.fileIOClient = ioClient
            self.clientState = .active
            self.statusDetail = ioClient != nil
                ? "Observation-only process, filesystem, I/O & system-security telemetry active."
                : "Observation-only process, filesystem & system-security telemetry active."
        }
        let pending = lock.withLock { trackedByPID.values.filter { !$0.fileIOEnrolled }.map(\.pid) }
        enrollFileIO(pending.compactMap { XPCConnectionHelper.liveAuditToken(forPID: $0) })
        logger.info("Endpoint Security 5C.4A observation active (fileIOClient=\(ioClient != nil)).")
    }

    // MARK: - Non-waivable filesystem authorization

    @discardableResult
    private func refreshAuthorizationClient() -> Bool {
        esLifecycleLock.withLock { refreshAuthorizationClientLocked() }
    }

    @discardableResult
    private func refreshAuthorizationClientLocked() -> Bool {
        let proposed = protectedAuthority.snapshot().filter { !$0.value.rules.isEmpty }
        let (oldClient, unchanged, ready) = lock.withLock {
            (authorizationClient, authorizationRules == proposed, clientState == .active)
        }
        if ready && unchanged && (oldClient != nil || proposed.isEmpty) { return true }
        if !ready || proposed.isEmpty {
            lock.withLock { authorizationClient = nil; authorizationRules = [:] }
            if let oldClient { es_delete_client(oldClient) }
            return proposed.isEmpty
        }

        // Target-path inversion keeps authorization off the rest of the system's file I/O.
        let selected = proposed.values.flatMap(\.rules)
        let processEvents = selected.contains { $0.operations.contains(.process) }
            ? [ES_EVENT_TYPE_AUTH_SIGNAL, ES_EVENT_TYPE_AUTH_GET_TASK, ES_EVENT_TYPE_AUTH_GET_TASK_READ, ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME] : []
        let events = [ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_RENAME,
                      ES_EVENT_TYPE_AUTH_UNLINK, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_EXEC,
                      ES_EVENT_TYPE_AUTH_LINK, ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE,
                      ES_EVENT_TYPE_AUTH_EXCHANGEDATA, ES_EVENT_TYPE_AUTH_SETMODE, ES_EVENT_TYPE_AUTH_SETOWNER,
                      ES_EVENT_TYPE_AUTH_SETFLAGS, ES_EVENT_TYPE_AUTH_SETACL, ES_EVENT_TYPE_AUTH_SETEXTATTR,
                      ES_EVENT_TYPE_AUTH_DELETEEXTATTR] + processEvents
        var client: OpaquePointer?
        let result = es_new_client(&client) { [weak self] client, message in
            if message.pointee.action_type == ES_ACTION_TYPE_NOTIFY {
                // Fork notification and authorization must use the same ordered stream.
                if message.pointee.event_type == ES_EVENT_TYPE_NOTIFY_FORK {
                    self?.handleFork(msg: message.pointee, nowMs: Int64(Date().timeIntervalSince1970 * 1000))
                }
                return
            }
            guard let self else {
                if message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
                    es_respond_flags_result(client, message, UInt32.max, false)
                } else { es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false) }
                return
            }
            self.handleAuthorization(client: client, message: message)
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let client else {
            logger.error("Unable to create Endpoint Security authorization client: \(result.rawValue)")
            lock.withLock { authorizationClient = nil; authorizationRules = [:] }
            if let oldClient { es_delete_client(oldClient) }
            return false
        }
        let inverted = es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS && es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS
        let muted = inverted && selected.allSatisfy { rule in
            rule.path.withCString { path in
                es_mute_path(client, path, rule.subtree ? ES_MUTE_PATH_TYPE_TARGET_PREFIX : ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS
            }
        }
        // A rename of an ancestor can remove a protected literal path without touching its inode.
        var ancestorPaths = Set<String>()
        for rule in selected where rule.operations.contains(.delete) {
            var parent = URL(fileURLWithPath: rule.path).deletingLastPathComponent().path
            while parent != "/" && !parent.isEmpty {
                ancestorPaths.insert(parent)
                parent = URL(fileURLWithPath: parent).deletingLastPathComponent().path
            }
        }
        let ancestorEvents = [ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK]
        let ancestorsMuted = muted && ancestorEvents.withUnsafeBufferPointer { buffer in
            ancestorPaths.allSatisfy { ancestor in
                ancestor.withCString { path in
                    es_mute_path_events(client, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL, buffer.baseAddress!, buffer.count) == ES_RETURN_SUCCESS
                }
            }
        }
        // Component identity is signed, so process protection must also work after app relocation.
        let processTargets = ancestorsMuted && (processEvents.isEmpty || processEvents.withUnsafeBufferPointer { buffer in
            "/".withCString { path in
                es_mute_path_events(client, path, ES_MUTE_PATH_TYPE_TARGET_PREFIX, buffer.baseAddress!, buffer.count) == ES_RETURN_SUCCESS
            }
        })
        let subscribed = processTargets && events.withUnsafeBufferPointer { es_subscribe(client, $0.baseAddress!, UInt32($0.count)) == ES_RETURN_SUCCESS }
        guard subscribed else {
            es_delete_client(client)
            logger.error("Unable to subscribe to scoped Endpoint Security authorization events.")
            // Do not continue enforcing an outdated policy after a configuration failure.
            lock.withLock { authorizationClient = nil; authorizationRules = [:] }
            if let oldClient { es_delete_client(oldClient) }
            return false
        }
        lock.withLock { authorizationRules = proposed; authorizationClient = client }
        if let oldClient { es_delete_client(oldClient) }
        return true
    }

    private func handleAuthorization(client: OpaquePointer, message: UnsafePointer<es_message_t>) {
        let msg = message.pointee
        let process = (msg.event_type == ES_EVENT_TYPE_AUTH_SIGNAL && msg.version >= 9 ? msg.event.signal.instigator?.pointee : nil) ?? msg.process.pointee
        let pid = audit_token_to_pid(process.audit_token)
        let version = audit_token_to_pidversion(process.audit_token)
        let uid = audit_token_to_ruid(process.audit_token)
        let signingID = Self.optionalESString(process.signing_id)
        let signedComponent = Self.isSignedComponent(process)
        let isForwarder = signedComponent && signingID == "event-forwarder"
        let trustedComponent = signedComponent && !isForwarder
        let processTarget = authorizationProcessTarget(msg)
        var denied: (rule: OSFileAuthorizationPolicy.Rule, path: String, operation: RuleOperation, agent: AgentKind, version: Int)?
        if uid != 0 && !trustedComponent && pid != ownPID {
            let policy = lock.withLock { clientState == .active ? authorizationRules[uid] : nil }
            let componentTarget = processTarget.map(Self.isSignedComponent) ?? false
            let targets = authorizationTargets(msg)
            let relevantTargets = policy.map { policy in
                targets.filter { path, operation in
                    (componentTarget && operation == .process) || policy.rules.contains { $0.matchesResource(path: path, operation: operation) }
                }
            } ?? []
            let trackedAgent: AgentKind? = lock.withLock {
                guard !relevantTargets.isEmpty else { return nil }
                let actorPath = Self.esString(process.executable.pointee.path)
                let tracked = trackedByPID[pid].flatMap { $0.userID == uid && $0.pidVersion == version ? $0 : nil }
                // The new executable can issue AUTH before its EXEC notification updates inherited lineage.
                if let direct = ProcessMonitor.classifyAgent(name: URL(fileURLWithPath: actorPath).lastPathComponent,
                                                             executablePath: actorPath, commandLine: nil) {
                    return direct
                }
                if let tracked { return tracked.agent }
                if msg.version >= 4 {
                    let parent = process.parent_audit_token
                    if let lineage = attributionFromTokenLocked(parent, for: uid, nowMs: Int64(Date().timeIntervalSince1970 * 1000)) {
                        return lineage.agent
                    }
                    if msg.event_type == ES_EVENT_TYPE_AUTH_EXEC {
                        let targetParent = msg.event.exec.target.pointee.parent_audit_token
                        if let lineage = attributionFromTokenLocked(targetParent, for: uid, nowMs: Int64(Date().timeIntervalSince1970 * 1000)) {
                            return lineage.agent
                        }
                    }
                }
                return nil
            }
            if let policy, !relevantTargets.isEmpty {
                let agent = trackedAgent ?? verifiedAuthorizationAgent(msg, actor: process, userID: uid)
                if let agent {
                    for (path, operation) in relevantTargets {
                        if isForwarder && policy.allowsForwarderWrite(path: path, operation: operation) { continue }
                        if let rule = policy.matchingRule(path: path, agent: agent, operation: operation) ??
                            (componentTarget && operation == .process ? policy.matchingComponentProtectionRule(agent: agent) : nil) {
                            denied = (rule, path, operation, agent, policy.version)
                            break
                        }
                    }
                }
            }
        }
        let response: es_respond_result_t
        if msg.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            response = es_respond_flags_result(client, message, denied == nil ? UInt32.max : 0, false)
        } else {
            response = es_respond_auth_result(client, message, denied == nil ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
        }
        if let denied, response == ES_RESPOND_RESULT_SUCCESS {
            let now = Int64(Date().timeIntervalSince1970 * 1000)
            let detail: String
            switch msg.event_type {
            case ES_EVENT_TYPE_AUTH_SIGNAL: detail = "Endpoint Security denied signal \(msg.event.signal.sig)"
            case ES_EVENT_TYPE_AUTH_GET_TASK: detail = "Endpoint Security denied task port access"
            case ES_EVENT_TYPE_AUTH_GET_TASK_READ: detail = "Endpoint Security denied task read access"
            case ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME: detail = "Endpoint Security denied process suspend/resume"
            default: detail = "Endpoint Security denied \(denied.operation.rawValue)"
            }
            lock.withLock {
                let state = userStateLocked(uid)
                let seq = state.allocateSequence()
                state.securityEventsObserved &+= 1
                securityBuffer.append(ESSystemSecurityObservation(
                    seq: seq, timestampMs: now, kind: "auth_denied", pid: pid, pidVersion: version,
                    targetPID: processTarget.map { audit_token_to_pid($0.audit_token) },
                    agent: denied.agent.rawValue, actorPath: Self.esString(process.executable.pointee.path),
                    targetPathOrService: processTarget.map { audit_token_to_ruid($0.audit_token) != uid } == true
                        ? "Protected process PID \(processTarget.map { audit_token_to_pid($0.audit_token) } ?? 0)" : denied.path,
                    detail: detail, signingID: signingID,
                    authorizationRuleID: denied.rule.id, authorizationOperation: denied.operation, authorizationPolicyVersion: denied.version,
                    authorizationEventID: UUID()
                ), for: uid, sequence: seq)
            }
        } else if response != ES_RESPOND_RESULT_SUCCESS {
            logger.error("Endpoint Security authorization response failed: \(response.rawValue)")
        }
    }

    private static func isSignedComponent(_ process: es_process_t) -> Bool {
        guard optionalESString(process.team_id) == SystemExtensionConstants.teamID,
              process.codesigning_flags & codeSignatureValid != 0 else { return false }
        return [SystemExtensionConstants.hostBundleID, SystemExtensionConstants.esBundleID, SystemExtensionConstants.neBundleID, "event-forwarder"].contains(optionalESString(process.signing_id) ?? "")
    }

    private func verifiedAuthorizationAgent(_ msg: es_message_t, actor: es_process_t, userID: uid_t) -> AgentKind? {
        // AUTH can precede NOTIFY_FORK for posix_spawn. Query live ancestry outside the ES lock.
        guard msg.version >= 3, mach_absolute_time() < msg.deadline else { return nil }
        let deadline = DispatchTime.now().uptimeNanoseconds + 10_000_000
        var candidates = [actor]
        if msg.event_type == ES_EVENT_TYPE_AUTH_EXEC { candidates.append(msg.event.exec.target.pointee) }
        for candidate in candidates {
            guard mach_absolute_time() < msg.deadline, DispatchTime.now().uptimeNanoseconds < deadline else { return nil }
            let pid = audit_token_to_pid(candidate.audit_token)
            let birth = candidate.start_time
            if birth.tv_sec > 0, birth.tv_usec >= 0,
               let agent = ProcessMonitor.verifiedAgentLineage(
                startPID: pid, userID: userID,
                expectedBirth: (UInt64(birth.tv_sec), UInt64(birth.tv_usec)),
                expectedParentPID: msg.version >= 4 ? audit_token_to_pid(candidate.parent_audit_token) : candidate.ppid,
                deadlineUptime: deadline
               ) { return agent }
            if msg.version >= 4 {
                let parent = candidate.parent_audit_token
                if let agent = ProcessMonitor.verifiedAgentLineage(startPID: audit_token_to_pid(parent), userID: userID,
                                                                   expectedVersion: audit_token_to_pidversion(parent), deadlineUptime: deadline) { return agent }
            }
        }
        return nil
    }

    private func authorizationProcessTarget(_ msg: es_message_t) -> es_process_t? {
        switch msg.event_type {
        case ES_EVENT_TYPE_AUTH_SIGNAL:
            guard msg.event.signal.sig != 0 else { return nil }
            return msg.event.signal.target.pointee
        case ES_EVENT_TYPE_AUTH_GET_TASK: return msg.event.get_task.target.pointee
        case ES_EVENT_TYPE_AUTH_GET_TASK_READ: return msg.event.get_task_read.target.pointee
        case ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME: return msg.event.proc_suspend_resume.target?.pointee
        default: return nil
        }
    }

    private func authorizationTargets(_ msg: es_message_t) -> [(String, RuleOperation)] {
        func path(_ file: UnsafePointer<es_file_t>) -> String? {
            guard !file.pointee.path_truncated else { return nil }
            return Self.esString(file.pointee.path)
        }
        func single(_ file: UnsafePointer<es_file_t>, _ operation: RuleOperation) -> [(String, RuleOperation)] {
            path(file).map { [($0, operation)] } ?? []
        }
        func destination(_ directory: UnsafePointer<es_file_t>, _ filename: es_string_token_t) -> String? {
            path(directory).map { $0 + ($0.hasSuffix("/") ? "" : "/") + Self.esString(filename) }
        }
        switch msg.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            let event = msg.event.open
            var targets: [(String, RuleOperation)] = []
            if event.fflag & FREAD != 0 { targets += single(event.file, .read) }
            if event.fflag & FWRITE != 0 { targets += single(event.file, .write) }
            return targets
        case ES_EVENT_TYPE_AUTH_CREATE:
            let event = msg.event.create
            if event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE { return single(event.destination.existing_file, .write) }
            if event.destination_type == ES_DESTINATION_TYPE_NEW_PATH {
                return destination(event.destination.new_path.dir, event.destination.new_path.filename).map { [($0, .write)] } ?? []
            }
            return []
        case ES_EVENT_TYPE_AUTH_RENAME:
            let event = msg.event.rename
            var targets = single(event.source, .delete) + single(event.source, .write)
            if event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                targets += single(event.destination.existing_file, .write) + single(event.destination.existing_file, .delete)
            } else if event.destination_type == ES_DESTINATION_TYPE_NEW_PATH,
                      let target = destination(event.destination.new_path.dir, event.destination.new_path.filename) {
                targets.append((target, .write))
            }
            return targets
        case ES_EVENT_TYPE_AUTH_UNLINK: return single(msg.event.unlink.target, .delete)
        case ES_EVENT_TYPE_AUTH_TRUNCATE: return single(msg.event.truncate.target, .write)
        case ES_EVENT_TYPE_AUTH_LINK:
            let event = msg.event.link
            return single(event.source, .write) + single(event.source, .read) +
                (destination(event.target_dir, event.target_filename).map { [($0, .write)] } ?? [])
        case ES_EVENT_TYPE_AUTH_CLONE:
            let event = msg.event.clone
            return single(event.source, .read) + (destination(event.target_dir, event.target_name).map { [($0, .write)] } ?? [])
        case ES_EVENT_TYPE_AUTH_COPYFILE:
            let event = msg.event.copyfile
            let targets = event.target_file.map { single($0, .write) } ??
                (destination(event.target_dir, event.target_name).map { [($0, .write)] } ?? [])
            return single(event.source, .read) + targets
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            return single(msg.event.exchangedata.file1, .write) + single(msg.event.exchangedata.file2, .write)
        case ES_EVENT_TYPE_AUTH_SETMODE: return single(msg.event.setmode.target, .write)
        case ES_EVENT_TYPE_AUTH_SETOWNER: return single(msg.event.setowner.target, .write)
        case ES_EVENT_TYPE_AUTH_SETFLAGS: return single(msg.event.setflags.target, .write)
        case ES_EVENT_TYPE_AUTH_SETACL: return single(msg.event.setacl.target, .write)
        case ES_EVENT_TYPE_AUTH_SETEXTATTR: return single(msg.event.setextattr.target, .write)
        case ES_EVENT_TYPE_AUTH_DELETEEXTATTR: return single(msg.event.deleteextattr.target, .write)
        case ES_EVENT_TYPE_AUTH_EXEC: return single(msg.event.exec.target.pointee.executable, .execute)
        default:
            return authorizationProcessTarget(msg).map { single($0.executable, .process) } ?? []
        }
    }

    // MARK: - Seed Enrollment (Existing Running Agents)

    private func applyTrackedSeeds(_ seeds: [ESTrackedProcessSeed], for uid: uid_t) {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        var tokensToEnroll: [audit_token_t] = []
        for seed in seeds {
            guard seed.pid != ownPID, let agent = AgentKind(rawValue: seed.agent),
                  let identity = ProcessMonitor.verifiedObservationSeed(
                    pid: seed.pid, userID: uid, startTimeSeconds: seed.startTimeSeconds,
                    startTimeMicroseconds: seed.startTimeMicroseconds
                  ) else { continue }
            let pidVer = audit_token_to_pidversion(identity.token)
            let path = Self.procPath(pid: seed.pid) ?? ""
            let shouldEnroll = lock.withLock {
                if let existing = trackedByPID[seed.pid], existing.userID == uid, existing.pidVersion == pidVer {
                    return !existing.fileIOEnrolled
                }
                pruneTrackingStateLocked(nowMs: nowMs)
                trackedByPID[seed.pid] = TrackedProcess(
                    userID: uid, pid: seed.pid, pidVersion: pidVer,
                    parentPID: Int32(identity.info.pbi_ppid), parentPIDVersion: 0,
                    rootPID: seed.pid, rootPIDVersion: pidVer, agent: agent,
                    executablePath: path, startedAtMs: Int64(seed.startTimeSeconds) * 1000,
                    lastSeenAtMs: nowMs
                )
                return true
            }
            if shouldEnroll { tokensToEnroll.append(identity.token) }
        }
        enrollFileIO(tokensToEnroll)
    }

    // Client deletion detaches under this same lock before draining callbacks.
    private func enrollFileIO(_ tokens: [audit_token_t]) {
        guard !tokens.isEmpty else { return }
        lock.withLock {
            guard let client = fileIOClient else { return }
            for var token in tokens {
                let pid = audit_token_to_pid(token)
                let version = audit_token_to_pidversion(token)
                guard var tracked = trackedByPID[pid], tracked.pidVersion == version,
                      tracked.userID == audit_token_to_ruid(token), !tracked.fileIOEnrolled else { continue }
                if es_mute_process(client, &token) == ES_RETURN_SUCCESS {
                    tracked.fileIOEnrolled = true
                    trackedByPID[pid] = tracked
                }
            }
        }
    }

    // MARK: - ES Message Handling

    private func handleESMessage(_ message: UnsafePointer<es_message_t>, isFileIOClient: Bool) {
        let msg = message.pointee
        let nowMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())

        recordSequenceStats(msg, isFileIOClient: isFileIOClient)

        if msg.action_type == ES_ACTION_TYPE_NOTIFY {
            let outcome = msg.action.notify
            // A denied authorization can also produce NOTIFY; it is not a completed filesystem operation.
            if outcome.result_type == ES_RESULT_TYPE_AUTH && outcome.result.auth == ES_AUTH_RESULT_DENY { return }
            if msg.event_type == ES_EVENT_TYPE_NOTIFY_OPEN && outcome.result_type == ES_RESULT_TYPE_FLAGS && outcome.result.flags == 0 { return }
        }
        switch msg.event_type {
        case ES_EVENT_TYPE_NOTIFY_FORK:
            if lock.withLock({ authorizationClient == nil }) { handleFork(msg: msg, nowMs: nowMs) }
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            handleExec(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            handleExit(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            handleCreate(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            handleRename(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            handleUnlink(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            handleClose(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_OPEN:
            handleOpen(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_MMAP:
            handleMmap(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SETMODE:
            handleSetMode(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SETOWNER:
            handleSetOwner(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SETFLAGS:
            handleSetFlags(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SETACL:
            handleSetACL(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SETEXTATTR, ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR:
            handleExtAttr(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
            handleTruncate(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA:
            handleExchangeData(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_CLONE:
            handleClone(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD:
            handleBTMAdd(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE:
            handleBTMRemove(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SUDO:
            handleSudo(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SU:
            handleSu(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_AUTHORIZATION_PETITION:
            handleAuthPetition(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_SIGNAL:
            handleSignal(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_GET_TASK:
            handleGetTask(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED:
            handleCSInvalidated(msg: msg, nowMs: nowMs)
        case ES_EVENT_TYPE_NOTIFY_XPC_CONNECT:
            handleXPCConnect(msg: msg, nowMs: nowMs)
        default:
            if #available(macOS 15.4, *), msg.event_type == ES_EVENT_TYPE_NOTIFY_TCC_MODIFY {
                handleTCCModify(msg: msg, nowMs: nowMs)
            } else if #available(macOS 15.0, *), msg.event_type == ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE {
                handleGatekeeperOverride(msg: msg, nowMs: nowMs)
            }
        }
    }

    private func recordSequenceStats(_ msg: es_message_t, isFileIOClient: Bool) {
        lock.withLock {
            let uid = audit_token_to_ruid(msg.process.pointee.audit_token)
            if uid != 0 {
                let state = userStateLocked(uid)
                state.totalEventsReceived &+= 1
                if !isFileIOClient {
                    switch msg.event_type {
                    case ES_EVENT_TYPE_NOTIFY_FORK: state.forkCount &+= 1
                    case ES_EVENT_TYPE_NOTIFY_EXEC: state.execCount &+= 1
                    case ES_EVENT_TYPE_NOTIFY_EXIT: state.exitCount &+= 1
                    default: break
                    }
                }
            }
            if !isFileIOClient {
                if msg.version >= 4 {
                    if let prev = lastGlobalSeqNum, msg.global_seq_num > prev &+ 1 {
                        sequenceDropCount &+= (msg.global_seq_num - prev - 1)
                    }
                    lastGlobalSeqNum = msg.global_seq_num
                } else {
                    let key = msg.event_type.rawValue
                    if let prev = lastSeqNumByEventType[key], msg.seq_num > prev &+ 1 {
                        sequenceDropCount &+= (msg.seq_num - prev - 1)
                    }
                    lastSeqNumByEventType[key] = msg.seq_num
                }
            } else {
                if msg.version >= 4 {
                    if let prev = ioLastGlobalSeqNum, msg.global_seq_num > prev &+ 1 {
                        sequenceDropCount &+= (msg.global_seq_num - prev - 1)
                    }
                    ioLastGlobalSeqNum = msg.global_seq_num
                } else {
                    let key = msg.event_type.rawValue
                    if let prev = ioLastSeqNumByEventType[key], msg.seq_num > prev &+ 1 {
                        sequenceDropCount &+= (msg.seq_num - prev - 1)
                    }
                    ioLastSeqNumByEventType[key] = msg.seq_num
                }
            }
        }
    }

    private func handleFork(msg: es_message_t, nowMs: Int64) {
        let parentProc = msg.process.pointee
        let parentPID = audit_token_to_pid(parentProc.audit_token)
        let parentVer = audit_token_to_pidversion(parentProc.audit_token)
        let childProc = msg.event.fork.child.pointee
        let childPID = audit_token_to_pid(childProc.audit_token)
        let childVer = audit_token_to_pidversion(childProc.audit_token)

        let uid = audit_token_to_ruid(childProc.audit_token)
        guard uid != 0, audit_token_to_ruid(parentProc.audit_token) == uid,
              childPID > 0, childPID != ownPID, parentPID != ownPID else { return }

        var tokensToEnroll: [audit_token_t] = []
        lock.withLock {
            pruneTrackingStateLocked(nowMs: nowMs)
            if let child = trackedByPID[childPID] {
                let forkMs = Int64(msg.time.tv_sec) * 1000 + Int64(msg.time.tv_nsec) / 1_000_000
                if child.userID == uid && (child.pidVersion == childVer || child.lastSeenAtMs >= forkMs) { return }
            }
            var attribution: (agent: AgentKind, rootPID: Int32, rootPIDVersion: Int32)?
            if let existing = trackedByPID[parentPID], existing.userID == uid, existing.pidVersion == parentVer {
                attribution = (existing.agent, existing.rootPID, existing.rootPIDVersion)
            } else if let exitParent = recentlyExited[ProcessIdentity(pid: parentPID, pidVersion: parentVer)],
                      exitParent.userID == uid, exitParent.expiresAtMs >= nowMs {
                attribution = (exitParent.agent, exitParent.rootPID, exitParent.rootPIDVersion)
            } else if msg.version >= 4,
                      let viaResp = attributionFromTokenLocked(parentProc.responsible_audit_token, for: uid, nowMs: nowMs) {
                attribution = viaResp
            } else {
                let parentExec = Self.esString(parentProc.executable.pointee.path)
                let parentName = URL(fileURLWithPath: parentExec).lastPathComponent
                if let classified = ProcessMonitor.classifyAgent(name: parentName, executablePath: parentExec, commandLine: nil) {
                    let parentTracked = TrackedProcess(
                        userID: uid, pid: parentPID,
                        pidVersion: parentVer,
                        parentPID: parentProc.ppid,
                        parentPIDVersion: msg.version >= 4 ? audit_token_to_pidversion(parentProc.parent_audit_token) : 0,
                        rootPID: parentPID,
                        rootPIDVersion: parentVer,
                        agent: classified,
                        executablePath: parentExec,
                        startedAtMs: nowMs,
                        lastSeenAtMs: nowMs
                    )
                    trackedByPID[parentPID] = parentTracked
                    attribution = (classified, parentPID, parentVer)
                    tokensToEnroll.append(parentProc.audit_token)
                }
            }

            guard let resolved = attribution else { return }
            let childExec = Self.esString(childProc.executable.pointee.path)
            trackedByPID[childPID] = TrackedProcess(
                userID: uid, pid: childPID,
                pidVersion: childVer,
                parentPID: parentPID,
                parentPIDVersion: parentVer,
                rootPID: resolved.rootPID,
                rootPIDVersion: resolved.rootPIDVersion,
                agent: resolved.agent,
                executablePath: childExec,
                startedAtMs: nowMs,
                lastSeenAtMs: nowMs
            )
            tokensToEnroll.append(childProc.audit_token)
        }
        enrollFileIO(tokensToEnroll)
    }

    private func handleExec(msg: es_message_t, nowMs: Int64) {
        let preProc = msg.process.pointee
        let target = msg.event.exec.target.pointee
        let pid = audit_token_to_pid(target.audit_token)
        let pidVer = audit_token_to_pidversion(target.audit_token)
        let prePID = audit_token_to_pid(preProc.audit_token)
        let preVer = audit_token_to_pidversion(preProc.audit_token)
        let ppid = target.ppid
        let parentVer = msg.version >= 4 ? audit_token_to_pidversion(target.parent_audit_token) : 0

        let uid = audit_token_to_ruid(target.audit_token)
        guard uid != 0, pid > 0, pid != ownPID, audit_token_to_ruid(preProc.audit_token) == uid else { return }

        let execPath = Self.esString(target.executable.pointee.path)
        let execName = URL(fileURLWithPath: execPath).lastPathComponent
        if Self.isSignedComponent(target) { return }

        let cmdLine = Self.extractRedactedCommandLine(execEvent: msg.event.exec)
        let directClassification = ProcessMonitor.classifyAgent(name: execName, executablePath: execPath, commandLine: cmdLine)

        let resolved: (agent: AgentKind, rootPID: Int32, rootPIDVersion: Int32)? = lock.withLock {
            pruneTrackingStateLocked(nowMs: nowMs)
            var lineage = (prePID == pid ? trackedByPID[pid] : nil)
            if lineage?.userID != uid || lineage?.pidVersion != preVer {
                lineage = nil
            }
            if lineage == nil {
                if msg.version >= 4 {
                    let parentTok = target.parent_audit_token
                    let pPid = audit_token_to_pid(parentTok)
                    let pVer = audit_token_to_pidversion(parentTok)
                    if let parentEntry = trackedByPID[pPid], parentEntry.userID == uid, parentEntry.pidVersion == pVer {
                        lineage = parentEntry
                    } else if let exitParent = recentlyExited[ProcessIdentity(pid: pPid, pidVersion: pVer)], exitParent.userID == uid, exitParent.expiresAtMs >= nowMs {
                        lineage = TrackedProcess(
                            userID: uid, pid: pPid, pidVersion: pVer, parentPID: 0, parentPIDVersion: 0,
                            rootPID: exitParent.rootPID, rootPIDVersion: exitParent.rootPIDVersion,
                            agent: exitParent.agent, executablePath: "", startedAtMs: nowMs, lastSeenAtMs: nowMs
                        )
                    } else if let resp = attributionFromTokenLocked(target.responsible_audit_token, for: uid, nowMs: nowMs) {
                        lineage = TrackedProcess(
                            userID: uid, pid: pid, pidVersion: pidVer, parentPID: ppid, parentPIDVersion: parentVer,
                            rootPID: resp.rootPID, rootPIDVersion: resp.rootPIDVersion,
                            agent: resp.agent, executablePath: execPath, startedAtMs: nowMs, lastSeenAtMs: nowMs
                        )
                    }
                } else if let parentEntry = trackedByPID[ppid], parentEntry.userID == uid {
                    lineage = parentEntry
                }
            }

            if let direct = directClassification {
                if let existing = lineage, existing.agent == direct {
                    return (direct, existing.rootPID, existing.rootPIDVersion)
                }
                return (direct, pid, pidVer)
            }
            if let existing = lineage {
                return (existing.agent, existing.rootPID, existing.rootPIDVersion)
            }
            return nil
        }

        guard let resolved else { return }

        let cwd: String? = (msg.version >= 3) ? Self.optionalESString(msg.event.exec.cwd.pointee.path) : nil
        let signingID = Self.optionalESString(target.signing_id)

        let shouldLogFirst: Bool = lock.withLock {
            trackedByPID[pid] = TrackedProcess(
                userID: uid, pid: pid,
                pidVersion: pidVer,
                parentPID: ppid,
                parentPIDVersion: parentVer,
                rootPID: resolved.rootPID,
                rootPIDVersion: resolved.rootPIDVersion,
                agent: resolved.agent,
                executablePath: execPath,
                startedAtMs: nowMs,
                lastSeenAtMs: nowMs
            )

            let seq = userStateLocked(uid).allocateSequence()
            let obs = ESProcessObservation(
                seq: seq,
                timestampMs: nowMs,
                eventKind: "exec",
                pid: pid,
                pidVersion: pidVer,
                parentPID: ppid,
                parentPIDVersion: parentVer,
                rootPID: resolved.rootPID,
                rootPIDVersion: resolved.rootPIDVersion,
                agent: resolved.agent.rawValue,
                executablePath: execPath,
                commandLine: cmdLine,
                workingDirectory: cwd,
                signingID: signingID,
                startedAtMs: nowMs,
                exitCode: nil
            )
            processBuffer.append(obs, for: uid, sequence: seq)
            if !didLogFirstEvent {
                didLogFirstEvent = true
                return true
            }
            return false
        }
        enrollFileIO([target.audit_token])
        if shouldLogFirst {
            logger.info("First ES agent exec observed: agent=\(resolved.agent.rawValue, privacy: .public) pid=\(pid) exec=\(execPath, privacy: .private)")
        }
    }

    private func handleExit(msg: es_message_t, nowMs: Int64) {
        let proc = msg.process.pointee
        let pid = audit_token_to_pid(proc.audit_token)
        let pidVer = audit_token_to_pidversion(proc.audit_token)

        let uid = audit_token_to_ruid(proc.audit_token)
        guard uid != 0 else { return }
        let tracked: TrackedProcess? = lock.withLock {
            guard let existing = trackedByPID[pid], existing.userID == uid, existing.pidVersion == pidVer else { return nil }
            trackedByPID.removeValue(forKey: pid)
            pruneRecentExitsLocked(nowMs: nowMs)
            recentlyExited[ProcessIdentity(pid: pid, pidVersion: pidVer)] = RecentExitAttribution(
                userID: uid, agent: existing.agent,
                rootPID: existing.rootPID,
                rootPIDVersion: existing.rootPIDVersion,
                expiresAtMs: nowMs + 30_000
            )
            return existing
        }

        guard let tracked else { return }

        let stat = msg.event.exit.stat
        let exitCode: Int32 = {
            let status = stat & 0x7f
            if status == 0 {
                return (stat >> 8) & 0xff
            }
            if status != 0x7f {
                return -status
            }
            return -1
        }()
        let execPath = tracked.executablePath.isEmpty ? Self.esString(proc.executable.pointee.path) : tracked.executablePath
        let signingID = Self.optionalESString(proc.signing_id)

        lock.withLock {
            if nowMs - tracked.startedAtMs < 1500 && tracked.pid != tracked.rootPID {
                userStateLocked(uid).shortLivedProcessesObserved &+= 1
            }
            let seq = userStateLocked(uid).allocateSequence()
            let obs = ESProcessObservation(
                seq: seq,
                timestampMs: nowMs,
                eventKind: "exit",
                pid: pid,
                pidVersion: pidVer,
                parentPID: tracked.parentPID,
                parentPIDVersion: tracked.parentPIDVersion,
                rootPID: tracked.rootPID,
                rootPIDVersion: tracked.rootPIDVersion,
                agent: tracked.agent.rawValue,
                executablePath: execPath,
                commandLine: nil,
                workingDirectory: nil,
                signingID: signingID,
                startedAtMs: tracked.startedAtMs,
                exitCode: exitCode
            )
            processBuffer.append(obs, for: uid, sequence: seq)
        }
    }

    // MARK: - Filesystem & Permission Observations (Tracked Agents Only)

    private func handleCreate(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let create = msg.event.create
        let rawPath: String
        switch create.destination_type {
        case ES_DESTINATION_TYPE_EXISTING_FILE:
            rawPath = Self.esString(create.destination.existing_file.pointee.path)
        case ES_DESTINATION_TYPE_NEW_PATH:
            let dir = Self.esString(create.destination.new_path.dir.pointee.path)
            let name = Self.esString(create.destination.new_path.filename)
            rawPath = dir.hasSuffix("/") ? dir + name : dir + "/" + name
        default:
            return
        }
        recordFileEvent(operation: "create", path: rawPath, destinationPath: nil, detail: nil, tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleRename(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let rename = msg.event.rename
        let sourcePath = Self.esString(rename.source.pointee.path)
        let destPath: String
        switch rename.destination_type {
        case ES_DESTINATION_TYPE_EXISTING_FILE:
            destPath = Self.esString(rename.destination.existing_file.pointee.path)
        case ES_DESTINATION_TYPE_NEW_PATH:
            let dir = Self.esString(rename.destination.new_path.dir.pointee.path)
            let name = Self.esString(rename.destination.new_path.filename)
            destPath = dir.hasSuffix("/") ? dir + name : dir + "/" + name
        default:
            return
        }
        recordFileEvent(operation: "rename", path: sourcePath, destinationPath: destPath, detail: nil, tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleUnlink(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let rawPath = Self.esString(msg.event.unlink.target.pointee.path)
        recordFileEvent(operation: "delete", path: rawPath, destinationPath: nil, detail: nil, tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleClose(msg: es_message_t, nowMs: Int64) {
        let close = msg.event.close
        let wasMappedWritable = (msg.version >= 6 && close.was_mapped_writable)
        let modified = close.modified || wasMappedWritable
        guard modified, let tracked = trackedSubmitter(for: msg) else { return }
        let rawPath = Self.esString(close.target.pointee.path)
        let detail = wasMappedWritable && !close.modified ? "mapped writable" : nil
        recordFileEvent(operation: "edit", path: rawPath, destinationPath: nil, detail: detail, tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleOpen(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let openEvent = msg.event.open
        let rawPath = Self.esString(openEvent.file.pointee.path)
        guard !rawPath.isEmpty else { return }
        let isSensitive = isSensitivePath(rawPath, for: tracked.userID)
        guard isSensitive else { return }
        let isWriteOpen = (openEvent.fflag & FWRITE) != 0
        recordFileEvent(
            operation: isWriteOpen ? "open_write" : "open_read",
            path: rawPath,
            destinationPath: nil,
            detail: isWriteOpen ? "write open" : "sensitive read open",
            tracked: tracked,
            proc: msg.process.pointee,
            nowMs: nowMs,
            sensitiveOverride: true
        )
    }

    private func handleMmap(msg: es_message_t, nowMs: Int64) {
        let mmap = msg.event.mmap
        // VM_PROT_WRITE == 0x02, MAP_SHARED == 0x0001
        guard (mmap.protection & 0x02) != 0, (mmap.flags & 0x0001) != 0,
              let tracked = trackedSubmitter(for: msg) else { return }
        let rawPath = Self.esString(mmap.source.pointee.path)
        guard !rawPath.isEmpty else { return }
        recordFileEvent(
            operation: "mmap_write",
            path: rawPath,
            destinationPath: nil,
            detail: "PROT_WRITE MAP_SHARED",
            tracked: tracked,
            proc: msg.process.pointee,
            nowMs: nowMs
        )
    }

    private func handleSetMode(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let ev = msg.event.setmode
        let rawPath = Self.esString(ev.target.pointee.path)
        let octal = String(ev.mode & 0o7777, radix: 8)
        recordFileEvent(operation: "chmod", path: rawPath, destinationPath: nil, detail: "mode 0\(octal)", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleSetOwner(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let ev = msg.event.setowner
        let rawPath = Self.esString(ev.target.pointee.path)
        recordFileEvent(operation: "chown", path: rawPath, destinationPath: nil, detail: "uid \(ev.uid) gid \(ev.gid)", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleSetFlags(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let ev = msg.event.setflags
        let rawPath = Self.esString(ev.target.pointee.path)
        recordFileEvent(operation: "chflags", path: rawPath, destinationPath: nil, detail: "flags 0x\(String(ev.flags, radix: 16))", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleSetACL(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let ev = msg.event.setacl
        let rawPath = Self.esString(ev.target.pointee.path)
        let verb = ev.set_or_clear == ES_SET ? "set" : "clear"
        recordFileEvent(operation: "acl", path: rawPath, destinationPath: nil, detail: "ACL \(verb)", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleExtAttr(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let isDelete = msg.event_type == ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR
        let target = isDelete ? msg.event.deleteextattr.target : msg.event.setextattr.target
        let attrToken = isDelete ? msg.event.deleteextattr.extattr : msg.event.setextattr.extattr
        let rawPath = Self.esString(target.pointee.path)
        let attrName = Self.esString(attrToken)
        let prefix = isDelete ? "delete " : "set "
        recordFileEvent(operation: "xattr", path: rawPath, destinationPath: nil, detail: prefix + attrName, tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleTruncate(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let rawPath = Self.esString(msg.event.truncate.target.pointee.path)
        recordFileEvent(operation: "truncate", path: rawPath, destinationPath: nil, detail: "truncate", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleExchangeData(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let ev = msg.event.exchangedata
        let p1 = Self.esString(ev.file1.pointee.path)
        let p2 = Self.esString(ev.file2.pointee.path)
        recordFileEvent(operation: "exchange", path: p1, destinationPath: p2, detail: "exchangedata", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    private func handleClone(msg: es_message_t, nowMs: Int64) {
        guard let tracked = trackedSubmitter(for: msg) else { return }
        let ev = msg.event.clone
        let source = Self.esString(ev.source.pointee.path)
        let dir = Self.esString(ev.target_dir.pointee.path)
        let name = Self.esString(ev.target_name)
        let dest = dir.hasSuffix("/") ? dir + name : dir + "/" + name
        recordFileEvent(operation: "clone", path: source, destinationPath: dest, detail: "clonefile", tracked: tracked, proc: msg.process.pointee, nowMs: nowMs)
    }

    // MARK: - System Security, Persistence & Interference Events

    private func handleBTMAdd(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.btm_launch_item_add.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: ev.instigator, secondary: ev.app, nowMs: nowMs) else { return }
        let itemURL = Self.optionalESString(ev.item.pointee.item_url)
        let execPath = Self.optionalESString(ev.executable_path)
        recordSecurityEvent(
            kind: "btm_add",
            actor: actor,
            targetPID: nil,
            targetPathOrService: execPath ?? itemURL,
            detail: itemURL.map { "item=\($0)" },
            nowMs: nowMs
        )
    }

    private func handleBTMRemove(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.btm_launch_item_remove.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: ev.instigator, secondary: ev.app, nowMs: nowMs) else { return }
        let itemURL = Self.optionalESString(ev.item.pointee.item_url)
        recordSecurityEvent(
            kind: "btm_remove",
            actor: actor,
            targetPID: nil,
            targetPathOrService: itemURL,
            detail: itemURL.map { "removed=\($0)" },
            nowMs: nowMs
        )
    }

    @available(macOS 15.4, *)
    private func handleTCCModify(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.tcc_modify.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: ev.instigator, secondary: ev.responsible, nowMs: nowMs) else { return }
        let service = Self.esString(ev.service)
        let identity = Self.esString(ev.identity)
        recordSecurityEvent(
            kind: "tcc_modify",
            actor: actor,
            targetPID: nil,
            targetPathOrService: service.isEmpty ? identity : service,
            detail: identity.isEmpty ? nil : "identity=\(identity)",
            nowMs: nowMs
        )
    }

    private func handleSudo(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.sudo.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: msg.process, secondary: nil, nowMs: nowMs) else { return }
        let cmd = Self.optionalESString(ev.command).map { SecretRedactor.redact($0, maxLength: 180) }
        let toUser = Self.optionalESString(ev.to_username)
        recordSecurityEvent(
            kind: "sudo",
            actor: actor,
            targetPID: nil,
            targetPathOrService: cmd ?? toUser,
            detail: "success=\(ev.success)\(toUser.map { " to=\($0)" } ?? "")",
            nowMs: nowMs
        )
    }

    private func handleSu(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.su.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: msg.process, secondary: nil, nowMs: nowMs) else { return }
        let toUser = Self.optionalESString(ev.to_username)
        recordSecurityEvent(
            kind: "su",
            actor: actor,
            targetPID: nil,
            targetPathOrService: toUser,
            detail: "success=\(ev.success)\(toUser.map { " to=\($0)" } ?? "")",
            nowMs: nowMs
        )
    }

    private func handleAuthPetition(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.authorization_petition.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: ev.petitioner, secondary: ev.instigator, nowMs: nowMs) else { return }
        var rights: [String] = []
        if let ptr = ev.rights, ev.right_count > 0 {
            let count = min(ev.right_count, 8)
            for i in 0..<count {
                let s = Self.esString(ptr[i])
                if !s.isEmpty { rights.append(s) }
            }
        }
        let target = rights.joined(separator: ",")
        recordSecurityEvent(
            kind: "auth_petition",
            actor: actor,
            targetPID: nil,
            targetPathOrService: target.isEmpty ? nil : target,
            detail: rights.isEmpty ? nil : "rights=\(target)",
            nowMs: nowMs
        )
    }

    @available(macOS 15.0, *)
    private func handleGatekeeperOverride(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.gatekeeper_user_override.pointee
        guard let actor = resolveSecurityActor(msg: msg, primary: msg.process, secondary: nil, nowMs: nowMs) else { return }
        let path: String = {
            if ev.file_type == ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_PATH {
                return Self.esString(ev.file.file_path)
            }
            if ev.file_type == ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_FILE {
                return Self.esString(ev.file.file.pointee.path)
            }
            return ""
        }()
        recordSecurityEvent(
            kind: "gatekeeper_override",
            actor: actor,
            targetPID: nil,
            targetPathOrService: path.isEmpty ? nil : path,
            detail: path.isEmpty ? nil : "override \(path)",
            nowMs: nowMs
        )
    }

    private func handleSignal(msg: es_message_t, nowMs: Int64) {
        let ev = msg.event.signal
        let sig = ev.sig
        // Ignore non-destructive probes/job-control signals to eliminate noise.
        guard [SIGKILL, SIGTERM, SIGSTOP, SIGABRT, SIGHUP].contains(sig) else { return }
        let targetProc = ev.target.pointee
        let targetPID = audit_token_to_pid(targetProc.audit_token)
        let targetsAgentStats = targetPID == ownPID || Self.isSignedComponent(targetProc)

        let actorProc = (msg.version >= 9 ? ev.instigator : nil) ?? msg.process
        let targetPath = audit_token_to_ruid(targetProc.audit_token) == audit_token_to_ruid(actorProc.pointee.audit_token)
            ? Self.esString(targetProc.executable.pointee.path) : "pid \(targetPID)"
        let actorPID = audit_token_to_pid(actorProc.pointee.audit_token)
        guard actorPID != targetPID, actorPID != ownPID else { return }

        if targetsAgentStats {
            let actor = securityActorUnconditional(proc: actorProc.pointee, nowMs: nowMs)
            recordSecurityEvent(
                kind: "signal",
                actor: actor,
                targetPID: targetPID,
                targetPathOrService: targetPath,
                detail: "signal \(sig) targeting AgentStats",
                nowMs: nowMs
            )
            return
        }

        guard let tracked = trackedSubmitter(forProc: actorProc.pointee, msgVersion: msg.version) else { return }
        // Ignore intra-agent-tree cleanup signals (e.g. timeout killing own child).
        let targetRoot = lock.withLock {
            trackedByPID[targetPID].flatMap {
                $0.userID == tracked.userID && $0.pidVersion == audit_token_to_pidversion(targetProc.audit_token) ? $0.rootPID : nil
            }
        }
        if targetRoot == tracked.rootPID { return }
        recordSecurityEvent(
            kind: "signal",
            actor: (userID: tracked.userID, pid: tracked.pid, ver: tracked.pidVersion, agent: tracked.agent, path: Self.esString(actorProc.pointee.executable.pointee.path), signingID: Self.optionalESString(actorProc.pointee.signing_id)),
            targetPID: targetPID,
            targetPathOrService: targetPath,
            detail: "signal \(sig) -> pid \(targetPID)",
            nowMs: nowMs
        )
    }

    private func handleGetTask(msg: es_message_t, nowMs: Int64) {
        let kind: String
        let targetProcPtr: UnsafeMutablePointer<es_process_t>
        switch msg.event_type {
        case ES_EVENT_TYPE_NOTIFY_GET_TASK_READ:
            kind = "get_task_read"
            targetProcPtr = msg.event.get_task_read.target
        case ES_EVENT_TYPE_NOTIFY_GET_TASK_INSPECT:
            kind = "get_task_inspect"
            targetProcPtr = msg.event.get_task_inspect.target
        default:
            kind = "get_task"
            targetProcPtr = msg.event.get_task.target
        }

        let targetProc = targetProcPtr.pointee
        let targetPID = audit_token_to_pid(targetProc.audit_token)
        let actorProc = msg.process.pointee
        let actorPID = audit_token_to_pid(actorProc.audit_token)
        guard actorPID != targetPID, actorPID != ownPID else { return }

        let targetPath = audit_token_to_ruid(targetProc.audit_token) == audit_token_to_ruid(msg.process.pointee.audit_token) ? Self.esString(targetProc.executable.pointee.path) : "pid \(targetPID)"
        let actorPath = Self.esString(actorProc.executable.pointee.path)
        let targetsAgentStats = targetPID == ownPID || Self.isSignedComponent(targetProc)
        let trackedActor = trackedSubmitter(forProc: actorProc, msgVersion: msg.version)
        if targetsAgentStats {
            // Ignore Apple system daemons (e.g. coreservicesd, launchservicesd, spindump) unless executed by a tracked agent.
            let isAppleSystemDaemon = actorPath.hasPrefix("/System/")
                || actorPath.hasPrefix("/usr/libexec/")
                || actorPath.hasPrefix("/usr/sbin/")
            guard trackedActor != nil || !isAppleSystemDaemon else { return }
            let actor = securityActorUnconditional(proc: actorProc, nowMs: nowMs)
            recordSecurityEvent(
                kind: kind,
                actor: actor,
                targetPID: targetPID,
                targetPathOrService: targetPath,
                detail: "\(kind) on AgentStats",
                nowMs: nowMs
            )
            return
        }

        guard let tracked = trackedActor else { return }
        let targetRoot = lock.withLock {
            trackedByPID[targetPID].flatMap {
                $0.userID == tracked.userID && $0.pidVersion == audit_token_to_pidversion(targetProc.audit_token) ? $0.rootPID : nil
            }
        }
        if targetRoot == tracked.rootPID { return }
        recordSecurityEvent(
            kind: kind,
            actor: (userID: tracked.userID, pid: tracked.pid, ver: tracked.pidVersion, agent: tracked.agent, path: Self.esString(actorProc.executable.pointee.path), signingID: Self.optionalESString(actorProc.signing_id)),
            targetPID: targetPID,
            targetPathOrService: targetPath,
            detail: "\(kind) -> pid \(targetPID)",
            nowMs: nowMs
        )
    }

    private func handleCSInvalidated(msg: es_message_t, nowMs: Int64) {
        let proc = msg.process.pointee
        let pid = audit_token_to_pid(proc.audit_token)
        let path = Self.esString(proc.executable.pointee.path)
        if pid == ownPID || Self.isSignedComponent(proc) || (Self.optionalESString(proc.team_id) == SystemExtensionConstants.teamID && [SystemExtensionConstants.hostBundleID, SystemExtensionConstants.esBundleID, SystemExtensionConstants.neBundleID, "event-forwarder"].contains(Self.optionalESString(proc.signing_id) ?? "")) {
            let actor = securityActorUnconditional(proc: proc, nowMs: nowMs)
            recordSecurityEvent(kind: "cs_invalidated", actor: actor, targetPID: pid, targetPathOrService: path, detail: "Code signature invalidated on AgentStats", nowMs: nowMs)
            return
        }
        guard let tracked = trackedSubmitter(forProc: proc, msgVersion: msg.version) else { return }
        recordSecurityEvent(
            kind: "cs_invalidated",
            actor: (userID: tracked.userID, pid: tracked.pid, ver: tracked.pidVersion, agent: tracked.agent, path: path, signingID: Self.optionalESString(proc.signing_id)),
            targetPID: pid,
            targetPathOrService: path,
            detail: "Code signature invalidated",
            nowMs: nowMs
        )
    }

    private func handlePTYGrant(msg: es_message_t, nowMs: Int64) {
        let proc = msg.process.pointee
        guard let tracked = trackedSubmitter(forProc: proc, msgVersion: msg.version) else { return }
        let dev = msg.event.pty_grant.dev
        recordSecurityEvent(
            kind: "pty_grant",
            actor: (userID: tracked.userID, pid: tracked.pid, ver: tracked.pidVersion, agent: tracked.agent, path: Self.esString(proc.executable.pointee.path), signingID: Self.optionalESString(proc.signing_id)),
            targetPID: nil,
            targetPathOrService: "dev \(dev)",
            detail: "PTY device \(dev)",
            nowMs: nowMs
        )
    }

    private func handleXPCConnect(msg: es_message_t, nowMs: Int64) {
        let proc = msg.process.pointee
        guard let tracked = trackedSubmitter(forProc: proc, msgVersion: msg.version) else { return }
        let service = Self.esString(msg.event.xpc_connect.pointee.service_name)
        guard !service.isEmpty, Self.isSecurityRelevantXPCService(service) else { return }
        recordSecurityEvent(
            kind: "xpc_connect",
            actor: (userID: tracked.userID, pid: tracked.pid, ver: tracked.pidVersion, agent: tracked.agent, path: Self.esString(proc.executable.pointee.path), signingID: Self.optionalESString(proc.signing_id)),
            targetPID: nil,
            targetPathOrService: service,
            detail: "XPC service \(service)",
            nowMs: nowMs
        )
    }

    // MARK: - Actor & Submission Helpers

    private typealias SecurityActor = (userID: uid_t, pid: Int32, ver: Int32, agent: AgentKind?, path: String, signingID: String?)

    private func resolveSecurityActor(
        msg: es_message_t,
        primary: UnsafeMutablePointer<es_process_t>?,
        secondary: UnsafeMutablePointer<es_process_t>?,
        nowMs: Int64
    ) -> SecurityActor? {
        for candidate in [primary, secondary, msg.process] {
            guard let proc = candidate?.pointee else { continue }
            if let tracked = trackedSubmitter(forProc: proc, msgVersion: msg.version) {
                return (
                    userID: tracked.userID,
                    pid: audit_token_to_pid(proc.audit_token),
                    ver: audit_token_to_pidversion(proc.audit_token),
                    agent: tracked.agent,
                    path: Self.esString(proc.executable.pointee.path),
                    signingID: Self.optionalESString(proc.signing_id)
                )
            }
        }
        return nil
    }

    private func securityActorUnconditional(proc: es_process_t, nowMs: Int64) -> SecurityActor {
        let pid = audit_token_to_pid(proc.audit_token)
        let ver = audit_token_to_pidversion(proc.audit_token)
        let trackedAgent = trackedSubmitter(forProc: proc, msgVersion: 8)?.agent
        return (
            userID: audit_token_to_ruid(proc.audit_token),
            pid: pid,
            ver: ver,
            agent: trackedAgent,
            path: Self.esString(proc.executable.pointee.path),
            signingID: Self.optionalESString(proc.signing_id)
        )
    }

    private func trackedSubmitter(for msg: es_message_t) -> TrackedProcess? {
        trackedSubmitter(forProc: msg.process.pointee, msgVersion: msg.version)
    }

    private func trackedSubmitter(forProc proc: es_process_t, msgVersion: UInt32) -> TrackedProcess? {
        let pid = audit_token_to_pid(proc.audit_token)
        let uid = audit_token_to_ruid(proc.audit_token)
        guard uid != 0, pid > 0, pid != ownPID, !Self.isSignedComponent(proc) else { return nil }
        let pidVer = audit_token_to_pidversion(proc.audit_token)
        let nowMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        return lock.withLock {
            let executablePath = Self.esString(proc.executable.pointee.path)
            let tracked = trackedByPID[pid].flatMap { $0.userID == uid && $0.pidVersion == pidVer ? $0 : nil }
            if let tracked, tracked.executablePath == executablePath { return tracked }
            if let direct = ProcessMonitor.classifyAgent(name: URL(fileURLWithPath: executablePath).lastPathComponent,
                                                         executablePath: executablePath, commandLine: nil) {
                if let tracked, tracked.agent == direct { return tracked }
                let parent = msgVersion >= 4 ? attributionFromTokenLocked(proc.parent_audit_token, for: uid, nowMs: nowMs) : nil
                let sameAgentParent = parent?.agent == direct ? parent : nil
                return TrackedProcess(
                    userID: uid, pid: pid, pidVersion: pidVer, parentPID: proc.ppid,
                    parentPIDVersion: msgVersion >= 4 ? audit_token_to_pidversion(proc.parent_audit_token) : 0,
                    rootPID: sameAgentParent?.rootPID ?? pid, rootPIDVersion: sameAgentParent?.rootPIDVersion ?? pidVer,
                    agent: direct, executablePath: executablePath, startedAtMs: nowMs, lastSeenAtMs: nowMs
                )
            }
            if let tracked { return tracked }
            if msgVersion >= 4 {
                let pTok = proc.parent_audit_token
                let pPID = audit_token_to_pid(pTok)
                let pVer = audit_token_to_pidversion(pTok)
                if let resp = attributionFromTokenLocked(pTok, for: uid, nowMs: nowMs) ??
                    attributionFromTokenLocked(proc.responsible_audit_token, for: uid, nowMs: nowMs) {
                    return TrackedProcess(
                        userID: uid, pid: pid,
                        pidVersion: pidVer,
                        parentPID: pPID,
                        parentPIDVersion: pVer,
                        rootPID: resp.rootPID,
                        rootPIDVersion: resp.rootPIDVersion,
                        agent: resp.agent,
                        executablePath: Self.esString(proc.executable.pointee.path),
                        startedAtMs: nowMs,
                        lastSeenAtMs: nowMs
                    )
                }
            }
            return nil
        }
    }

    private func recordFileEvent(
        operation: String,
        path rawPath: String,
        destinationPath: String?,
        detail: String?,
        tracked: TrackedProcess,
        proc: es_process_t,
        nowMs: Int64,
        sensitiveOverride: Bool? = nil
    ) {
        let primaryPath = destinationPath ?? rawPath
        guard !primaryPath.isEmpty else { return }
        let uid = audit_token_to_ruid(proc.audit_token)
        guard uid != 0, tracked.userID == uid else { return }
        let sensitive = sensitiveOverride ?? (isSensitivePath(rawPath, for: uid) || (destinationPath.map { isSensitivePath($0, for: uid) } ?? false))
        if !sensitive && Self.shouldIgnoreNoisyPath(primaryPath) {
            return
        }

        let signingID = Self.optionalESString(proc.signing_id)
        let key = CoalesceKey(userID: uid, pid: tracked.pid, pidVersion: tracked.pidVersion, operation: operation, path: primaryPath)

        lock.withLock {
            if let prev = recentFileCoalesce[key], nowMs - prev < 800 {
                return
            }
            pruneCoalescingLocked(nowMs: nowMs)
            recentFileCoalesce[key] = nowMs

            let state = userStateLocked(uid)
            state.fileEventsObserved &+= 1
            let seq = state.allocateSequence()
            let obs = ESFileObservation(
                seq: seq,
                timestampMs: nowMs,
                operation: operation,
                path: rawPath,
                destinationPath: destinationPath,
                pid: tracked.pid,
                pidVersion: tracked.pidVersion,
                rootPID: tracked.rootPID,
                agent: tracked.agent.rawValue,
                signingID: signingID,
                isSensitivePath: sensitive,
                detail: detail
            )
            fileBuffer.append(obs, for: uid, sequence: seq)
        }
    }

    private func recordSecurityEvent(
        kind: String,
        actor: SecurityActor,
        targetPID: Int32?,
        targetPathOrService: String?,
        detail: String?,
        nowMs: Int64
    ) {
        guard actor.userID != 0 else { return }
        let key = CoalesceKey(
            userID: actor.userID,
            pid: actor.pid,
            pidVersion: actor.ver,
            operation: kind,
            path: targetPathOrService ?? actor.path
        )
        lock.withLock {
            if let prev = recentFileCoalesce[key], nowMs - prev < 1500 {
                return
            }
            pruneCoalescingLocked(nowMs: nowMs)
            recentFileCoalesce[key] = nowMs

            let state = userStateLocked(actor.userID)
            state.securityEventsObserved &+= 1
            let seq = state.allocateSequence()
            let obs = ESSystemSecurityObservation(
                seq: seq,
                timestampMs: nowMs,
                kind: kind,
                pid: actor.pid,
                pidVersion: actor.ver,
                targetPID: targetPID,
                agent: actor.agent?.rawValue,
                actorPath: actor.path,
                targetPathOrService: targetPathOrService,
                detail: detail,
                signingID: actor.signingID
            )
            securityBuffer.append(obs, for: actor.userID, sequence: seq)
        }
    }

    // MARK: - Locked Helpers

    private func attributionFromTokenLocked(_ token: audit_token_t, for uid: uid_t, nowMs: Int64) -> (agent: AgentKind, rootPID: Int32, rootPIDVersion: Int32)? {
        let pid = audit_token_to_pid(token)
        let ver = audit_token_to_pidversion(token)
        guard uid != 0, audit_token_to_ruid(token) == uid, pid > 0 else { return nil }
        if let entry = trackedByPID[pid], entry.userID == uid, entry.pidVersion == ver {
            return (entry.agent, entry.rootPID, entry.rootPIDVersion)
        }
        if let exited = recentlyExited[ProcessIdentity(pid: pid, pidVersion: ver)], exited.userID == uid, exited.expiresAtMs >= nowMs {
            return (exited.agent, exited.rootPID, exited.rootPIDVersion)
        }
        return nil
    }

    private func pruneCoalescingLocked(nowMs: Int64) {
        guard recentFileCoalesce.count >= Self.maxBufferSize else { return }
        recentFileCoalesce = recentFileCoalesce.filter { nowMs - $0.value < 5000 }
        if recentFileCoalesce.count >= Self.maxBufferSize {
            for (key, _) in recentFileCoalesce.sorted(by: { $0.value < $1.value }).prefix(1024) {
                recentFileCoalesce.removeValue(forKey: key)
            }
        }
    }

    private func pruneRecentExitsLocked(nowMs: Int64) {
        guard recentlyExited.count >= Self.maxRecentExits else { return }
        recentlyExited = recentlyExited.filter { $0.value.expiresAtMs >= nowMs }
        if recentlyExited.count >= Self.maxRecentExits {
            for (key, _) in recentlyExited.sorted(by: { $0.value.expiresAtMs < $1.value.expiresAtMs }).prefix(256) {
                recentlyExited.removeValue(forKey: key)
            }
        }
    }

    private func pruneTrackingStateLocked(nowMs: Int64) {
        if trackedByPID.count >= Self.maxTrackedProcesses {
            let sorted = trackedByPID.sorted { $0.value.lastSeenAtMs < $1.value.lastSeenAtMs }.prefix(512)
            for (k, _) in sorted {
                trackedByPID.removeValue(forKey: k)
            }
        }
        pruneRecentExitsLocked(nowMs: nowMs)
    }

    private func snapshotLocked(for uid: uid_t, resident: UInt64, footprint: UInt64) -> ESExtensionStatusSnapshot {
        let state = userStateLocked(uid)
        let authorizationActive = clientState == .active && authorizationClient != nil && authorizationRules[uid]?.rules.isEmpty == false
        return ESExtensionStatusSnapshot(
            state: clientState,
            statusDetail: authorizationActive ? statusDetail.replacingOccurrences(of: "Observation-only", with: "Core protection and") : statusDetail,
            extensionPID: ownPID,
            totalEventsReceived: state.totalEventsReceived,
            forkCount: state.forkCount,
            execCount: state.execCount,
            exitCount: state.exitCount,
            fileEventsObserved: state.fileEventsObserved,
            securityEventsObserved: state.securityEventsObserved,
            shortLivedProcessesObserved: state.shortLivedProcessesObserved,
            trackedProcessCount: trackedByPID.values.filter { $0.userID == uid }.count,
            sequenceDropCount: sequenceDropCount,
            authenticatedXPCConnections: state.authenticatedXPCConnections,
            residentBytes: resident,
            physicalFootprintBytes: footprint,
            recentProcesses: processBuffer.recent(for: uid, limit: 12),
            supportsProtectedPolicy: true,
            authorizationActive: authorizationActive,
            processAuthorizationActive: clientState == .active && authorizationClient != nil &&
                authorizationRules[uid]?.rules.contains { $0.operations.contains(.process) } == true,
            instanceID: instanceID
        )
    }

    private func buildSnapshot(for uid: uid_t) -> ESExtensionStatusSnapshot {
        let mem = XPCConnectionHelper.currentProcessMemoryBytes()
        return lock.withLock { snapshotLocked(for: uid, resident: mem.resident, footprint: mem.footprint) }
    }

    private func drainBatch(sinceSeq: UInt64, for uid: uid_t) -> ESObservationBatch {
        let mem = XPCConnectionHelper.currentProcessMemoryBytes()
        return lock.withLock {
            ESObservationBatch(
                snapshot: snapshotLocked(for: uid, resident: mem.resident, footprint: mem.footprint),
                nextSeq: userStateLocked(uid).nextSeq &- 1,
                droppedBeforeSeq: [
                    processBuffer.droppedBefore(for: uid, since: sinceSeq),
                    fileBuffer.droppedBefore(for: uid, since: sinceSeq),
                    securityBuffer.droppedBefore(for: uid, since: sinceSeq)
                ].compactMap { $0 }.max(),
                processEvents: processBuffer.observations(for: uid, since: sinceSeq),
                fileEvents: fileBuffer.observations(for: uid, since: sinceSeq),
                securityEvents: securityBuffer.observations(for: uid, since: sinceSeq)
            )
        }
    }

    // MARK: - String & Path Helpers

    private static func esString(_ token: es_string_token_t) -> String {
        guard token.length > 0, let ptr = token.data else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: ptr, count: token.length), as: UTF8.self)
    }

    private static func optionalESString(_ token: es_string_token_t) -> String? {
        let str = esString(token)
        return str.isEmpty ? nil : str
    }

    private static func extractRedactedCommandLine(execEvent: es_event_exec_t) -> String? {
        var mutExec = execEvent
        let total = es_exec_arg_count(&mutExec)
        guard total > 0 else { return nil }
        let limit = min(total, 16)
        var parts: [String] = []
        parts.reserveCapacity(Int(limit))
        for i in 0..<limit {
            let token = es_exec_arg(&mutExec, i)
            let arg = esString(token)
            if !arg.isEmpty {
                parts.append(arg)
            }
        }
        guard !parts.isEmpty else { return nil }
        return SecretRedactor.redact(SecretRedactor.sanitizeSensitiveCommand(parts.joined(separator: " ")), maxLength: 280)
    }

    private static func procPath(pid: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        let len = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard len > 0 else { return nil }
        return String(cString: buf)
    }

    private func isSensitivePath(_ path: String, for uid: uid_t) -> Bool {
        let lower = path.lowercased()
        let name = URL(fileURLWithPath: lower).lastPathComponent
        if name == ".env" || name.hasPrefix(".env.") ||
            lower.contains("/.ssh/") || lower.contains("/.aws/") || lower.contains("/.gnupg/") ||
            lower.contains("/.kube/") || lower.contains("/.docker/config.json") ||
            lower.contains("/library/keychains/") ||
            lower.contains("/library/application support/google/chrome/") ||
            lower.contains("/library/safari/") ||
            lower.hasSuffix("/.claude/settings.json") ||
            lower.hasSuffix("/.codex/hooks.json") ||
            lower.hasSuffix("/.codex/config.toml") ||
            lower.hasSuffix("/.gemini/config/hooks.json") ||
            lower.hasSuffix("/.gemini/antigravity/hooks.json") ||
            lower.contains("/library/application support/agentstats/") {
            return true
        }
        let patterns = lock.withLock { users[uid]?.preparedPatterns ?? [] }
        return patterns.contains { $0.matches(path) }
    }

    private static func isSecurityRelevantXPCService(_ service: String) -> Bool {
        let lower = service.lowercased()
        return lower.contains("pasteboard") ||
            lower.contains("tccd") ||
            lower.contains("securityd") ||
            lower.contains("authorization") ||
            lower.contains("appleevents") ||
            lower.contains("accessibility") ||
            lower.contains("coreaudio") ||
            lower.contains("cmio") ||
            lower.contains("screencapture") ||
            lower.contains("replaykit") ||
            lower.contains("keychain") ||
            lower.contains("shortcuts") ||
            lower.contains("finder") ||
            lower.contains("systemevents")
    }

    private static func shouldIgnoreNoisyPath(_ path: String) -> Bool {
        let lower = path.lowercased()
        if lower.hasPrefix("/system/") || lower.hasPrefix("/usr/lib/") ||
            lower.hasPrefix("/private/var/db/") ||
            lower.hasPrefix("/private/var/log/") || lower.hasPrefix("/dev/") {
            return true
        }
        // Ignore macOS per-user cache subdirs inside `/private/var/folders/*/C/` while keeping `/T/` ($TMPDIR) observable.
        if lower.hasPrefix("/private/var/folders/") && (lower.contains("/c/") || lower.contains("/com.apple.")) {
            return true
        }
        // Electron/Chromium internal storage churn & own agent session-log/spool churn
        if lower.contains("/library/caches/") || lower.contains("/library/logs/") ||
            lower.contains("/code cache/") || lower.contains("/gpucache/") ||
            lower.contains("/dawn") || lower.contains("/local storage/") ||
            lower.contains("/session storage/") || lower.contains("/indexeddb/") ||
            lower.contains("/network persistent state") || lower.contains("/transportsecurity") ||
            lower.contains("/cookies-journal") || lower.contains("/reporting and nel") ||
            lower.contains("/trust tokens") ||
            (lower.contains("/library/application support/") && (lower.hasSuffix("-journal") || lower.hasSuffix("-wal") || lower.hasSuffix("-shm"))) ||
            lower.contains("/.codex/sessions/") || lower.contains("/.claude/projects/") ||
            lower.contains("/.claude/telemetry/") || lower.contains("/.claude/todos/") ||
            lower.contains("/.gemini/antigravity/brain/") ||
            lower.contains("/.gemini/antigravity/implicit/") ||
            lower.contains("/.gemini/antigravity/annotations/") ||
            lower.contains("/.gemini/antigravity/code_tracker/") ||
            lower.contains("agyhub_summaries_proto") ||
            lower.contains("conversation_summaries.db") ||
            lower.contains("/agentstats/spool/") ||
            lower.hasSuffix(".lock") && (lower.contains("/.git/") || lower.contains("library/application support/")) {
            return true
        }
        return false
    }
}

private let daemon = ESObservationDaemon()
daemon.start()
dispatchMain()
