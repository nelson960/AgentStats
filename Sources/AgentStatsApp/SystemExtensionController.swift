import AgentStatsCore
import AppKit
import Foundation
@preconcurrency import NetworkExtension
import SystemExtensions

public enum SystemExtensionActivationPhase: String, Equatable, Sendable {
    case notInstalled = "Not installed"
    case activating = "Activating"
    case awaitingApproval = "Awaiting approval"
    case disabledInSystemSettings = "Disabled in System Settings"
    case enabled = "Enabled"
    case rebootRequired = "Reboot required"
    case uninstalling = "Uninstalling"
    case failed = "Failed"
}

public enum OSObservationIssue: Hashable, Sendable {
    case endpointSecurity(OSObservationStatus)
    case networkFilter(OSObservationStatus)

    fileprivate var isEndpointSecurity: Bool {
        if case .endpointSecurity = self { return true }
        return false
    }

    public var bannerTitle: String {
        switch self {
        case .endpointSecurity(.accessRequired): return "Endpoint Security needs access in Privacy & Security."
        case .endpointSecurity(.restartRequired): return "Restart your Mac to resume Endpoint Security."
        case .networkFilter(.restartRequired): return "Restart your Mac to resume Network Filter."
        case .endpointSecurity: return "Endpoint Security observation is unavailable."
        case .networkFilter: return "Network Filter observation is unavailable."
        }
    }
}

@MainActor
public final class SystemExtensionController: NSObject, ObservableObject, ProtectedPolicyAuthority {
    @Published public private(set) var esActivationPhase: SystemExtensionActivationPhase = .notInstalled
    @Published public private(set) var neActivationPhase: SystemExtensionActivationPhase = .notInstalled
    @Published public private(set) var esActivationNote: String?
    @Published public private(set) var neActivationNote: String?

    @Published public private(set) var esSnapshot: ESExtensionStatusSnapshot?
    @Published public private(set) var neSnapshot: NEExtensionStatusSnapshot?
    @Published public private(set) var esDroppedDeltaCount: UInt64 = 0
    @Published public private(set) var neDroppedDeltaCount: UInt64 = 0
    @Published public private(set) var neManagerEnabled: Bool = false
    @Published public private(set) var neManagerStateKnown: Bool = false
    @Published public private(set) var neManagerStatusDetail: String?
    @Published public private(set) var esXPCError: String?
    @Published public private(set) var neXPCError: String?
    @Published public private(set) var isBusy: Bool = false
    @Published public private(set) var observationIssues: [OSObservationIssue] = []
    @Published public private(set) var pendingExtensionCleanupCount = 0

    private weak var preferences: ActivityPreferences?
    private let requestQueue = DispatchQueue(label: "com.agentstats.sysext.requests", qos: .userInitiated)
    private var activeRequests: [ObjectIdentifier: (kind: ExtensionTarget, isPropertiesQuery: Bool)] = [:]
    private var autoEnableFilterOnActivation = false
    private var pendingOpenSettingsOnApproval: Set<ExtensionTarget> = []
    private var hasCheckedESProperties = false
    private var hasCheckedNEProperties = false
    private var hasCheckedNEFilter = false
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private var lastESSeq: UInt64 = 0
    private var lastNESeq: UInt64 = 0
    private var lastESExtensionPID: Int32?
    private var lastNEExtensionPID: Int32?
    private var lastESInstanceID: UUID?
    private var lastNEInstanceID: UUID?
    private var persistedESCursor: OSObservationCursor?
    private var persistedNECursor: OSObservationCursor?
    private var isFetchingESDelta = false
    private var isFetchingNEDelta = false
    private var esStatusRequest: UUID?
    private var neStatusRequest: UUID?
    private var isLoadingNEFilter = false
    private var isSyncingProtectedPolicy = false
    private var lastStatusRefreshUptime: TimeInterval = -.infinity
    private var upgradedInSession: Set<ExtensionTarget> = []
    private var pendingCleanupByTarget: [ExtensionTarget: Int] = [:]

    private static func bundledExtensionVersion(for target: ExtensionTarget) -> String? {
        let url = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/SystemExtensions/\(target.bundleID).systemextension/Contents/Info.plist")
        guard let dict = NSDictionary(contentsOf: url) else { return nil }
        return dict["CFBundleVersion"] as? String
    }

    public func configurePreferences(_ preferences: ActivityPreferences) {
        self.preferences = preferences
        recomputeObservationIssues()
    }

    public func restoreObservationCursors(from store: HistoryStore?) throws {
        persistedESCursor = try store?.loadObservationCursor(for: .es)
        persistedNECursor = try store?.loadObservationCursor(for: .ne)
    }

    private enum ExtensionTarget {
        case endpointSecurity
        case networkFilter

        var bundleID: String {
            switch self {
            case .endpointSecurity: return SystemExtensionConstants.esBundleID
            case .networkFilter: return SystemExtensionConstants.neBundleID
            }
        }
    }

    public var isRunningFromApplications: Bool {
        let path = Bundle.main.bundleURL.resolvingSymlinksInPath().path
        return path.hasPrefix("/Applications/")
    }

    private var observationCoverage: OSObservationCoverage {
        OSObservationCoverage(esEnabled: esActivationPhase == .enabled, esState: esSnapshot?.state,
                              esConnectionHealthy: esXPCError == nil,
                              neEnabled: neActivationPhase == .enabled, filterEnabled: neManagerStateKnown && neManagerEnabled,
                              neState: neSnapshot?.state, neConnectionHealthy: neXPCError == nil)
    }

    public var isEndpointSecurityActive: Bool { observationCoverage.endpointSecurityActive }
    public var isNetworkFilterActive: Bool { observationCoverage.networkFilterActive }

    public var endpointSecurityStatus: OSObservationStatus {
        if isEndpointSecurityActive { return .active }
        if let status = registrationStatus(esActivationPhase, checked: hasCheckedESProperties) { return status }
        if esSnapshot?.state == .missingFullDiskAccess { return .accessRequired }
        if esSnapshot != nil || esXPCError != nil { return .unavailable }
        return .checking
    }

    public var networkFilterStatus: OSObservationStatus {
        if isNetworkFilterActive { return .active }
        if let status = registrationStatus(neActivationPhase, checked: hasCheckedNEProperties) { return status }
        if isBusy || !hasCheckedNEFilter || (!neManagerStateKnown && isLoadingNEFilter) { return .checking }
        if !neManagerStateKnown { return .unavailable }
        if !neManagerEnabled { return .off }
        if neSnapshot != nil || neXPCError != nil { return .unavailable }
        return .checking
    }

    private func registrationStatus(_ phase: SystemExtensionActivationPhase, checked: Bool) -> OSObservationStatus? {
        guard checked else { return .checking }
        switch phase {
        case .notInstalled, .disabledInSystemSettings: return .off
        case .uninstalling, .rebootRequired: return .restartRequired
        case .activating: return .checking
        case .awaitingApproval: return .awaitingApproval
        case .enabled: return nil
        case .failed: return .unavailable
        }
    }

    public func refreshStatus() {
        lastStatusRefreshUptime = ProcessInfo.processInfo.systemUptime
        queryExtensionProperties(for: .endpointSecurity)
        queryExtensionProperties(for: .networkFilter)
        loadNetworkFilterState()
    }

    public func refreshStatusIfNeeded() {
        if ProcessInfo.processInfo.systemUptime - lastStatusRefreshUptime >= 10 {
            refreshStatus()
        }
    }

    public func activateEndpointSecurityExtension() {
        guard isRunningFromApplications else { return }
        if esActivationPhase == .disabledInSystemSettings || esActivationPhase == .awaitingApproval || esActivationPhase == .uninstalling {
            openExtensionsSettings()
        } else if esActivationPhase != .enabled {
            pendingOpenSettingsOnApproval.insert(.endpointSecurity)
            submitRequest(target: .endpointSecurity)
        }
    }

    public func activateNetworkFilterExtension() {
        guard isRunningFromApplications else { return }
        if neActivationPhase == .disabledInSystemSettings || neActivationPhase == .awaitingApproval || neActivationPhase == .uninstalling {
            openExtensionsSettings()
        } else if neActivationPhase == .enabled {
            if neManagerStateKnown && !neManagerEnabled { enableNetworkFilter() }
        } else {
            pendingOpenSettingsOnApproval.insert(.networkFilter)
            autoEnableFilterOnActivation = true
            submitRequest(target: .networkFilter)
        }
    }

    public func recheckEndpointSecurityClient() {
        pollESXPCStatus(recheckClient: true)
    }

    private func enableNetworkFilter() {
        guard neActivationPhase == .enabled, !isBusy, !isSyncingProtectedPolicy else { return }
        isBusy = true
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] loadError in
            if let loadError {
                Task { @MainActor [weak self] in
                    self?.isBusy = false
                    self?.neManagerStateKnown = false
                    self?.neManagerEnabled = false
                    self?.neSnapshot = nil
                    self?.neManagerStatusDetail = "Load failed: \(loadError.localizedDescription)"
                    self?.recomputeObservationIssues()
                }
                return
            }

            // An already enabled matching configuration needs no additional consent request.
            if manager.isEnabled, manager.providerConfiguration?.filterDataProviderBundleIdentifier == SystemExtensionConstants.neBundleID,
               manager.providerConfiguration?.filterSockets == true {
                Task { @MainActor [weak self] in
                    self?.isBusy = false
                    self?.loadNetworkFilterState()
                }
                return
            }
            let config = manager.providerConfiguration ?? NEFilterProviderConfiguration()
            config.filterSockets = true
            config.filterPackets = false
            config.filterDataProviderBundleIdentifier = SystemExtensionConstants.neBundleID
            manager.providerConfiguration = config
            manager.localizedDescription = "AgentStats Network Filter"
            manager.isEnabled = true
            manager.saveToPreferences { [weak self] saveError in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.isBusy = false
                    self.neManagerStateKnown = false
                    self.neManagerEnabled = false
                    self.neSnapshot = nil
                    if let saveError {
                        let ns = saveError as NSError
                        self.neManagerStatusDetail = "Save failed (\(ns.domain) #\(ns.code)): \(saveError.localizedDescription)"
                    } else {
                        self.loadNetworkFilterState()
                    }
                    self.recomputeObservationIssues()
                }
            }
        }
    }

    public func openFullDiskAccessSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    public func openExtensionsSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    public func openNetworkSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    // MARK: - OSSystemExtensionManager

    private func submitRequest(target: ExtensionTarget) {
        guard !activeRequests.values.contains(where: { $0.kind == target && !$0.isPropertiesQuery }) else { return }
        activeRequests = activeRequests.filter { $0.value.kind != target }
        let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: target.bundleID, queue: requestQueue)
        request.delegate = self
        activeRequests[ObjectIdentifier(request)] = (target, false)
        if target == .endpointSecurity && esActivationPhase == .enabled {
            esActivationNote = "Updating extension…"
        } else if target == .networkFilter && neActivationPhase == .enabled {
            neActivationNote = "Updating extension…"
        } else {
            applyPhase(.activating, note: "Submitting activation…", for: target)
        }
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    private func queryExtensionProperties(for target: ExtensionTarget) {
        guard !activeRequests.values.contains(where: { $0.kind == target }) else { return }
        let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: target.bundleID, queue: requestQueue)
        request.delegate = self
        activeRequests[ObjectIdentifier(request)] = (target, true)
        OSSystemExtensionManager.shared.submitRequest(request)
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(5))
            guard let self, let info = self.activeRequests.removeValue(forKey: ObjectIdentifier(request)) else { return }
            if info.kind == .endpointSecurity { self.hasCheckedESProperties = true }
            if info.kind == .networkFilter { self.hasCheckedNEProperties = true }
            self.applyPhase(.failed, note: "System extension status check timed out.", for: info.kind)
        }
    }

    private func loadNetworkFilterState() {
        guard !isLoadingNEFilter, !isBusy, !isSyncingProtectedPolicy else { return }
        isLoadingNEFilter = true
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] error in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isLoadingNEFilter = false
                guard !self.isBusy else { return }
                if let error {
                    let ns = error as NSError
                    self.neManagerStateKnown = false
                    self.neManagerEnabled = false
                    self.neManagerStatusDetail = "Load failed (\(ns.domain) #\(ns.code)): \(error.localizedDescription)"
                } else {
                    self.neManagerStateKnown = true
                    let config = manager.providerConfiguration
                    self.neManagerEnabled = manager.isEnabled &&
                        config?.filterDataProviderBundleIdentifier == SystemExtensionConstants.neBundleID &&
                        config?.filterSockets == true
                    if self.neManagerEnabled {
                        self.neManagerStatusDetail = "Configured & enabled (\(SystemExtensionConstants.neBundleID))."
                    } else {
                        self.neManagerStatusDetail = "Not enabled in NEFilterManager."
                    }
                }
                if !self.neManagerEnabled {
                    self.neSnapshot = nil
                    self.neXPCError = nil
                    self.neStatusRequest = nil
                }
                self.hasCheckedNEFilter = true
                self.recomputeObservationIssues()
                self.pollNEXPCStatus()
            }
        }
    }

    // MARK: - Authenticated XPC Polling

    private func pollESXPCStatus(recheckClient: Bool) {
        guard esActivationPhase == .enabled, esStatusRequest == nil else { return }
        let requestID = UUID()
        esStatusRequest = requestID
        let connection = NSXPCConnection(machServiceName: SystemExtensionConstants.esMachServiceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: AgentStatsESXPCProtocol.self)
        XPCConnectionHelper.configureOutgoingExtensionConnection(connection, extensionBundleID: SystemExtensionConstants.esBundleID)

        let handler: (Data?, NSError?) -> Void = { [weak self] data, error in
            Task { @MainActor [weak self] in
                defer { connection.invalidate() }
                guard let self, self.esStatusRequest == requestID else { return }
                self.esStatusRequest = nil
                guard self.esActivationPhase == .enabled else { return }
                if let data, error == nil,
                   let decoded = try? JSONDecoder().decode(ESExtensionStatusSnapshot.self, from: data) {
                    if self.lastESExtensionPID != decoded.extensionPID || self.lastESInstanceID != decoded.instanceID {
                        self.lastESSeq = decoded.instanceID != nil && self.persistedESCursor?.instanceID == decoded.instanceID ? self.persistedESCursor?.sequence ?? 0 : 0
                    }
                    self.lastESExtensionPID = decoded.extensionPID
                    self.lastESInstanceID = decoded.instanceID
                    self.esXPCError = nil
                    self.esSnapshot = decoded
                } else {
                    self.esSnapshot = nil
                    self.esXPCError = error?.localizedDescription ?? "Invalid Endpoint Security status response."
                }
                self.recomputeObservationIssues()
            }
        }
        connection.resume()
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ handler(nil, $0 as NSError) })
                as? AgentStatsESXPCProtocol else {
            handler(nil, nil)
            return
        }
        if recheckClient {
            proxy.recheckClient(reply: handler)
        } else {
            proxy.fetchStatus(reply: handler)
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) {
            handler(nil, NSError(domain: NSCocoaErrorDomain, code: NSXPCConnectionInterrupted,
                                 userInfo: [NSLocalizedDescriptionKey: "Endpoint Security status check timed out."]))
        }
    }

    private func pollNEXPCStatus() {
        guard neActivationPhase == .enabled, neManagerEnabled, neStatusRequest == nil else { return }
        let requestID = UUID()
        neStatusRequest = requestID
        let connection = NSXPCConnection(machServiceName: SystemExtensionConstants.neMachServiceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: AgentStatsNEXPCProtocol.self)
        XPCConnectionHelper.configureOutgoingExtensionConnection(connection, extensionBundleID: SystemExtensionConstants.neBundleID)

        let handler: (Data?, NSError?) -> Void = { [weak self] data, error in
            Task { @MainActor [weak self] in
                defer { connection.invalidate() }
                guard let self, self.neStatusRequest == requestID else { return }
                self.neStatusRequest = nil
                guard self.neActivationPhase == .enabled, self.neManagerEnabled else { return }
                if let data, error == nil,
                   let decoded = try? JSONDecoder().decode(NEExtensionStatusSnapshot.self, from: data) {
                    if self.lastNEExtensionPID != decoded.extensionPID || self.lastNEInstanceID != decoded.instanceID {
                        self.lastNESeq = decoded.instanceID != nil && self.persistedNECursor?.instanceID == decoded.instanceID ? self.persistedNECursor?.sequence ?? 0 : 0
                    }
                    self.lastNEExtensionPID = decoded.extensionPID
                    self.lastNEInstanceID = decoded.instanceID
                    self.neXPCError = nil
                    self.neSnapshot = decoded
                } else {
                    self.neSnapshot = nil
                    self.neXPCError = error?.localizedDescription ?? "Invalid Network Filter status response."
                }
                self.recomputeObservationIssues()
            }
        }
        connection.resume()
        guard let proxy = connection.remoteObjectProxyWithErrorHandler({ handler(nil, $0 as NSError) })
                as? AgentStatsNEXPCProtocol else {
            handler(nil, nil)
            return
        }
        proxy.fetchStatus(reply: handler)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) {
            handler(nil, NSError(domain: NSCocoaErrorDomain, code: NSXPCConnectionInterrupted,
                                 userInfo: [NSLocalizedDescriptionKey: "Network Filter status check timed out."]))
        }
    }

    public func fetchObservationDeltas(
        esSeedBundle: ESObservationSeedBundle,
        neSeeds: [NETrackedAgentSeed]
    ) async -> (es: ESObservationBatch?, ne: NEFlowBatch?) {
        let shouldPollES = isEndpointSecurityActive && !isFetchingESDelta && esStatusRequest == nil
        let shouldPollNE = isNetworkFilterActive && !isFetchingNEDelta && neStatusRequest == nil

        let esSeq = lastESSeq
        let neSeq = lastNESeq
        let esPID = lastESExtensionPID
        let nePID = lastNEExtensionPID
        let esInstance = lastESInstanceID
        let neInstance = lastNEInstanceID
        let shouldEncodeBundle = !esSeedBundle.seeds.isEmpty || !esSeedBundle.sensitivePatterns.isEmpty
        let esSeedsData = shouldEncodeBundle ? (try? encoder.encode(esSeedBundle)) : nil
        let neSeedsData = neSeeds.isEmpty ? nil : (try? encoder.encode(neSeeds))

        if shouldPollES { isFetchingESDelta = true }
        if shouldPollNE { isFetchingNEDelta = true }

        async let esTask: ESObservationBatch? = shouldPollES
            ? Self.fetchESBatchXPC(sinceSeq: esSeq, seedsData: esSeedsData)
            : nil
        async let neTask: NEFlowBatch? = shouldPollNE
            ? Self.fetchNEBatchXPC(sinceSeq: neSeq, seedsData: neSeedsData)
            : nil

        var (esBatch, neBatch) = await (esTask, neTask)

        if shouldPollES {
            if !isEndpointSecurityActive || lastESExtensionPID != esPID || lastESInstanceID != esInstance || esStatusRequest != nil {
                esBatch = nil
            } else if let batch = esBatch {
                lastESExtensionPID = batch.snapshot.extensionPID
                lastESInstanceID = batch.snapshot.instanceID
                esSnapshot = batch.snapshot
                esXPCError = nil
                if esPID != batch.snapshot.extensionPID || esInstance != batch.snapshot.instanceID || batch.nextSeq < esSeq {
                    lastESSeq = 0
                    // Refetch from zero so a restart cannot skip the new process's early events.
                    esBatch = nil
                } else if batch.snapshot.state != .active {
                    esBatch = nil
                } else if batch.droppedBeforeSeq != nil {
                    esDroppedDeltaCount &+= 1
                }
            } else {
                esSnapshot = nil
                esXPCError = "Endpoint Security observation request failed."
            }
            if esBatch == nil { isFetchingESDelta = false }
            recomputeObservationIssues()
        }
        if shouldPollNE {
            if !isNetworkFilterActive || lastNEExtensionPID != nePID || lastNEInstanceID != neInstance || neStatusRequest != nil {
                neBatch = nil
            } else if let batch = neBatch {
                lastNEExtensionPID = batch.snapshot.extensionPID
                lastNEInstanceID = batch.snapshot.instanceID
                neSnapshot = batch.snapshot
                neXPCError = nil
                if nePID != batch.snapshot.extensionPID || neInstance != batch.snapshot.instanceID || batch.nextSeq < neSeq {
                    lastNESeq = 0
                    neBatch = nil
                } else if batch.snapshot.state != .active {
                    neBatch = nil
                } else if batch.droppedBeforeSeq != nil {
                    neDroppedDeltaCount &+= 1
                }
            } else {
                neSnapshot = nil
                neXPCError = "Network Filter observation request failed."
            }
            if neBatch == nil { isFetchingNEDelta = false }
            recomputeObservationIssues()
        }
        return (esBatch, neBatch)
    }

    /// Advances XPC extension delta cursors strictly after durable persistence succeeds.
    public func completeObservationDeltas(esBatch: ESObservationBatch?, neBatch: NEFlowBatch?, committed: Bool) {
        if let esBatch {
            if committed && lastESExtensionPID == esBatch.snapshot.extensionPID && lastESInstanceID == esBatch.snapshot.instanceID {
                lastESSeq = max(lastESSeq, esBatch.nextSeq)
                if let instance = esBatch.snapshot.instanceID { persistedESCursor = OSObservationCursor(instanceID: instance, sequence: lastESSeq) }
            }
            isFetchingESDelta = false
        }
        if let neBatch {
            if committed && lastNEExtensionPID == neBatch.snapshot.extensionPID && lastNEInstanceID == neBatch.snapshot.instanceID {
                lastNESeq = max(lastNESeq, neBatch.nextSeq)
                if let instance = neBatch.snapshot.instanceID { persistedNECursor = OSObservationCursor(instanceID: instance, sequence: lastNESeq) }
            }
            isFetchingNEDelta = false
        }
    }

    private func readEndpointPolicy() async throws -> ProtectedPolicyState {
        guard hasCheckedESProperties else { throw CocoaError(.xpcConnectionInterrupted) }
        switch esActivationPhase {
        case .notInstalled, .disabledInSystemSettings, .uninstalling: return .unavailable
        case .enabled: break
        default: throw CocoaError(.xpcConnectionInterrupted)
        }
        guard let snapshot = esSnapshot else { throw CocoaError(.xpcConnectionInterrupted) }
        guard snapshot.supportsProtectedPolicy == true else { return .unavailable }
        guard let data = try await Self.protectedPolicyXPC(update: nil) else { return .unconfigured }
        return .configured(try decoder.decode(GuardPolicySnapshot.self, from: data))
    }

    private func commitEndpointPolicy(_ update: ESProtectedPolicyUpdate) async throws -> GuardPolicySnapshot {
        guard let data = try await Self.protectedPolicyXPC(update: encoder.encode(update)) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        pollESXPCStatus(recheckClient: false)
        return try decoder.decode(GuardPolicySnapshot.self, from: data)
    }

    private func managedNetworkConfiguration() async throws -> NEFilterManager? {
        guard hasCheckedNEProperties else { throw CocoaError(.xpcConnectionInterrupted) }
        guard neActivationPhase == .enabled || neActivationPhase == .disabledInSystemSettings else { return nil }
        let manager = NEFilterManager.shared()
        try await manager.loadFromPreferences()
        guard manager.providerConfiguration?.filterDataProviderBundleIdentifier == SystemExtensionConstants.neBundleID else { return nil }
        return manager
    }

    private func networkPolicy(in manager: NEFilterManager?) throws -> GuardPolicySnapshot? {
        guard let data = (manager?.providerConfiguration?.vendorConfiguration?[NENetworkPolicyConfiguration.key] as? [String: Data])?[String(getuid())] else { return nil }
        return try NENetworkPolicyConfiguration.decode(data)
    }

    private func publishNetworkPolicy(_ policy: GuardPolicySnapshot, in manager: NEFilterManager?) async throws {
        guard let manager, let configuration = manager.providerConfiguration else { return }
        if var previous = try networkPolicy(in: manager) {
            previous.updatedAt = policy.updatedAt
            if previous == policy { return }
        }
        var vendor = configuration.vendorConfiguration ?? [:]
        var policies = vendor[NENetworkPolicyConfiguration.key] as? [String: Data] ?? [:]
        let data = try encoder.encode(policy)
        _ = try NENetworkPolicyConfiguration.decode(data)
        policies[String(getuid())] = data
        vendor[NENetworkPolicyConfiguration.key] = policies
        configuration.vendorConfiguration = vendor
        manager.providerConfiguration = configuration
        try await manager.saveToPreferences()
    }

    private func beginProtectedPolicySync() async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 5
        while isSyncingProtectedPolicy || isLoadingNEFilter || isBusy {
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw CocoaError(.xpcConnectionInterrupted) }
            try await Task.sleep(for: .milliseconds(25))
        }
        isSyncingProtectedPolicy = true
    }

    public func readProtectedPolicy() async throws -> ProtectedPolicyState {
        try await beginProtectedPolicySync()
        defer { isSyncingProtectedPolicy = false }
        let endpoint = try await readEndpointPolicy()
        let manager = try await managedNetworkConfiguration()
        let network = try networkPolicy(in: manager)
        switch endpoint {
        case .configured(let es):
            if let network, network.policyVersion > es.policyVersion {
                let migrated = try await commitEndpointPolicy(ESProtectedPolicyUpdate(expectedVersion: es.policyVersion, policy: network))
                try await publishNetworkPolicy(migrated, in: manager)
                return .configured(migrated)
            }
            try await publishNetworkPolicy(es, in: manager)
            return .configured(es)
        case .unconfigured:
            if let network {
                let migrated = try await commitEndpointPolicy(ESProtectedPolicyUpdate(expectedVersion: nil, policy: network))
                try await publishNetworkPolicy(migrated, in: manager)
                return .configured(migrated)
            }
            return .unconfigured
        case .unavailable:
            if let network { return .configured(network) }
            return manager == nil ? .unavailable : .unconfigured
        }
    }

    public func commitProtectedPolicy(_ update: ESProtectedPolicyUpdate) async throws -> GuardPolicySnapshot {
        try await beginProtectedPolicySync()
        defer { isSyncingProtectedPolicy = false }
        let endpoint = try await readEndpointPolicy()
        let manager = try await managedNetworkConfiguration()
        let network = try networkPolicy(in: manager)
        let saved: GuardPolicySnapshot
        switch endpoint {
        case .configured(let es):
            guard es.policyVersion == update.expectedVersion,
                  (network?.policyVersion ?? 0) <= es.policyVersion else { throw GuardPolicyTransactionError.policyChanged }
            saved = try await commitEndpointPolicy(update)
        case .unconfigured:
            guard network == nil, update.expectedVersion == nil else { throw GuardPolicyTransactionError.policyChanged }
            saved = try await commitEndpointPolicy(update)
        case .unavailable:
            guard manager != nil, network?.policyVersion == update.expectedVersion else { throw GuardPolicyTransactionError.policyChanged }
            var policy = update.policy
            let version = max(policy.policyVersion, network?.policyVersion ?? 0)
            guard version > 0, version < Int.max - 1 else { throw CocoaError(.fileWriteUnknown) }
            policy.policyVersion = version + 1
            policy.updatedAt = Date()
            saved = policy
        }
        do {
            try await publishNetworkPolicy(saved, in: manager)
        } catch {
            if case .unavailable = endpoint {
                throw error
            }
            throw NSError(
                domain: "com.agentstats.policy",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Endpoint Security saved policy v\(saved.policyVersion), but updating the Network Filter failed: \(error.localizedDescription)"]
            )
        }
        return saved
    }

    private nonisolated static func protectedPolicyXPC(update: Data?) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            let connection = NSXPCConnection(machServiceName: SystemExtensionConstants.esMachServiceName, options: .privileged)
            connection.remoteObjectInterface = NSXPCInterface(with: AgentStatsESXPCProtocol.self)
            XPCConnectionHelper.configureOutgoingExtensionConnection(connection, extensionBundleID: SystemExtensionConstants.esBundleID)
            let lock = NSLock()
            var resumed = false
            let finish: (Data?, Error?) -> Void = { data, error in
                let shouldResume = lock.withLock {
                    if resumed { return false }
                    resumed = true
                    return true
                }
                guard shouldResume else { return }
                connection.invalidate()
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: data) }
            }
            connection.invalidationHandler = { finish(nil, CocoaError(.xpcConnectionInterrupted)) }
            connection.resume()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) { finish(nil, CocoaError(.xpcConnectionInterrupted)) }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ finish(nil, $0) }) as? AgentStatsESXPCProtocol else {
                finish(nil, CocoaError(.xpcConnectionInterrupted))
                return
            }
            if let update {
                guard let commit = proxy.commitProtectedPolicy else { finish(nil, CocoaError(.featureUnsupported)); return }
                commit(update) { finish($0, $1) }
            } else {
                guard let fetch = proxy.fetchProtectedPolicy else { finish(nil, CocoaError(.featureUnsupported)); return }
                fetch { finish($0, $1) }
            }
        }
    }

    private nonisolated static func fetchESBatchXPC(
        sinceSeq: UInt64,
        seedsData: Data?
    ) async -> ESObservationBatch? {
        await withCheckedContinuation { continuation in
            let connection = NSXPCConnection(machServiceName: SystemExtensionConstants.esMachServiceName, options: .privileged)
            connection.remoteObjectInterface = NSXPCInterface(with: AgentStatsESXPCProtocol.self)
            XPCConnectionHelper.configureOutgoingExtensionConnection(connection, extensionBundleID: SystemExtensionConstants.esBundleID)

            let resumeLock = NSLock()
            var resumed = false
            let finish: (ESObservationBatch?) -> Void = { batch in
                resumeLock.lock()
                let shouldResume = !resumed
                resumed = true
                resumeLock.unlock()
                if shouldResume {
                    connection.invalidate()
                    continuation.resume(returning: batch)
                }
            }

            connection.invalidationHandler = { finish(nil) }
            connection.resume()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) { finish(nil) }

            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in finish(nil) }) as? AgentStatsESXPCProtocol else {
                finish(nil)
                return
            }

            proxy.fetchObservations(sinceSeq: sinceSeq, seedsData: seedsData) { data, error in
                guard error == nil, let data, let decoded = try? JSONDecoder().decode(ESObservationBatch.self, from: data) else {
                    finish(nil)
                    return
                }
                finish(decoded)
            }
        }
    }

    private nonisolated static func fetchNEBatchXPC(
        sinceSeq: UInt64,
        seedsData: Data?
    ) async -> NEFlowBatch? {
        await withCheckedContinuation { continuation in
            let connection = NSXPCConnection(machServiceName: SystemExtensionConstants.neMachServiceName, options: .privileged)
            connection.remoteObjectInterface = NSXPCInterface(with: AgentStatsNEXPCProtocol.self)
            XPCConnectionHelper.configureOutgoingExtensionConnection(connection, extensionBundleID: SystemExtensionConstants.neBundleID)

            let resumeLock = NSLock()
            var resumed = false
            let finish: (NEFlowBatch?) -> Void = { batch in
                resumeLock.lock()
                let shouldResume = !resumed
                resumed = true
                resumeLock.unlock()
                if shouldResume {
                    connection.invalidate()
                    continuation.resume(returning: batch)
                }
            }

            connection.invalidationHandler = { finish(nil) }
            connection.resume()
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) { finish(nil) }

            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in finish(nil) }) as? AgentStatsNEXPCProtocol else {
                finish(nil)
                return
            }

            proxy.fetchFlows(sinceSeq: sinceSeq, seedsData: seedsData) { data, error in
                guard error == nil, let data, let decoded = try? JSONDecoder().decode(NEFlowBatch.self, from: data) else {
                    finish(nil)
                    return
                }
                finish(decoded)
            }
        }
    }
}

extension SystemExtensionController: OSSystemExtensionRequestDelegate {
    nonisolated public func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    nonisolated public func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        let key = ObjectIdentifier(request)
        Task { @MainActor [weak self] in
            guard let self, let info = self.activeRequests[key] else { return }
            self.applyPhase(.awaitingApproval, note: "Approve in System Settings → Login Items & Extensions.", for: info.kind)
            if self.pendingOpenSettingsOnApproval.remove(info.kind) != nil {
                self.openExtensionsSettings()
            }
        }
    }

    nonisolated public func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        let key = ObjectIdentifier(request)
        Task { @MainActor [weak self] in
            guard let self, let info = self.activeRequests[key], !info.isPropertiesQuery else { return }
            self.activeRequests.removeValue(forKey: key)
            self.pendingOpenSettingsOnApproval.remove(info.kind)
            let phase: SystemExtensionActivationPhase = result == .willCompleteAfterReboot ? .rebootRequired : .enabled
            self.applyPhase(phase, note: result == .willCompleteAfterReboot ? "Activation completes after reboot." : "Activated.", for: info.kind)
            if info.kind == .endpointSecurity {
                self.pollESXPCStatus(recheckClient: true)
            } else {
                let shouldEnable = phase == .enabled && self.autoEnableFilterOnActivation
                self.autoEnableFilterOnActivation = false
                if shouldEnable {
                    self.enableNetworkFilter()
                } else {
                    self.pollNEXPCStatus()
                }
            }
            self.refreshStatus()
        }
    }

    nonisolated public func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let key = ObjectIdentifier(request)
        let ns = error as NSError
        Task { @MainActor [weak self] in
            guard let self, let info = self.activeRequests.removeValue(forKey: key) else { return }
            if info.isPropertiesQuery {
                if info.kind == .endpointSecurity { self.hasCheckedESProperties = true }
                if info.kind == .networkFilter { self.hasCheckedNEProperties = true }
            }
            if !info.isPropertiesQuery {
                self.pendingOpenSettingsOnApproval.remove(info.kind)
                if info.kind == .networkFilter { self.autoEnableFilterOnActivation = false }
            }
            let message = Self.friendlyExtensionError(ns)
            self.applyPhase(.failed, note: message, for: info.kind)
        }
    }

    nonisolated public func request(
        _ request: OSSystemExtensionRequest,
        foundProperties properties: [OSSystemExtensionProperties]
    ) {
        let key = ObjectIdentifier(request)
        let summary = properties.map { (enabled: $0.isEnabled, awaiting: $0.isAwaitingUserApproval, uninstalling: $0.isUninstalling, version: "\($0.bundleShortVersion)(\($0.bundleVersion))", bundleVersion: $0.bundleVersion) }
        Task { @MainActor [weak self] in
            guard let self, let info = self.activeRequests.removeValue(forKey: key) else { return }
            if info.isPropertiesQuery {
                if info.kind == .endpointSecurity { self.hasCheckedESProperties = true }
                if info.kind == .networkFilter { self.hasCheckedNEProperties = true }
            }
            let current = summary.filter { !$0.uninstalling }
            self.pendingCleanupByTarget[info.kind] = summary.filter { $0.uninstalling }.count
            let cleanupCount = self.pendingCleanupByTarget.values.reduce(0, +)
            if self.pendingExtensionCleanupCount != cleanupCount {
                self.pendingExtensionCleanupCount = cleanupCount
            }
            if let active = current.first(where: { $0.enabled }) {
                self.applyPhase(.enabled, note: "Active v\(active.version)", for: info.kind)
                if let bundledVer = Self.bundledExtensionVersion(for: info.kind),
                   bundledVer.compare(active.bundleVersion, options: .numeric) == .orderedDescending,
                   Bundle.main.bundleURL.path.hasPrefix("/Applications/"),
                   !self.upgradedInSession.contains(info.kind) {
                    self.upgradedInSession.insert(info.kind)
                    self.submitRequest(target: info.kind)
                }
                if info.kind == .endpointSecurity {
                    self.pollESXPCStatus(recheckClient: true)
                } else {
                    self.pollNEXPCStatus()
                }
            } else if current.contains(where: { $0.awaiting }) {
                self.applyPhase(.awaitingApproval, note: "Approve in System Settings → Login Items & Extensions.", for: info.kind)
            } else if !current.isEmpty {
                self.applyPhase(.disabledInSystemSettings, note: "Turn ON in System Settings → Login Items & Extensions.", for: info.kind)
            } else if summary.contains(where: { $0.uninstalling }) {
                self.applyPhase(.uninstalling, note: "Uninstalling (reboot may be required).", for: info.kind)
            } else {
                self.applyPhase(.notInstalled, note: nil, for: info.kind)
            }
        }
    }

    private func applyPhase(_ phase: SystemExtensionActivationPhase, note: String?, for target: ExtensionTarget) {
        switch target {
        case .endpointSecurity:
            esActivationPhase = phase
            esActivationNote = note
            if phase != .enabled {
                esSnapshot = nil
                esXPCError = nil
                esStatusRequest = nil
            }
        case .networkFilter:
            neActivationPhase = phase
            neActivationNote = note
            if phase != .enabled {
                neSnapshot = nil
                neXPCError = nil
                neStatusRequest = nil
            }
        }
        recomputeObservationIssues()
    }

    private func recomputeObservationIssues() {
        guard let preferences, isRunningFromApplications else { return }
        let esStatus = endpointSecurityStatus
        let neStatus = networkFilterStatus
        let esPreviouslyActive = preferences.hasObservedEndpointSecurity
        let nePreviouslyActive = preferences.hasObservedNetworkFilter
        let esObserved = esStatus.previouslyActive(after: esPreviouslyActive)
        let neObserved = neStatus.previouslyActive(after: nePreviouslyActive)
        if esPreviouslyActive != esObserved { preferences.hasObservedEndpointSecurity = esObserved }
        if nePreviouslyActive != neObserved { preferences.hasObservedNetworkFilter = neObserved }

        // A pending status check must preserve an existing interruption until a result arrives.
        var issues: [OSObservationIssue] = []
        if esStatus.isInterruption(previouslyActive: esPreviouslyActive) {
            issues.append(.endpointSecurity(esStatus))
        } else if esStatus == .checking, let previous = observationIssues.first(where: \.isEndpointSecurity) {
            issues.append(previous)
        }
        if neStatus.isInterruption(previouslyActive: nePreviouslyActive) {
            issues.append(.networkFilter(neStatus))
        } else if neStatus == .checking, let previous = observationIssues.first(where: { !$0.isEndpointSecurity }) {
            issues.append(previous)
        }
        if issues != observationIssues { observationIssues = issues }
    }

    private static func friendlyExtensionError(_ error: NSError) -> String {
        if error.domain == OSSystemExtensionErrorDomain,
           let code = OSSystemExtensionError.Code(rawValue: error.code) {
            switch code {
            case .unsupportedParentBundleLocation:
                return "Move AgentStats.app to /Applications before activating System Extensions (SIP enabled)."
            case .missingEntitlement:
                return "Missing required System Extension entitlement."
            case .codeSignatureInvalid, .validationFailed:
                return "Signature or provisioning validation failed (\(error.localizedDescription))."
            case .authorizationRequired:
                return "Administrator/user approval required."
            case .requestCanceled:
                return "Extension request canceled."
            default:
                return "OSSystemExtensionError #\(error.code): \(error.localizedDescription)"
            }
        }
        return "\(error.domain) #\(error.code): \(error.localizedDescription)"
    }
}
