import Foundation

public enum SensitivePolicyMutation: String, Codable, Equatable, Sendable {
    case downgradeProtectMode = "downgrade_protect_mode"
    case pauseProtection = "pause_protection"
    case liftEmergencyBlock = "lift_emergency_block"
    case disableSoleEnforcementHooks = "disable_sole_enforcement_hooks"
    case modifySensitiveRule = "modify_sensitive_rule"
    case deleteSensitiveRule = "delete_sensitive_rule"
    case grantSensitiveException = "grant_sensitive_exception"
    case modifyDestinationPolicy = "modify_destination_policy"
    case liftSessionRestriction = "lift_session_restriction"
    case relaxFailurePolicy = "relax_failure_policy"
    case approveWorkspace = "approve_workspace"
    case establishOSPolicy = "establish_os_policy"
}

public enum AuthorizationResult: Equatable, Sendable {
    case authorized
    case denied
    case canceled
    case unavailable
}

public enum PolicyAuthorizationError: Error, LocalizedError, Equatable {
    case authorizationRequiredOrDenied(SensitivePolicyMutation, AuthorizationResult)
    case nonWaivableRuleProtected(String)
    case missingRuleOrResource

    public var errorDescription: String? {
        switch self {
        case .authorizationRequiredOrDenied(let mutation, let result):
            return "User authorization required for \(mutation.rawValue) (\(result))"
        case .nonWaivableRuleProtected(let ruleID):
            return "Rule '\(ruleID)' is non-waivable and cannot be deleted or weakened without engine removal"
        case .missingRuleOrResource:
            return "Target rule or resource is missing"
        }
    }
}

public protocol AuthorizationChallengeProvider: Sendable {
    func authorize(mutation: SensitivePolicyMutation, reason: String) async -> AuthorizationResult
}

/// Fail-closed fallback provider used when no interactive LocalAuthentication provider is injected.
public struct UnavailableAuthorizationChallengeProvider: AuthorizationChallengeProvider {
    public init() {}

    public func authorize(mutation: SensitivePolicyMutation, reason: String) async -> AuthorizationResult {
        .unavailable
    }
}

public enum ProtectedPolicyState: Sendable {
    case unavailable
    case unconfigured
    case configured(GuardPolicySnapshot)
}

public protocol ProtectedPolicyAuthority: Sendable {
    func readProtectedPolicy() async throws -> ProtectedPolicyState
    func commitProtectedPolicy(_ update: ESProtectedPolicyUpdate) async throws -> GuardPolicySnapshot
}

/// Centralized authorization gateway governing all sensitive policy, rule, destination,
/// emergency, hook, and temporary exception mutations.
public final class PolicyManager: @unchecked Sendable {
    public let policyStore: GuardPolicyStore
    public let exceptionStore: ExceptionStore
    private let authenticator: any AuthorizationChallengeProvider
    private let authority: (any ProtectedPolicyAuthority)?
    private let mirrorLock = NSLock()
    private var verifiedPolicy: GuardPolicySnapshot?
    private var projectionRestored = false

    public init(
        policyStore: GuardPolicyStore = GuardPolicyStore(),
        exceptionStore: ExceptionStore = ExceptionStore(),
        authenticator: any AuthorizationChallengeProvider = UnavailableAuthorizationChallengeProvider(),
        authority: (any ProtectedPolicyAuthority)? = nil
    ) {
        self.policyStore = policyStore
        self.exceptionStore = exceptionStore
        self.authenticator = authenticator
        self.authority = authority
    }

    public func currentPolicy() -> GuardPolicySnapshot {
        policyStore.load()
    }

    private func mutationPolicy() async throws -> (policy: GuardPolicySnapshot, protectedState: ProtectedPolicyState) {
        let state = try await authority?.readProtectedPolicy() ?? .unavailable
        switch state {
        case .configured(let policy):
            return (try mirror(policy, detectMismatch: true), state)
        case .unavailable, .unconfigured:
            mirrorLock.withLock { verifiedPolicy = nil }
            return (try policyStore.loadForMutation(), state)
        }
    }

    private func mirror(_ policy: GuardPolicySnapshot, detectMismatch: Bool = false) throws -> GuardPolicySnapshot {
        try mirrorLock.withLock {
            if let verifiedPolicy, verifiedPolicy.policyVersion > policy.policyVersion { return verifiedPolicy }
            // GuardPolicyStore uses whole-second ISO8601 dates for its on-disk projection.
            var projection = policy
            projection.updatedAt = Date(timeIntervalSince1970: policy.updatedAt.timeIntervalSince1970.rounded(.down))
            verifiedPolicy = projection
            if (try? policyStore.loadValidated()) != projection {
                try policyStore.writeAuthoritativeProjection(projection)
                if detectMismatch { projectionRestored = true }
            }
            return projection
        }
    }

    public func refreshPolicy() async throws -> GuardPolicySnapshot {
        try await mutationPolicy().policy
    }

    public func consumeProjectionRestorationNotice() -> Bool {
        mirrorLock.withLock {
            let restored = projectionRestored
            projectionRestored = false
            return restored
        }
    }

    private func commit(_ context: (policy: GuardPolicySnapshot, protectedState: ProtectedPolicyState),
                        enroll: Bool = false, _ transform: (inout GuardPolicySnapshot) -> Void) async throws -> GuardPolicySnapshot {
        var proposed = context.policy
        transform(&proposed)
        switch context.protectedState {
        case .configured(let previous):
            guard let authority else { throw GuardPolicyTransactionError.policyChanged }
            return try mirror(await authority.commitProtectedPolicy(ESProtectedPolicyUpdate(expectedVersion: previous.policyVersion, policy: proposed)))
        case .unconfigured where enroll:
            guard let authority else { throw GuardPolicyTransactionError.policyChanged }
            // The authenticated enrollment must be based on the same local policy the user reviewed.
            try policyStore.withCurrentPolicy(expected: context.policy) { _ in }
            return try mirror(await authority.commitProtectedPolicy(ESProtectedPolicyUpdate(expectedVersion: nil, policy: proposed)))
        case .unconfigured, .unavailable:
            return try policyStore.update(expected: context.policy, transform)
        }
    }

    /// Monitoring pause does NOT disable active protection or emergency enforcement, so it requires no auth prompt.
    @discardableResult
    public func setMonitoringPaused(_ paused: Bool) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        return try await commit(context) { $0.isMonitoringPaused = paused }
    }

    public func setNotificationsMuted(_ muted: Bool) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        return try await commit(context) { $0.areNotificationsMuted = muted }
    }

    public func setNotifyOnNewPublicEndpoint(_ enabled: Bool) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        return try await commit(context) { $0.notifyOnNewPublicEndpoint = enabled }
    }

    public func removeApprovedWorkspace(id: UUID) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        return try await commit(context) { $0.approvedWorkspaces.removeAll { $0.id == id } }
    }

    @discardableResult
    public func setMode(_ newMode: GuardMode) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        if current.mode == .protect && newMode != .protect {
            try await requireAuth(.downgradeProtectMode, reason: "Authenticate to downgrade AgentStats Guard out of Protect mode")
        }
        var enroll = false
        if case .unconfigured = context.protectedState, newMode == .protect {
            try await requireAuth(.establishOSPolicy, reason: "Authenticate to establish Agent Guard's protected system policy")
            enroll = true
        }
        return try await commit(context, enroll: enroll) { policy in
            if policy.mode != newMode { policy.isProtectionPaused = false }
            policy.mode = newMode
        }
    }

    @discardableResult
    public func setProtectionPaused(_ paused: Bool) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        if !current.isProtectionPaused && paused {
            try await requireAuth(.pauseProtection, reason: "Authenticate to pause AgentStats Guard blocking protection")
        }
        return try await commit(context) { $0.isProtectionPaused = paused }
    }

    @discardableResult
    public func setProtectionFailMode(_ mode: ProtectionFailMode) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        if current.protectionFailMode == .failClosed && mode == .failOpen && current.effectiveProtectionActive {
            try await requireAuth(.relaxFailurePolicy, reason: "Authenticate to allow operations when Guard protection is unavailable")
        }
        return try await commit(context) { $0.protectionFailMode = mode }
    }

    @discardableResult
    public func addApprovedWorkspace(_ workspace: WorkspaceException) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        if current.approvedWorkspaces.contains(where: { $0.path == workspace.path && $0.isEnabled }) { return current }
        if current.effectiveProtectionActive && current.enforceWorkspaceBoundary {
            try await requireAuth(.approveWorkspace, reason: "Authenticate to approve a workspace for Agent Guard")
        }
        return try await commit(context) { $0.approvedWorkspaces.append(workspace) }
    }

    /// Explicitly change one session so another concurrent lock cannot be removed accidentally.
    @discardableResult
    public func setSessionBlocked(_ sessionID: String, blocked: Bool) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        guard !sessionID.isEmpty else { return current }
        if current.isSessionBlocked(sessionID) && !blocked {
            try await requireAuth(.liftEmergencyBlock, reason: "Authenticate to lift AgentStats Guard session lock")
        }
        return try await commit(context) { policy in
            if blocked {
                if !policy.blockedSessions.contains(sessionID) { policy.blockedSessions.append(sessionID) }
            } else {
                policy.blockedSessions.removeAll { $0 == sessionID }
            }
        }
    }

    @discardableResult
    public func setSessionReadOnly(_ sessionID: String, readOnly: Bool) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        guard !sessionID.isEmpty else { return current }
        if current.isSessionReadOnly(sessionID) && !readOnly {
            try await requireAuth(.liftSessionRestriction, reason: "Authenticate to unlock read-only session restriction")
        }
        return try await commit(context) { policy in
            if readOnly {
                if !policy.readOnlySessions.contains(sessionID) { policy.readOnlySessions.append(sessionID) }
            } else {
                policy.readOnlySessions.removeAll { $0 == sessionID }
            }
        }
    }

    /// Weakening or disabling hooks when hooks are the active/sole enforcement layer requires authorization.
    public func setHooksDisabled(_ disabled: Bool, for agent: AgentKind, hasOSLevelEnforcement: Bool = false) async throws {
        if disabled && !hasOSLevelEnforcement {
            try await requireAuth(.disableSoleEnforcementHooks, reason: "Authenticate to disable \(agent.displayName) guard hooks (active enforcement layer)")
        }
        try policyStore.setHooksDisabled(disabled, for: agent)
    }

    /// Disables or re-enables hooks for multiple agents behind a single authorization prompt.
    public func setAllHooksDisabled(_ disabled: Bool, for agents: [AgentKind], hasOSLevelEnforcement: Bool = false) async throws {
        if disabled && !hasOSLevelEnforcement && !agents.isEmpty {
            try await requireAuth(.disableSoleEnforcementHooks, reason: "Authenticate to disable all agent guard hooks (active enforcement layer)")
        }
        for agent in agents {
            try policyStore.setHooksDisabled(disabled, for: agent)
        }
    }

    @discardableResult
    public func upsertRule(_ rule: GuardRule) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        let existing = current.rule(withID: rule.id)
        if let existing, existing.nonWaivable {
            let weakens = !rule.isEnabled || rule.action != .block || rule.pathPatterns != existing.pathPatterns ||
                rule.commandRiskIDs != existing.commandRiskIDs || !rule.nonWaivable ||
                rule.operations != existing.operations || rule.excludedPathPatterns != existing.excludedPathPatterns ||
                rule.scopedAgents != existing.scopedAgents || rule.scopedWorkspacePaths != existing.scopedWorkspacePaths ||
                rule.scopedSessionID != existing.scopedSessionID || rule.bypassesWorkspaceTrust != existing.bypassesWorkspaceTrust ||
                rule.requiresUserPresenceForException != existing.requiresUserPresenceForException
            if weakens {
                try await requireAuth(.modifySensitiveRule, reason: "Authenticate to modify non-waivable protection rule '\(existing.name)'")
            }
        } else if isSensitiveRuleChange(existing: existing, updated: rule) {
            try await requireAuth(.modifySensitiveRule, reason: "Authenticate to modify security rule '\(rule.name)'")
        }
        return try await commit(context) { policy in
            if let idx = policy.rules.firstIndex(where: { $0.id == rule.id }) {
                policy.rules[idx] = rule
            } else {
                policy.rules.append(rule)
            }
        }
    }

    @discardableResult
    public func deleteRule(id: String) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        guard let existing = current.rule(withID: id) else {
            throw PolicyAuthorizationError.missingRuleOrResource
        }
        if existing.nonWaivable {
            throw PolicyAuthorizationError.nonWaivableRuleProtected(id)
        }
        if !existing.isCustom || existing.requiresUserPresenceForException || existing.severity >= .warning || existing.action == .block {
            try await requireAuth(.deleteSensitiveRule, reason: "Authenticate to delete security rule '\(existing.name)'")
        }
        return try await commit(context) { policy in
            policy.rules.removeAll { $0.id == id }
        }
    }

    @discardableResult
    public func upsertDestination(_ destination: TrustedDestinationRule) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        let existing = current.trustedDestinations.first { $0.id == destination.id }
        if let existing, existing.action == .block && (destination.action != .block || !destination.isEnabled ||
            existing.destination != destination.destination || existing.port != destination.port) {
            try await requireAuth(.modifyDestinationPolicy, reason: "Authenticate to relax blocked destination rule '\(destination.destination)'")
        }
        return try await commit(context) { policy in
            if let idx = policy.trustedDestinations.firstIndex(where: { $0.id == destination.id }) {
                policy.trustedDestinations[idx] = destination
            } else {
                policy.trustedDestinations.append(destination)
            }
        }
    }

    @discardableResult
    public func deleteDestination(id: UUID) async throws -> GuardPolicySnapshot {
        let context = try await mutationPolicy()
        let current = context.policy
        if let existing = current.trustedDestinations.first(where: { $0.id == id }), existing.action == .block {
            try await requireAuth(.modifyDestinationPolicy, reason: "Authenticate to delete blocked destination rule '\(existing.destination)'")
        }
        return try await commit(context) { policy in
            policy.trustedDestinations.removeAll { $0.id == id }
        }
    }

    @discardableResult
    public func grantException(
        agent: AgentKind,
        sessionID: String,
        operation: RuleOperation,
        resourcePath: String,
        ruleID: String,
        oneTimeUse: Bool,
        expiresAt: Date
    ) async throws -> ScopedExceptionRecord {
        let context = try await mutationPolicy()
        let current = context.policy
        if let rule = current.rule(withID: ruleID) {
            if rule.nonWaivable {
                throw PolicyAuthorizationError.nonWaivableRuleProtected(ruleID)
            }
            if rule.requiresUserPresenceForException {
                try await requireAuth(
                    .grantSensitiveException,
                    reason: "Authenticate to allow '\(rule.name)' on \(resourcePath)"
                )
            }
        } else if ruleID.hasPrefix("destination-block-") {
            let suffix = String(ruleID.dropFirst("destination-block-".count))
            guard current.trustedDestinations.contains(where: { $0.id.uuidString == suffix && $0.isEnabled && $0.action == .block }) else {
                throw PolicyAuthorizationError.missingRuleOrResource
            }
            throw PolicyAuthorizationError.nonWaivableRuleProtected(ruleID)
        } else {
            throw PolicyAuthorizationError.missingRuleOrResource
        }
        if case .configured = context.protectedState {
            let refreshed = try await mutationPolicy()
            guard refreshed.policy == current else { throw GuardPolicyTransactionError.policyChanged }
        }
        return try policyStore.withCurrentPolicy(expected: current) { _ in
            try exceptionStore.add(ScopedExceptionRecord(
                agent: agent,
                sessionID: sessionID,
                operation: operation,
                resourcePath: resourcePath,
                ruleID: ruleID,
                expiresAt: expiresAt,
                oneTimeUse: oneTimeUse
            ))
        }
    }

    public func revokeException(id: String) throws {
        try exceptionStore.revoke(id: id)
    }

    public func invalidateSessionExceptions(sessionID: String, agent: AgentKind? = nil) throws {
        try exceptionStore.invalidateSession(sessionID: sessionID, agent: agent)
    }

    private func requireAuth(_ mutation: SensitivePolicyMutation, reason: String) async throws {
        let result = await authenticator.authorize(mutation: mutation, reason: reason)
        guard result == .authorized else {
            throw PolicyAuthorizationError.authorizationRequiredOrDenied(mutation, result)
        }
    }

    private func isSensitiveRuleChange(existing: GuardRule?, updated: GuardRule) -> Bool {
        guard let existing else { return false }
        let sensitive = existing.requiresUserPresenceForException || existing.severity >= .warning || existing.action == .block
        guard sensitive else { return false }
        let disabled = existing.isEnabled && !updated.isEnabled
        let relaxedAction = (existing.action == .block && updated.action != .block) ||
            (existing.action == .warn && updated.action == .monitor)
        let narrowedScope = updated.pathPatterns != existing.pathPatterns ||
            updated.operations != existing.operations ||
            updated.scopedAgents != existing.scopedAgents || updated.scopedWorkspacePaths != existing.scopedWorkspacePaths ||
            updated.scopedSessionID != existing.scopedSessionID || updated.excludedPathPatterns != existing.excludedPathPatterns ||
            updated.commandRiskIDs != existing.commandRiskIDs || updated.mcpPatterns != existing.mcpPatterns ||
            updated.networkIndicators != existing.networkIndicators || updated.bypassesWorkspaceTrust != existing.bypassesWorkspaceTrust ||
            updated.requiresUserPresenceForException != existing.requiresUserPresenceForException || updated.nonWaivable != existing.nonWaivable
        return disabled || relaxedAction || narrowedScope
    }
}
