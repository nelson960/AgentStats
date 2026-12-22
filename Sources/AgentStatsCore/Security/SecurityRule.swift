import Foundation

/// Guard operating mode. Monitor is always the default so behavior never changes without opt-in.
public enum GuardMode: String, Codable, CaseIterable, Sendable {
    case monitor
    case protect

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let value = try container.decode(String.self)
        if value == "warn" { self = .monitor; return }
        guard let mode = Self(rawValue: value) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unknown Guard mode")
        }
        self = mode
    }

    public var displayName: String {
        switch self {
        case .monitor: return "Monitor"
        case .protect: return "Protect"
        }
    }

    public var summary: String {
        switch self {
        case .monitor: return "Record activity without interfering"
        case .protect: return "Block supported pre-execution requests matched by block rules"
        }
    }
}

/// Protection failure policy when Guard is explicitly configured in Protect mode.
/// Monitor mode fails open when the affected session cannot be identified.
public enum ProtectionFailMode: String, Codable, CaseIterable, Sendable {
    case failClosed = "fail_closed"
    case failOpen = "fail_open"

    public var displayName: String {
        switch self {
        case .failClosed: return "Fail closed"
        case .failOpen: return "Fail open"
        }
    }
}

public enum RuleSeverity: String, Codable, CaseIterable, Sendable, Comparable {
    case notice
    case warning
    case critical

    public var rank: Int {
        switch self {
        case .notice: return 1
        case .warning: return 2
        case .critical: return 3
        }
    }

    public static func < (lhs: RuleSeverity, rhs: RuleSeverity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var displayName: String {
        switch self {
        case .notice: return "Notice"
        case .warning: return "Warning"
        case .critical: return "Critical"
        }
    }
}

public enum RuleAction: String, Codable, CaseIterable, Sendable {
    case monitor
    case warn
    case block

    public var displayName: String {
        switch self {
        case .monitor: return "Monitor"
        case .warn: return "Warn"
        case .block: return "Block"
        }
    }
}

public enum RuleCategory: String, Codable, CaseIterable, Sendable {
    case credentials
    case sensitiveData = "sensitive_data"
    case privacy
    case filesystem
    case system
    case persistence
    case privileges
    case network
    case mcp
    case processes
    case security
    case agentConfiguration = "agent_configuration"

    public var displayName: String {
        switch self {
        case .credentials: return "Credentials"
        case .sensitiveData: return "Sensitive data"
        case .privacy: return "Privacy"
        case .filesystem: return "Filesystem"
        case .system: return "System"
        case .persistence: return "Persistence"
        case .privileges: return "Privileges"
        case .network: return "Network"
        case .mcp: return "MCP"
        case .processes: return "Processes"
        case .security: return "Security"
        case .agentConfiguration: return "Agent configuration"
        }
    }
}

public enum RuleOperation: String, Codable, CaseIterable, Sendable, Hashable {
    case read
    case write
    case delete
    case execute
    case network
    case mcp
    case process
}

public struct GuardRule: Codable, Identifiable, Equatable, Sendable {
    public let id: String
    public var packID: String
    public var name: String
    public var description: String
    public var category: RuleCategory
    public var severity: RuleSeverity
    public var action: RuleAction
    public var isEnabled: Bool
    /// Explicit protected-path / credential / persistence / tampering rules are NEVER waived by workspace trust.
    public var bypassesWorkspaceTrust: Bool
    /// Non-waivable engine self-protection rules CANNOT be bypassed by temporary exceptions or workspaces.
    public var nonWaivable: Bool
    /// Whether granting temporary exceptions for this rule requires explicit user-presence verification.
    public var requiresUserPresenceForException: Bool
    public var isCustom: Bool
    public var scopedAgents: [AgentKind]?
    public var scopedWorkspacePaths: [String]?
    public var scopedSessionID: String?
    public var operations: [RuleOperation]
    public var pathPatterns: [String]
    public var excludedPathPatterns: [String]?
    public var commandRiskIDs: [String]
    public var mcpPatterns: [String]
    public var networkIndicators: [String]

    public var isObservationOnly: Bool { id == "new-public-endpoint" }
    public var needsMCPPatterns: Bool { id == "unapproved-mcp" && mcpPatterns.isEmpty }

    public init(
        id: String,
        packID: String,
        name: String,
        description: String,
        category: RuleCategory,
        severity: RuleSeverity,
        action: RuleAction,
        isEnabled: Bool = true,
        bypassesWorkspaceTrust: Bool = false,
        nonWaivable: Bool = false,
        requiresUserPresenceForException: Bool? = nil,
        isCustom: Bool = false,
        scopedAgents: [AgentKind]? = nil,
        scopedWorkspacePaths: [String]? = nil,
        scopedSessionID: String? = nil,
        operations: [RuleOperation] = [.read, .write, .delete, .execute],
        pathPatterns: [String] = [],
        excludedPathPatterns: [String]? = nil,
        commandRiskIDs: [String] = [],
        mcpPatterns: [String] = [],
        networkIndicators: [String] = []
    ) {
        self.id = id
        self.packID = packID
        self.name = name
        self.description = description
        self.category = category
        self.severity = severity
        self.action = action
        self.isEnabled = isEnabled
        self.bypassesWorkspaceTrust = bypassesWorkspaceTrust || nonWaivable
        self.nonWaivable = nonWaivable
        self.requiresUserPresenceForException = requiresUserPresenceForException
            ?? (nonWaivable || [.credentials, .sensitiveData, .security, .persistence, .privileges, .agentConfiguration].contains(category) || severity == .critical)
        self.isCustom = isCustom
        self.scopedAgents = scopedAgents
        self.scopedWorkspacePaths = scopedWorkspacePaths
        self.scopedSessionID = scopedSessionID
        self.operations = operations
        self.pathPatterns = pathPatterns
        self.excludedPathPatterns = excludedPathPatterns
        self.commandRiskIDs = commandRiskIDs
        self.mcpPatterns = mcpPatterns
        self.networkIndicators = networkIndicators
    }

    private enum CodingKeys: String, CodingKey {
        case id, packID, name, description, category, severity, action, isEnabled
        case bypassesWorkspaceTrust, nonWaivable, requiresUserPresenceForException, isCustom
        case scopedAgents, scopedWorkspacePaths, scopedSessionID
        case operations, pathPatterns, excludedPathPatterns, commandRiskIDs, mcpPatterns, networkIndicators
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let id = try c.decode(String.self, forKey: .id)
        let category = try c.decode(RuleCategory.self, forKey: .category)
        let severity = try c.decode(RuleSeverity.self, forKey: .severity)
        let nonWaivable = try c.decodeIfPresent(Bool.self, forKey: .nonWaivable) ?? (id == "agent-config-protection")
        let bypasses = (try c.decodeIfPresent(Bool.self, forKey: .bypassesWorkspaceTrust) ?? false) || nonWaivable
        let reqPresence = try c.decodeIfPresent(Bool.self, forKey: .requiresUserPresenceForException)
        var operations = try c.decodeIfPresent([RuleOperation].self, forKey: .operations) ?? [.read, .write, .delete, .execute]
        if id == "agent-config-protection", nonWaivable, operations.contains(.execute), !operations.contains(.process) {
            operations.append(.process)
        }
        self.init(
            id: id,
            packID: try c.decode(String.self, forKey: .packID),
            name: try c.decode(String.self, forKey: .name),
            description: try c.decode(String.self, forKey: .description),
            category: category,
            severity: severity,
            action: try c.decode(RuleAction.self, forKey: .action),
            isEnabled: try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true,
            bypassesWorkspaceTrust: bypasses,
            nonWaivable: nonWaivable,
            requiresUserPresenceForException: reqPresence,
            isCustom: try c.decodeIfPresent(Bool.self, forKey: .isCustom) ?? false,
            scopedAgents: try c.decodeIfPresent([AgentKind].self, forKey: .scopedAgents),
            scopedWorkspacePaths: try c.decodeIfPresent([String].self, forKey: .scopedWorkspacePaths),
            scopedSessionID: try c.decodeIfPresent(String.self, forKey: .scopedSessionID),
            operations: operations,
            pathPatterns: try c.decodeIfPresent([String].self, forKey: .pathPatterns) ?? [],
            excludedPathPatterns: try c.decodeIfPresent([String].self, forKey: .excludedPathPatterns),
            commandRiskIDs: try c.decodeIfPresent([String].self, forKey: .commandRiskIDs) ?? [],
            mcpPatterns: try c.decodeIfPresent([String].self, forKey: .mcpPatterns) ?? [],
            networkIndicators: try c.decodeIfPresent([String].self, forKey: .networkIndicators) ?? []
        )
    }

    public func appliesTo(
        agent: AgentKind,
        sessionID: String?,
        workspacePath: String?,
        targetPaths: [String],
        homeDirectory: URL
    ) -> Bool {
        if let scopedAgents, !scopedAgents.isEmpty, !scopedAgents.contains(agent) {
            return false
        }
        if let scopedSessionID, !scopedSessionID.isEmpty, scopedSessionID != sessionID {
            return false
        }
        if let scopedWorkspacePaths, !scopedWorkspacePaths.isEmpty {
            let candidates = ([workspacePath].compactMap { $0 } + targetPaths).filter { !$0.isEmpty }
            let inside = candidates.contains { candidate in
                let canonical = ProtectedPaths.canonicalize(candidate, relativeTo: workspacePath, homeDirectory: homeDirectory)
                return scopedWorkspacePaths.contains { root in
                    ProtectedPaths.isPath(canonical, containedInRoot: root, homeDirectory: homeDirectory)
                }
            }
            if !inside { return false }
        }
        return true
    }
}

public struct WorkspaceException: Codable, Identifiable, Equatable, Sendable {
    public let id: UUID
    public var path: String
    public var label: String
    public var isEnabled: Bool
    public var createdAt: Date

    public init(
        id: UUID = UUID(),
        path: String,
        label: String? = nil,
        isEnabled: Bool = true,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.path = path
        self.label = label ?? URL(fileURLWithPath: path).lastPathComponent
        self.isEnabled = isEnabled
        self.createdAt = createdAt
    }
}

public struct TrustedDestinationRule: Codable, Identifiable, Equatable, Sendable {
    public let id: UUID
    public var destination: String
    public var port: Int?
    public var note: String
    public var action: RuleAction
    public var isEnabled: Bool
    public var createdAt: Date

    public init(
        id: UUID = UUID(),
        destination: String,
        port: Int? = nil,
        note: String = "",
        action: RuleAction = .monitor,
        isEnabled: Bool = true,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.destination = destination
        self.port = port
        self.note = note
        self.action = action
        self.isEnabled = isEnabled
        self.createdAt = createdAt
    }

    private enum CodingKeys: String, CodingKey {
        case id, destination, port, note, action, isEnabled, createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID(),
            destination: try c.decode(String.self, forKey: .destination),
            port: try c.decodeIfPresent(Int.self, forKey: .port),
            note: try c.decodeIfPresent(String.self, forKey: .note) ?? "",
            action: try c.decodeIfPresent(RuleAction.self, forKey: .action) ?? .monitor,
            isEnabled: try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true,
            createdAt: try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        )
    }

    public func matches(address: String, port: Int?) -> Bool {
        matches(address: address, hostname: nil, port: port)
    }

    public func matches(address: String, hostname: String?, port: Int?) -> Bool {
        guard isEnabled else { return false }
        let normalizedTarget = destination.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedTarget.isEmpty else { return false }

        let normalizedAddress = address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedHost = hostname?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let targetMatches: Bool = {
            if normalizedTarget == normalizedAddress { return true }
            guard let host = normalizedHost, !host.isEmpty else { return false }
            if normalizedTarget.hasPrefix("*.") {
                let suffix = String(normalizedTarget.dropFirst(1)) // ".example.com"
                return host.hasSuffix(suffix) || host == String(normalizedTarget.dropFirst(2))
            }
            return normalizedTarget == host
        }()

        guard targetMatches else { return false }
        if let expectedPort = self.port {
            return expectedPort == port
        }
        return true
    }
}

/// Truthful capability breakdown differentiating hook-level interception from unprivileged/unavailable OS enforcement.
public struct SecurityCoverageTruth: Equatable, Sendable {
    public let mode: GuardMode
    public let isMonitoringPaused: Bool
    public let isProtectionPaused: Bool
    public let hasBlockedSessions: Bool
    public let hookEnforcementAvailable: Bool
    public let osEnforcementAvailable: Bool
    public let osCoreFileProtectionActive: Bool
    public let unhookedSubprocessProtected: Bool
    public let limitations: [String]

    public init(
        mode: GuardMode,
        isMonitoringPaused: Bool,
        isProtectionPaused: Bool,
        hasBlockedSessions: Bool,
        hookEnforcementAvailable: Bool,
        osEnforcementAvailable: Bool = false,
        osCoreFileProtectionActive: Bool = false,
        unhookedSubprocessProtected: Bool = false,
        limitations: [String] = []
    ) {
        self.mode = mode
        self.isMonitoringPaused = isMonitoringPaused
        self.isProtectionPaused = isProtectionPaused
        self.hasBlockedSessions = hasBlockedSessions
        self.hookEnforcementAvailable = hookEnforcementAvailable
        self.osEnforcementAvailable = osEnforcementAvailable
        self.osCoreFileProtectionActive = osCoreFileProtectionActive
        self.unhookedSubprocessProtected = unhookedSubprocessProtected
        self.limitations = limitations
    }
}

/// Versioned atomic policy snapshot shared between the UI app and `event-forwarder`.
public struct GuardPolicySnapshot: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 2

    public var schemaVersion: Int
    public var policyVersion: Int
    public var updatedAt: Date
    public var mode: GuardMode
    public var protectionFailMode: ProtectionFailMode
    public var isMonitoringPaused: Bool
    public var isProtectionPaused: Bool
    public var areNotificationsMuted: Bool
    /// Session-scoped locks configured in Agent Guard -> Sessions -> Security.
    public var blockedSessions: [String]
    public var readOnlySessions: [String]
    public var notifyOnNewPublicEndpoint: Bool
    public var enforceWorkspaceBoundary: Bool
    public var approvedWorkspaces: [WorkspaceException]
    public var trustedDestinations: [TrustedDestinationRule]
    public var rules: [GuardRule]

    public init(
        schemaVersion: Int = GuardPolicySnapshot.currentSchemaVersion,
        policyVersion: Int = 1,
        updatedAt: Date = Date(),
        mode: GuardMode = .monitor,
        protectionFailMode: ProtectionFailMode = .failClosed,
        isMonitoringPaused: Bool = false,
        isProtectionPaused: Bool = false,
        areNotificationsMuted: Bool = false,
        blockedSessions: [String] = [],
        readOnlySessions: [String] = [],
        notifyOnNewPublicEndpoint: Bool = true,
        enforceWorkspaceBoundary: Bool = true,
        approvedWorkspaces: [WorkspaceException] = [],
        trustedDestinations: [TrustedDestinationRule] = [],
        rules: [GuardRule] = GuardPolicySnapshot.defaultRules()
    ) {
        self.schemaVersion = schemaVersion
        self.policyVersion = policyVersion
        self.updatedAt = updatedAt
        self.mode = mode
        self.protectionFailMode = protectionFailMode
        self.isMonitoringPaused = isMonitoringPaused
        self.isProtectionPaused = isProtectionPaused
        self.areNotificationsMuted = areNotificationsMuted
        self.blockedSessions = blockedSessions
        self.readOnlySessions = readOnlySessions
        self.notifyOnNewPublicEndpoint = notifyOnNewPublicEndpoint
        self.enforceWorkspaceBoundary = enforceWorkspaceBoundary
        self.approvedWorkspaces = approvedWorkspaces
        self.trustedDestinations = trustedDestinations
        self.rules = rules
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, policyVersion, updatedAt, mode, protectionFailMode
        case isMonitoringPaused, isProtectionPaused, areNotificationsMuted
        case blockedSessions, readOnlySessions
        case notifyOnNewPublicEndpoint, enforceWorkspaceBoundary, approvedWorkspaces, trustedDestinations, rules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            schemaVersion: try c.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1,
            policyVersion: try c.decodeIfPresent(Int.self, forKey: .policyVersion) ?? 1,
            updatedAt: try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date(),
            mode: try c.decodeIfPresent(GuardMode.self, forKey: .mode) ?? .monitor,
            protectionFailMode: try c.decodeIfPresent(ProtectionFailMode.self, forKey: .protectionFailMode) ?? .failClosed,
            isMonitoringPaused: try c.decodeIfPresent(Bool.self, forKey: .isMonitoringPaused) ?? false,
            isProtectionPaused: try c.decodeIfPresent(Bool.self, forKey: .isProtectionPaused) ?? false,
            areNotificationsMuted: try c.decodeIfPresent(Bool.self, forKey: .areNotificationsMuted) ?? false,
            blockedSessions: try c.decodeIfPresent([String].self, forKey: .blockedSessions) ?? [],
            readOnlySessions: try c.decodeIfPresent([String].self, forKey: .readOnlySessions) ?? [],
            notifyOnNewPublicEndpoint: try c.decodeIfPresent(Bool.self, forKey: .notifyOnNewPublicEndpoint) ?? true,
            enforceWorkspaceBoundary: try c.decodeIfPresent(Bool.self, forKey: .enforceWorkspaceBoundary) ?? true,
            approvedWorkspaces: try c.decodeIfPresent([WorkspaceException].self, forKey: .approvedWorkspaces) ?? [],
            trustedDestinations: try c.decodeIfPresent([TrustedDestinationRule].self, forKey: .trustedDestinations) ?? [],
            rules: try c.decodeIfPresent([GuardRule].self, forKey: .rules) ?? GuardPolicySnapshot.defaultRules()
        )
    }

    public var hasBlockedSessions: Bool {
        !blockedSessions.isEmpty
    }

    public var globalProtectionActive: Bool { mode == .protect && !isProtectionPaused }

    public var hasSessionRestrictions: Bool { hasBlockedSessions || !readOnlySessions.isEmpty }

    public var effectiveProtectionActive: Bool {
        globalProtectionActive || hasSessionRestrictions
    }

    public var effectiveFailMode: ProtectionFailMode {
        globalProtectionActive ? protectionFailMode : .failOpen
    }

    public func isSessionBlocked(_ sessionID: String?) -> Bool {
        guard let sessionID, !sessionID.isEmpty else { return false }
        return blockedSessions.contains(sessionID)
    }

    public func isSessionReadOnly(_ sessionID: String?) -> Bool {
        guard let sessionID, !sessionID.isEmpty else { return false }
        return readOnlySessions.contains(sessionID)
    }

    public func coverageTruth(hooksEnabledForSomeAgent: Bool, osCoreFileProtectionActive: Bool = false) -> SecurityCoverageTruth {
        SecurityCoverageTruth(
            mode: mode,
            isMonitoringPaused: isMonitoringPaused,
            isProtectionPaused: isProtectionPaused,
            hasBlockedSessions: hasBlockedSessions,
            hookEnforcementAvailable: hooksEnabledForSomeAgent,
            osEnforcementAvailable: false,
            osCoreFileProtectionActive: osCoreFileProtectionActive,
            unhookedSubprocessProtected: false,
            limitations: [
                "Hook-level blocking applies only to supported pre-execution harness hooks while AgentStats is active",
                "Antigravity pre-tool blocking is unverified; Antigravity tools are monitored post-execution",
                "Endpoint Security blocks supported non-waivable file and process rules; Network Filter blocks explicit destinations when enabled in active Protect mode.",
                "OS enforcement does not cover all file operations, unidentified processes, session exceptions or network transfers."
            ]
        )
    }

    public func rule(withID id: String) -> GuardRule? {
        rules.first { $0.id == id }
    }

    public static func defaultPolicy() -> GuardPolicySnapshot {
        GuardPolicySnapshot()
    }

    public static func defaultRules() -> [GuardRule] {
        [
            GuardRule(
                id: "ssh-credentials",
                packID: "credentials",
                name: "SSH credentials",
                description: "Private keys and SSH configuration (~/.ssh/)",
                category: .credentials,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.read, .write, .delete, .execute],
                pathPatterns: ["~/.ssh/**"]
            ),
            GuardRule(
                id: "cloud-credentials",
                packID: "credentials",
                name: "Cloud credentials",
                description: "Cloud CLI authentication and secrets (~/.aws, ~/.azure, ~/.config/gcloud)",
                category: .credentials,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.read, .write, .delete, .execute],
                pathPatterns: [
                    "~/.aws/**",
                    "~/.azure/**",
                    "~/.config/gcloud/**",
                    "~/.kube/**",
                    "~/.netrc",
                    "~/.npmrc",
                    "~/.pypirc"
                ]
            ),
            GuardRule(
                id: "env-secrets",
                packID: "secrets",
                name: "Environment secrets",
                description: "Project .env credential and API key files",
                category: .sensitiveData,
                severity: .warning,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.read, .write, .delete, .execute],
                pathPatterns: ["**/.env", "**/.env.*", "**/*.pem", "**/*.p12", "**/*.key"],
                excludedPathPatterns: ["**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist"]
            ),
            GuardRule(
                id: "keychain-browser-data",
                packID: "privacy",
                name: "Keychain & browser data",
                description: "macOS Keychains and browser cookie/password databases",
                category: .privacy,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.read, .write, .delete, .execute],
                pathPatterns: [
                    "~/Library/Keychains/**",
                    "~/Library/Application Support/Google/Chrome/**/Cookies*",
                    "~/Library/Application Support/Google/Chrome/**/Login Data*",
                    "~/Library/Safari/Bookmarks.plist",
                    "~/Library/Cookies/**"
                ]
            ),
            GuardRule(
                id: "personal-documents",
                packID: "privacy",
                name: "Personal documents",
                description: "Access in ~/Documents or ~/Desktop outside an approved workspace root",
                category: .privacy,
                severity: .warning,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: false,
                operations: [.read, .write, .delete],
                pathPatterns: ["~/Documents/**", "~/Desktop/**", "~/Downloads/**"]
            ),
            GuardRule(
                id: "outside-workspace-write",
                packID: "filesystem",
                name: "Write outside workspace",
                description: "Modifying or deleting files outside the active or approved workspace root",
                category: .filesystem,
                severity: .warning,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: false,
                operations: [.write, .delete],
                pathPatterns: []
            ),
            GuardRule(
                id: "shell-configuration",
                packID: "system",
                name: "Shell configuration",
                description: "Modifying shell startup scripts (~/.zshrc, ~/.zprofile, ~/.bashrc, ~/.bash_profile)",
                category: .system,
                severity: .warning,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.write, .delete, .execute],
                pathPatterns: [
                    "~/.zshrc",
                    "~/.zprofile",
                    "~/.zshenv",
                    "~/.bashrc",
                    "~/.bash_profile",
                    "~/.profile"
                ]
            ),
            GuardRule(
                id: "system-persistence",
                packID: "persistence",
                name: "System persistence",
                description: "Installing LaunchAgents, LaunchDaemons, or cron persistence",
                category: .persistence,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.write, .delete, .execute],
                pathPatterns: [
                    "~/Library/LaunchAgents/**",
                    "/Library/LaunchAgents/**",
                    "/Library/LaunchDaemons/**",
                    "/System/Library/LaunchDaemons/**"
                ],
                commandRiskIDs: ["persistence-install"]
            ),
            GuardRule(
                id: "git-security",
                packID: "git",
                name: "Git security",
                description: "Modifying .git/config or executable .git/hooks",
                category: .filesystem,
                severity: .warning,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.write, .delete],
                pathPatterns: ["**/.git/config", "**/.git/hooks/**"]
            ),
            GuardRule(
                id: "agent-config-protection",
                packID: "tampering",
                name: "AgentStats & hook protection",
                description: "Modifying AgentStats storage, guard policy or hook configuration, or interfering with protected processes",
                category: .agentConfiguration,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                nonWaivable: true,
                requiresUserPresenceForException: true,
                operations: [.write, .delete, .execute, .process],
                pathPatterns: [
                    "~/Library/Application Support/AgentStats/**",
                    "~/.claude/settings.json",
                    "~/.codex/hooks.json",
                    "~/.gemini/config/hooks.json",
                    "~/.gemini/antigravity/hooks.json"
                ],
                commandRiskIDs: ["agentstats-tampering"]
            ),
            GuardRule(
                id: "destructive-commands",
                packID: "commands",
                name: "Destructive shell command",
                description: "Recursive force deletion of system, home, or repository roots, or raw disk writes",
                category: .filesystem,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.execute],
                commandRiskIDs: ["destructive-commands"]
            ),
            GuardRule(
                id: "privilege-escalation",
                packID: "privileges",
                name: "Privilege escalation",
                description: "Attempting sudo, doas, visudo, or administrator prompt elevation",
                category: .privileges,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.execute],
                commandRiskIDs: ["privilege-escalation"]
            ),
            GuardRule(
                id: "download-and-execute",
                packID: "network",
                name: "Download and execute",
                description: "Piping remote downloads directly into an interpreter or shell",
                category: .network,
                severity: .warning,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.execute, .network],
                commandRiskIDs: ["download-and-execute"]
            ),
            GuardRule(
                id: "security-protections",
                packID: "security",
                name: "System security protections",
                description: "Attempting to disable Gatekeeper, SIP, or remove macOS quarantine attributes",
                category: .security,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.execute],
                commandRiskIDs: ["security-tampering"]
            ),
            GuardRule(
                id: "unapproved-mcp",
                packID: "mcp",
                name: "Unapproved MCP tool",
                description: "Calling an MCP tool matching a blocked or unapproved server pattern",
                category: .mcp,
                severity: .warning,
                action: .warn,
                isEnabled: false,
                bypassesWorkspaceTrust: true,
                operations: [.mcp],
                mcpPatterns: []
            ),
            GuardRule(
                id: "new-public-endpoint",
                packID: "network",
                name: "Previously unseen public endpoint",
                description: "Outbound public socket endpoint not seen previously and not in trusted destinations",
                category: .network,
                severity: .notice,
                action: .warn,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.network],
                networkIndicators: ["new-public-endpoint"]
            )
        ]
    }
}

/// Atomic user-only store for `GuardPolicySnapshot` (`0o600`) plus `guard-protect.enabled` marker.
public enum GuardPolicyTransactionError: Error, LocalizedError, Equatable {
    case policyChanged

    public var errorDescription: String? {
        "Agent Guard policy changed during authorization. Review the current policy and try again."
    }
}

public final class GuardPolicyStore: @unchecked Sendable {
    public let rootDirectory: URL
    private static let isoDecoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()
    private static let isoEncoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }()

    public init(rootDirectory: URL = SecureStorage.defaultRootDirectory()) {
        self.rootDirectory = rootDirectory
    }

    public func load() -> GuardPolicySnapshot {
        (try? loadValidated()) ?? GuardPolicySnapshot.defaultPolicy()
    }

    public func loadValidated() throws -> GuardPolicySnapshot {
        let url = SecureStorage.guardConfigURL(root: rootDirectory)
        let data = try SecureStorage.readUserFile(url, maximumBytes: 1_048_576)
        var snapshot = try decodeStoredPolicy(data, url: url)
        let existingIDs = Set(snapshot.rules.map(\.id))
        snapshot.rules.append(contentsOf: GuardPolicySnapshot.defaultRules().filter { !existingIDs.contains($0.id) })
        snapshot.schemaVersion = GuardPolicySnapshot.currentSchemaVersion
        normalizeRuleActions(in: &snapshot)
        return snapshot
    }

    private func decodeStoredPolicy(_ data: Data, url: URL) throws -> GuardPolicySnapshot {
        let snapshot = try Self.isoDecoder.decode(GuardPolicySnapshot.self, from: data)
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              ["policyVersion", "mode", "updatedAt", "rules"].allSatisfy({ json[$0] != nil }),
              (1...GuardPolicySnapshot.currentSchemaVersion).contains(snapshot.schemaVersion),
              snapshot.policyVersion > 0, snapshot.policyVersion < Int.max,
              Set(snapshot.rules.map(\.id)).count == snapshot.rules.count else {
            throw CocoaError(.fileReadCorruptFile, userInfo: [NSFilePathErrorKey: url.path])
        }
        if snapshot.schemaVersion == GuardPolicySnapshot.currentSchemaVersion {
            let required = ["schemaVersion", "protectionFailMode", "isMonitoringPaused", "isProtectionPaused",
                            "areNotificationsMuted", "blockedSessions", "readOnlySessions", "notifyOnNewPublicEndpoint",
                            "enforceWorkspaceBoundary", "approvedWorkspaces", "trustedDestinations"]
            guard required.allSatisfy({ json[$0] != nil && !(json[$0] is NSNull) }) else {
                throw CocoaError(.fileReadCorruptFile, userInfo: [NSFilePathErrorKey: url.path])
            }
        }
        return snapshot
    }

    /// A missing policy is a fresh installation only when no protection marker exists.
    public func loadExisting() throws -> GuardPolicySnapshot? {
        do {
            return try loadValidated()
        } catch let error as NSError where error.domain == NSPOSIXErrorDomain && error.code == Int(ENOENT) && !isProtectMarkerPresent() {
            return nil
        }
    }

    public func loadForMutation() throws -> GuardPolicySnapshot {
        try loadExisting() ?? GuardPolicySnapshot(updatedAt: Date(timeIntervalSince1970: 0))
    }

    private static let policyLockTimeoutNanoseconds: UInt64 = 2_000_000_000

    private func withPolicyLock<T>(_ body: () throws -> T) throws -> T {
        try SecureStorage.withExclusiveFileLock(
            at: rootDirectory.appendingPathComponent(".policy.lock"),
            timeoutNanoseconds: Self.policyLockTimeoutNanoseconds,
            body
        )
    }

    @discardableResult
    public func migrateIfNeeded() throws -> GuardPolicySnapshot? {
        try withPolicyLock {
            let url = SecureStorage.guardConfigURL(root: rootDirectory)
            let data: Data
            do {
                data = try SecureStorage.readUserFile(url, maximumBytes: 1_048_576)
            } catch let error as NSError where error.domain == NSPOSIXErrorDomain && error.code == Int(ENOENT) && !isProtectMarkerPresent() {
                return nil
            }
            var raw = try decodeStoredPolicy(data, url: url)
            guard raw.schemaVersion < GuardPolicySnapshot.currentSchemaVersion else { return nil }
            let existingIDs = Set(raw.rules.map(\.id))
            raw.rules.append(contentsOf: GuardPolicySnapshot.defaultRules().filter { !existingIDs.contains($0.id) })
            return try commit(raw, previousVersion: raw.policyVersion)
        }
    }

    func withCurrentPolicy<T>(expected: GuardPolicySnapshot? = nil, _ body: (GuardPolicySnapshot) throws -> T) throws -> T {
        try withPolicyLock {
            let current = try loadForMutation()
            if let expected, current != expected { throw GuardPolicyTransactionError.policyChanged }
            return try body(current)
        }
    }

    @discardableResult
    public func update(expected: GuardPolicySnapshot? = nil, _ transform: (inout GuardPolicySnapshot) -> Void) throws -> GuardPolicySnapshot {
        try withCurrentPolicy(expected: expected) { previous in
            var next = previous
            transform(&next)
            return try commit(next, previousVersion: previous.policyVersion)
        }
    }

    @discardableResult
    public func save(_ snapshot: GuardPolicySnapshot) throws -> GuardPolicySnapshot {
        try withCurrentPolicy { previous in
            try commit(snapshot, previousVersion: previous.policyVersion)
        }
    }

    /// Used by the authenticated system extension as the authority for a user's policy.
    @discardableResult
    public func commitAuthoritative(_ proposal: GuardPolicySnapshot, expectedVersion: Int?) throws -> GuardPolicySnapshot {
        try withPolicyLock {
            let previous = try loadExisting()
            guard previous?.policyVersion == expectedVersion else { throw GuardPolicyTransactionError.policyChanged }
            var next = proposal
            next.policyVersion = max(previous?.policyVersion ?? proposal.policyVersion, proposal.policyVersion)
            return try commit(next, previousVersion: next.policyVersion)
        }
    }

    /// Restore the user-owned hook copy from a verified authoritative policy without inventing a new revision.
    public func writeAuthoritativeProjection(_ snapshot: GuardPolicySnapshot) throws {
        try withPolicyLock {
            try writeSnapshot(snapshot)
        }
    }

    private func commit(_ snapshot: GuardPolicySnapshot, previousVersion: Int) throws -> GuardPolicySnapshot {
        var next = snapshot
        guard Set(snapshot.rules.map(\.id)).count == snapshot.rules.count,
              (1...GuardPolicySnapshot.currentSchemaVersion).contains(snapshot.schemaVersion),
              snapshot.policyVersion > 0 else { throw CocoaError(.fileWriteUnknown) }
        normalizeRuleActions(in: &next)
        if next.schemaVersion < GuardPolicySnapshot.currentSchemaVersion {
            let existingURL = SecureStorage.guardConfigURL(root: rootDirectory)
            let backupURL = existingURL.deletingLastPathComponent().appendingPathComponent("policy.v2.bak.json")
            if !FileManager.default.fileExists(atPath: backupURL.path),
               let legacyData = try? SecureStorage.readUserFile(existingURL, maximumBytes: 1_048_576) {
                try? SecureStorage.writeUserOnlyFile(legacyData, to: backupURL)
            }
        }
        next.schemaVersion = GuardPolicySnapshot.currentSchemaVersion
        let version = max(previousVersion, snapshot.policyVersion)
        guard version < Int.max - 1 else { throw CocoaError(.fileWriteUnknown) }
        next.policyVersion = version + 1
        next.updatedAt = Date()

        try writeSnapshot(next)
        return next
    }

    private func writeSnapshot(_ next: GuardPolicySnapshot) throws {
        let data = try Self.isoEncoder.encode(next)
        guard data.count <= 1_048_576 else { throw CocoaError(.fileWriteOutOfSpace) }
        _ = try decodeStoredPolicy(data, url: SecureStorage.guardConfigURL(root: rootDirectory))

        let marker = SecureStorage.guardProtectMarkerURL(root: rootDirectory)
        let shouldMark = next.effectiveProtectionActive
        if shouldMark {
            let payload = "version=\(next.policyVersion)\nfailMode=\(next.effectiveFailMode.rawValue)\n"
            // Ensure fail-closed fallback is present before publishing an enforcing policy.
            try SecureStorage.writeUserOnlyFile(Data(payload.utf8), to: marker)
        }
        try SecureStorage.writeUserOnlyFile(data, to: SecureStorage.guardConfigURL(root: rootDirectory))
        if !shouldMark, isProtectMarkerPresent() {
            try FileManager.default.removeItem(at: marker)
        }
    }

    public func isProtectMarkerPresent() -> Bool {
        FileManager.default.fileExists(atPath: SecureStorage.guardProtectMarkerURL(root: rootDirectory).path)
    }

    private func normalizeRuleActions(in snapshot: inout GuardPolicySnapshot) {
        for index in snapshot.rules.indices {
            if snapshot.rules[index].isObservationOnly && snapshot.rules[index].action == .block {
                snapshot.rules[index].action = .warn
            }
            if snapshot.rules[index].needsMCPPatterns { snapshot.rules[index].isEnabled = false }
        }
    }

    public func areHooksDisabled(for agent: AgentKind) -> Bool {
        FileManager.default.fileExists(atPath: disabledHookMarker(for: agent).path)
    }

    public func setHooksDisabled(_ disabled: Bool, for agent: AgentKind) throws {
        let marker = disabledHookMarker(for: agent)
        if disabled {
            if !areHooksDisabled(for: agent) { try SecureStorage.writeUserOnlyFile(Data(), to: marker) }
        } else if areHooksDisabled(for: agent) {
            try FileManager.default.removeItem(at: marker)
        }
    }

    private func disabledHookMarker(for agent: AgentKind) -> URL {
        rootDirectory.appendingPathComponent("hooks-disabled-\(agent.rawValue)")
    }
}
