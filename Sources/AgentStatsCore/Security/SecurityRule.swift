import Foundation

/// Guard operating mode. Monitor is always the default so behavior never changes without opt-in.
public enum GuardMode: String, Codable, CaseIterable, Sendable {
    case monitor
    case warn
    case protect

    public var displayName: String {
        switch self {
        case .monitor: return "Monitor"
        case .warn: return "Warn"
        case .protect: return "Protect"
        }
    }

    public var summary: String {
        switch self {
        case .monitor: return "Record activity without interfering"
        case .warn: return "Record activity and notify on rule matches"
        case .protect: return "Block supported pre-execution requests matched by block rules"
        }
    }
}

/// Protection failure policy when Guard is explicitly configured in Protect mode.
/// Monitor and Warn modes always fail open.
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
        self.bypassesWorkspaceTrust = bypassesWorkspaceTrust
        self.operations = operations
        self.pathPatterns = pathPatterns
        self.excludedPathPatterns = excludedPathPatterns
        self.commandRiskIDs = commandRiskIDs
        self.mcpPatterns = mcpPatterns
        self.networkIndicators = networkIndicators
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
    public var isEnabled: Bool
    public var createdAt: Date

    public init(
        id: UUID = UUID(),
        destination: String,
        port: Int? = nil,
        note: String = "",
        isEnabled: Bool = true,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.destination = destination
        self.port = port
        self.note = note
        self.isEnabled = isEnabled
        self.createdAt = createdAt
    }

    public func matches(address: String, port: Int?) -> Bool {
        guard isEnabled else { return false }
        let normalizedTarget = destination.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normalizedAddress = address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedTarget.isEmpty, normalizedTarget == normalizedAddress else {
            return false
        }
        if let expectedPort = self.port {
            return expectedPort == port
        }
        return true
    }
}

/// Versioned atomic policy snapshot shared between the UI app and `event-forwarder`.
public struct GuardPolicySnapshot: Codable, Equatable, Sendable {
    public static let currentSchemaVersion = 1

    public var schemaVersion: Int
    public var policyVersion: Int
    public var updatedAt: Date
    public var mode: GuardMode
    public var protectionFailMode: ProtectionFailMode
    public var isMonitoringPaused: Bool
    public var areNotificationsMuted: Bool
    /// Emergency control: reject new supported pre-tool requests across all agents or listed agents.
    public var blockNewTools: Bool
    public var blockedNewToolsAgents: [AgentKind]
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
        areNotificationsMuted: Bool = false,
        blockNewTools: Bool = false,
        blockedNewToolsAgents: [AgentKind] = [],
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
        self.areNotificationsMuted = areNotificationsMuted
        self.blockNewTools = blockNewTools
        self.blockedNewToolsAgents = blockedNewToolsAgents
        self.notifyOnNewPublicEndpoint = notifyOnNewPublicEndpoint
        self.enforceWorkspaceBoundary = enforceWorkspaceBoundary
        self.approvedWorkspaces = approvedWorkspaces
        self.trustedDestinations = trustedDestinations
        self.rules = rules
    }

    public var hasEmergencyBlock: Bool {
        blockNewTools || !blockedNewToolsAgents.isEmpty
    }

    public var effectiveFailMode: ProtectionFailMode {
        mode == .protect || hasEmergencyBlock ? protectionFailMode : .failOpen
    }

    public func isNewToolsBlocked(for agent: AgentKind) -> Bool {
        blockNewTools || blockedNewToolsAgents.contains(agent)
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
                description: "Modifying AgentStats storage, guard policy, or agent hook configuration",
                category: .agentConfiguration,
                severity: .critical,
                action: .block,
                isEnabled: true,
                bypassesWorkspaceTrust: true,
                operations: [.write, .delete, .execute],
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
public final class GuardPolicyStore: @unchecked Sendable {
    public let rootDirectory: URL

    public init(rootDirectory: URL = SecureStorage.defaultRootDirectory()) {
        self.rootDirectory = rootDirectory
    }

    public func load() -> GuardPolicySnapshot {
        (try? loadValidated()) ?? GuardPolicySnapshot.defaultPolicy()
    }

    public func loadValidated() throws -> GuardPolicySnapshot {
        let url = SecureStorage.guardConfigURL(root: rootDirectory)
        let data = try SecureStorage.readUserFile(url, maximumBytes: 1_048_576)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var snapshot = try decoder.decode(GuardPolicySnapshot.self, from: data)
        let existingIDs = Set(snapshot.rules.map(\.id))
        guard snapshot.schemaVersion == GuardPolicySnapshot.currentSchemaVersion,
              snapshot.policyVersion > 0, snapshot.policyVersion < Int.max,
              existingIDs.count == snapshot.rules.count else {
            throw CocoaError(.fileReadCorruptFile, userInfo: [NSFilePathErrorKey: url.path])
        }
        snapshot.rules.append(contentsOf: GuardPolicySnapshot.defaultRules().filter { !existingIDs.contains($0.id) })
        normalizeRuleActions(in: &snapshot)
        return snapshot
    }

    @discardableResult
    public func update(_ transform: (inout GuardPolicySnapshot) -> Void) throws -> GuardPolicySnapshot {
        try SecureStorage.withExclusiveFileLock(at: rootDirectory.appendingPathComponent(".policy.lock")) {
            let previous = load()
            var next = previous
            transform(&next)
            return try commit(next, previousVersion: previous.policyVersion)
        }
    }

    @discardableResult
    public func save(_ snapshot: GuardPolicySnapshot) throws -> GuardPolicySnapshot {
        try SecureStorage.withExclusiveFileLock(at: rootDirectory.appendingPathComponent(".policy.lock")) {
            try commit(snapshot, previousVersion: load().policyVersion)
        }
    }

    private func commit(_ snapshot: GuardPolicySnapshot, previousVersion: Int) throws -> GuardPolicySnapshot {
        var next = snapshot
        normalizeRuleActions(in: &next)
        next.schemaVersion = GuardPolicySnapshot.currentSchemaVersion
        let version = max(previousVersion, snapshot.policyVersion)
        guard version < Int.max - 1 else { throw CocoaError(.fileWriteUnknown) }
        next.policyVersion = version + 1
        next.updatedAt = Date()

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(next)
        guard data.count <= 1_048_576 else { throw CocoaError(.fileWriteOutOfSpace) }

        let marker = SecureStorage.guardProtectMarkerURL(root: rootDirectory)
        let shouldMark = next.mode == .protect || next.blockNewTools || !next.blockedNewToolsAgents.isEmpty
        if shouldMark {
            var payload = "version=\(next.policyVersion)\nfailMode=\(next.effectiveFailMode.rawValue)\n"
            if next.mode != .protect && !next.blockNewTools {
                payload += "agents=\(next.blockedNewToolsAgents.map(\.rawValue).joined(separator: ","))\n"
            }
            // Ensure fail-closed fallback is present before publishing an enforcing policy.
            try SecureStorage.writeUserOnlyFile(Data(payload.utf8), to: marker)
        }
        try SecureStorage.writeUserOnlyFile(data, to: SecureStorage.guardConfigURL(root: rootDirectory))
        if !shouldMark, isProtectMarkerPresent() {
            try FileManager.default.removeItem(at: marker)
        }
        return next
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
