import Foundation

public enum IntegrationInstallStatus: Equatable, Sendable {
    case installed
    case notInstalled
    case needsRepair(String)

    public var displayText: String {
        switch self {
        case .installed: return "Installed"
        case .notInstalled: return "Not installed"
        case .needsRepair(let reason): return "Needs repair (\(reason))"
        }
    }

    public var isInstalled: Bool {
        if case .installed = self { return true }
        return false
    }
}

public enum IntegrationInstallerError: Error, LocalizedError {
    case unsupportedAgent(AgentKind)
    case invalidExistingJSON(URL)
    case serializationFailed

    public var errorDescription: String? {
        switch self {
        case .unsupportedAgent(let agent):
            return "Hook installation is not supported for \(agent.displayName)."
        case .invalidExistingJSON(let url):
            return "Existing configuration at \(url.path) is not valid JSON."
        case .serializationFailed:
            return "Failed to serialize updated hook configuration."
        }
    }
}

/// Safely installs, inspects, and uninstalls AgentStats hooks in Claude Code, Codex,
/// and Google Antigravity configs without overwriting unrelated settings or existing hooks.
public struct IntegrationInstaller: Sendable {
    public let homeDirectory: URL
    public let forwarderPath: String

    private static let markerSubstring = "event-forwarder"

    public init(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        forwarderPath: String = IntegrationInstaller.defaultForwarderPath()
    ) {
        self.homeDirectory = homeDirectory
        self.forwarderPath = forwarderPath
    }

    public static func defaultForwarderPath() -> String {
        if let bundleExecDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            let candidate = bundleExecDir.appendingPathComponent("event-forwarder").path
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return "/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
    }

    public func configURL(for agent: AgentKind) -> URL? {
        switch agent {
        case .claudeCode:
            return homeDirectory.appendingPathComponent(".claude/settings.json")
        case .codex:
            return homeDirectory.appendingPathComponent(".codex/hooks.json")
        case .antigravity:
            return homeDirectory.appendingPathComponent(".gemini/config/hooks.json")
        case .other:
            return nil
        }
    }

    /// Additional compatibility config locations (e.g. legacy/IDE `~/.gemini/antigravity/hooks.json`).
    private func allConfigURLs(for agent: AgentKind) -> [URL] {
        guard let primary = configURL(for: agent) else { return [] }
        if agent == .antigravity {
            let secondary = homeDirectory.appendingPathComponent(".gemini/antigravity/hooks.json")
            let secondaryDir = secondary.deletingLastPathComponent()
            if FileManager.default.fileExists(atPath: secondaryDir.path) || FileManager.default.fileExists(atPath: secondary.path) {
                return [primary, secondary]
            }
        }
        return [primary]
    }

    public func agentDirectoryExists(for agent: AgentKind) -> Bool {
        if agent == .antigravity {
            let dirs = [
                homeDirectory.appendingPathComponent(".gemini/config"),
                homeDirectory.appendingPathComponent(".gemini/antigravity")
            ]
            return dirs.contains { dir in
                var isDir: ObjCBool = false
                return FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir) && isDir.boolValue
            }
        }
        guard let url = configURL(for: agent) else { return false }
        let dir = url.deletingLastPathComponent()
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir) && isDir.boolValue
    }

    public func status(for agent: AgentKind) -> IntegrationInstallStatus {
        guard let url = configURL(for: agent),
              FileManager.default.fileExists(atPath: url.path) else {
            return .notInstalled
        }
        guard let root = try? readJSONObject(at: url) else {
            return .needsRepair("Invalid JSON")
        }

        let commands = extractAgentStatsCommands(from: root, agent: agent)
        if commands.isEmpty {
            return .notInstalled
        }

        let expectedQuoted = "\"\(forwarderPath)\""
        let allMatchPath = commands.allSatisfy { $0.contains(expectedQuoted) || $0.contains(forwarderPath) }
        if !allMatchPath {
            let anyMissingBinary = commands.contains { cmd in
                guard let exePath = Self.extractExecutablePath(from: cmd) else { return true }
                return !FileManager.default.isExecutableFile(atPath: exePath)
            }
            return .needsRepair(anyMissingBinary ? "Previous app removed" : "App path changed")
        }
        if agent == .claudeCode,
           let hooksDict = root["hooks"] as? [String: Any],
           hooksDict["UserPromptSubmit"] == nil || hooksDict["Notification"] == nil {
            return .needsRepair("Update hooks")
        }
        if agent == .antigravity,
           let group = root["agentstats"] as? [String: Any],
           group["PreInvocation"] == nil || group["PostInvocation"] == nil {
            return .needsRepair("Update hooks")
        }
        return .installed
    }

    public func install(for agent: AgentKind) throws {
        let urls = allConfigURLs(for: agent)
        guard !urls.isEmpty else {
            throw IntegrationInstallerError.unsupportedAgent(agent)
        }

        for url in urls {
            var root = try loadOrEmptyObject(at: url)
            try createBackupIfNeeded(at: url)

            switch agent {
            case .claudeCode:
                root = applyStandardHooks(
                    to: root,
                    agentFlag: "claude",
                    events: [
                        "SessionStart",
                        "SessionEnd",
                        "UserPromptSubmit",
                        "Notification",
                        "PreToolUse",
                        "PostToolUse",
                        "PostToolUseFailure",
                        "Stop"
                    ]
                )
            case .codex:
                root = applyStandardHooks(
                    to: root,
                    agentFlag: "codex",
                    events: ["SessionStart", "PreToolUse", "PostToolUse", "Stop"]
                )
            case .antigravity:
                root = applyAntigravityHooks(to: root)
            case .other:
                throw IntegrationInstallerError.unsupportedAgent(agent)
            }

            try writeJSONObject(root, to: url)
        }
    }

    public func uninstall(for agent: AgentKind) throws {
        let urls = allConfigURLs(for: agent)
        guard !urls.isEmpty else {
            throw IntegrationInstallerError.unsupportedAgent(agent)
        }

        for url in urls where FileManager.default.fileExists(atPath: url.path) {
            var root = try loadOrEmptyObject(at: url)

            switch agent {
            case .claudeCode, .codex:
                root = removeStandardHooks(from: root)
            case .antigravity:
                root.removeValue(forKey: "agentstats")
            case .other:
                throw IntegrationInstallerError.unsupportedAgent(agent)
            }

            try writeJSONObject(root, to: url)
        }
    }

    public func uninstallAll() throws {
        for agent in [AgentKind.claudeCode, .codex, .antigravity] {
            try uninstall(for: agent)
        }
    }

    // MARK: - Claude Code & Codex (`hooks` dictionary)

    private func applyStandardHooks(
        to root: [String: Any],
        agentFlag: String,
        events: [String]
    ) -> [String: Any] {
        var updatedRoot = removeStandardHooks(from: root)
        var hooksDict = updatedRoot["hooks"] as? [String: Any] ?? [:]

        for event in events {
            var entries = hooksDict[event] as? [[String: Any]] ?? []
            let command = "\"\(forwarderPath)\" --agent \(agentFlag) --event \(event)"
            let newEntry: [String: Any] = [
                "hooks": [
                    [
                        "type": "command",
                        "command": command,
                        "timeout": 5
                    ]
                ]
            ]
            entries.append(newEntry)
            hooksDict[event] = entries
        }

        updatedRoot["hooks"] = hooksDict
        return updatedRoot
    }

    private func removeStandardHooks(from root: [String: Any]) -> [String: Any] {
        var updatedRoot = root
        guard var hooksDict = updatedRoot["hooks"] as? [String: Any] else {
            return updatedRoot
        }

        for (event, rawEntries) in hooksDict {
            guard let entries = rawEntries as? [[String: Any]] else { continue }
            var keptEntries: [[String: Any]] = []
            for var entry in entries {
                if var innerHooks = entry["hooks"] as? [[String: Any]] {
                    innerHooks.removeAll { isAgentStatsHook($0) }
                    if !innerHooks.isEmpty {
                        entry["hooks"] = innerHooks
                        keptEntries.append(entry)
                    }
                } else {
                    keptEntries.append(entry)
                }
            }
            if keptEntries.isEmpty {
                hooksDict.removeValue(forKey: event)
            } else {
                hooksDict[event] = keptEntries
            }
        }

        if hooksDict.isEmpty {
            updatedRoot.removeValue(forKey: "hooks")
        } else {
            updatedRoot["hooks"] = hooksDict
        }
        return updatedRoot
    }

    // MARK: - Antigravity (`agentstats` named group per Antigravity hooks.json spec)

    private func applyAntigravityHooks(to root: [String: Any]) -> [String: Any] {
        var updatedRoot = root
        let sessionStartCmd = "\"\(forwarderPath)\" --agent antigravity --event SessionStart"
        let preInvocationCmd = "\"\(forwarderPath)\" --agent antigravity --event PreInvocation"
        let postInvocationCmd = "\"\(forwarderPath)\" --agent antigravity --event PostInvocation"
        let preCmd = "\"\(forwarderPath)\" --agent antigravity --event PreToolUse --decision-allow"
        let postCmd = "\"\(forwarderPath)\" --agent antigravity --event PostToolUse"
        let stopCmd = "\"\(forwarderPath)\" --agent antigravity --event Stop"

        let group: [String: Any] = [
            "SessionStart": [
                ["type": "command", "command": sessionStartCmd, "timeout": 5]
            ],
            "PreInvocation": [
                ["type": "command", "command": preInvocationCmd, "timeout": 5]
            ],
            "PostInvocation": [
                ["type": "command", "command": postInvocationCmd, "timeout": 5]
            ],
            "PreToolUse": [
                [
                    "matcher": "",
                    "hooks": [
                        ["type": "command", "command": preCmd, "timeout": 5]
                    ]
                ]
            ],
            "PostToolUse": [
                [
                    "matcher": "",
                    "hooks": [
                        ["type": "command", "command": postCmd, "timeout": 5]
                    ]
                ]
            ],
            "Stop": [
                ["type": "command", "command": stopCmd, "timeout": 5]
            ]
        ]

        updatedRoot["agentstats"] = group
        return updatedRoot
    }

    // MARK: - Helpers

    private func extractAgentStatsCommands(from root: [String: Any], agent: AgentKind) -> [String] {
        var commands: [String] = []
        switch agent {
        case .claudeCode, .codex:
            guard let hooksDict = root["hooks"] as? [String: Any] else { return [] }
            for rawEntries in hooksDict.values {
                guard let entries = rawEntries as? [[String: Any]] else { continue }
                for entry in entries {
                    guard let inner = entry["hooks"] as? [[String: Any]] else { continue }
                    for hook in inner where isAgentStatsHook(hook) {
                        if let cmd = hook["command"] as? String {
                            commands.append(cmd)
                        }
                    }
                }
            }
        case .antigravity:
            guard let group = root["agentstats"] as? [String: Any] else { return [] }
            for rawEntries in group.values {
                guard let entries = rawEntries as? [[String: Any]] else { continue }
                for entry in entries {
                    if isAgentStatsHook(entry), let cmd = entry["command"] as? String {
                        commands.append(cmd)
                    } else if let inner = entry["hooks"] as? [[String: Any]] {
                        for hook in inner where isAgentStatsHook(hook) {
                            if let cmd = hook["command"] as? String {
                                commands.append(cmd)
                            }
                        }
                    }
                }
            }
        case .other:
            break
        }
        return commands
    }

    private func isAgentStatsHook(_ hook: [String: Any]) -> Bool {
        guard let command = hook["command"] as? String else { return false }
        return command.contains(Self.markerSubstring)
    }

    private static func extractExecutablePath(from command: String) -> String? {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("\""), let closeQuote = trimmed.dropFirst().firstIndex(of: "\"") {
            return String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeQuote])
        }
        return trimmed.split(separator: " ", maxSplits: 1).first.map(String.init)
    }

    private func loadOrEmptyObject(at url: URL) throws -> [String: Any] {
        if !FileManager.default.fileExists(atPath: url.path) {
            return [:]
        }
        return try readJSONObject(at: url)
    }

    private func readJSONObject(at url: URL) throws -> [String: Any] {
        let data = try Data(contentsOf: url)
        if data.isEmpty {
            return [:]
        }
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw IntegrationInstallerError.invalidExistingJSON(url)
        }
        return object
    }

    private func createBackupIfNeeded(at url: URL) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        let backupURL = url.appendingPathExtension("agentstats.bak")
        if !fm.fileExists(atPath: backupURL.path) {
            try fm.copyItem(at: url, to: backupURL)
        }
    }

    private func writeJSONObject(_ object: [String: Any], to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys]) else {
            throw IntegrationInstallerError.serializationFailed
        }
        var output = data
        output.append(0x0A)
        try output.write(to: url, options: [.atomic])
    }
}
