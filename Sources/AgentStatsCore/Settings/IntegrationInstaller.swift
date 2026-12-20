import Foundation
import Security
import Darwin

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

public enum CodexHookReadiness: Equatable, Sendable {
    case ready
    case featureDisabledInCodex
    case needsTrustApproval
    case unavailable
}

public enum IntegrationInstallerError: Error, LocalizedError {
    case unsupportedAgent(AgentKind)
    case invalidExistingJSON(URL)
    case serializationFailed
    case configurationFailures([String])

    public var errorDescription: String? {
        switch self {
        case .unsupportedAgent(let agent):
            return "Hook installation is not supported for \(agent.displayName)."
        case .invalidExistingJSON(let url):
            return "Existing configuration at \(url.path) is not valid JSON."
        case .serializationFailed:
            return "Failed to serialize updated hook configuration."
        case .configurationFailures(let failures):
            return failures.joined(separator: "\n")
        }
    }
}

/// Safely installs, inspects, and uninstalls AgentStats hooks in Claude Code, Codex,
/// and Google Antigravity configs without overwriting unrelated settings or existing hooks.
public struct IntegrationInstaller: Sendable {
    public let homeDirectory: URL
    public let forwarderPath: String

    private static let markerSubstring = "event-forwarder"
    private static let claudeEvents = ["SessionStart", "SessionEnd", "UserPromptSubmit", "Notification",
                                       "PermissionRequest", "PreToolUse", "PostToolUse", "PostToolUseFailure",
                                       "SubagentStart", "SubagentStop", "Stop"]
    private static let codexEvents = ["SessionStart", "SessionEnd", "UserPromptSubmit", "PermissionRequest",
                                      "PreToolUse", "PostToolUse", "SubagentStart", "SubagentStop", "Stop"]
    private static let antigravityEvents = ["SessionStart", "PreInvocation", "PostInvocation", "PreToolUse", "PostToolUse", "Stop"]

    public init(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        forwarderPath: String = IntegrationInstaller.defaultForwarderPath()
    ) {
        self.homeDirectory = homeDirectory
        self.forwarderPath = forwarderPath
    }

    public static func defaultForwarderPath() -> String {
        if Bundle.main.bundleURL.pathExtension == "app",
           let bundleExecDir = Bundle.main.executableURL?.deletingLastPathComponent() {
            return bundleExecDir.appendingPathComponent("event-forwarder").path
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

    private var legacyAntigravityConfigURL: URL {
        homeDirectory.appendingPathComponent(".gemini/antigravity/hooks.json")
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

    public func codexHookReadiness() -> CodexHookReadiness {
        guard agentDirectoryExists(for: .codex) else { return .unavailable }
        let configURL = homeDirectory.appendingPathComponent(".codex/config.toml")
        let fm = FileManager.default
        let resolvedConfig = configURL.resolvingSymlinksInPath()
        let content: String
        if fm.fileExists(atPath: resolvedConfig.path) {
            guard let data = try? SecureStorage.readUserFile(resolvedConfig, maximumBytes: 4 * 1024 * 1024),
                  let decoded = String(data: data, encoding: .utf8) else {
                return .unavailable
            }
            content = decoded
        } else {
            return containsInstalledHooks(for: .codex) ? .needsTrustApproval : .unavailable
        }
        let lines = content.components(separatedBy: .newlines)
        var inFeatures = false
        var inPreToolTrustSection = false
        var bypassTrust = false
        var hasTrustedPreToolHook = false
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("[") {
                inFeatures = (line == "[features]")
                inPreToolTrustSection = line.hasPrefix("[hooks.state.")
                    && line.contains("hooks.json")
                    && line.localizedCaseInsensitiveContains("pre_tool_use")
                continue
            }
            if inFeatures && line.range(of: #"^(?:codex_hooks|hooks)\s*=\s*false\b"#, options: .regularExpression) != nil {
                return .featureDisabledInCodex
            }
            if line.range(of: #"^bypass_hook_trust\s*=\s*true\b"#, options: .regularExpression) != nil {
                bypassTrust = true
            }
            if inPreToolTrustSection && line.range(of: #"^trusted_hash\s*=\s*"[^"]+"\s*$"#, options: .regularExpression) != nil {
                hasTrustedPreToolHook = true
            }
        }
        if containsInstalledHooks(for: .codex) && !hasTrustedPreToolHook && !bypassTrust {
            return .needsTrustApproval
        }
        return .ready
    }

    public func status(for agent: AgentKind, requiresPreToolHook: Bool = false) -> IntegrationInstallStatus {
        status(for: agent, requiresPreToolHook: requiresPreToolHook, checkBundle: bundledForwarderIssue)
    }

    func status(for agent: AgentKind, requiresPreToolHook: Bool, checkBundle: () -> String?) -> IntegrationInstallStatus {
        let urls = existingOrPrimaryConfigURLs(for: agent)
        guard !urls.isEmpty else {
            return .notInstalled
        }

        var foundAnyInstalled = false
        for url in urls where FileManager.default.fileExists(atPath: url.path) {
            guard let root = try? readJSONObject(at: url) else {
                return .needsRepair("Invalid JSON")
            }

            let commands = extractAgentStatsCommands(from: root, agent: agent)
            if commands.isEmpty {
                continue
            }
            foundAnyInstalled = true

            let allMatchPath = commands.allSatisfy { Self.extractExecutablePath(from: $0) == forwarderPath }
            if !allMatchPath {
                let anyMissingBinary = commands.contains { cmd in
                    guard let exePath = Self.extractExecutablePath(from: cmd) else { return true }
                    return !FileManager.default.isExecutableFile(atPath: exePath)
                }
                return .needsRepair(anyMissingBinary ? "Previous app removed" : "App path changed")
            }
            if let issue = checkBundle() { return .needsRepair(issue) }
            if agent == .antigravity, commands.contains(where: { $0.contains("--decision-allow") }) {
                return .needsRepair("Update hooks")
            }
            let requiredEvents: [String]
            switch agent {
            case .claudeCode:
                requiredEvents = Self.claudeEvents
            case .codex:
                requiredEvents = Self.codexEvents
            case .antigravity:
                requiredEvents = Self.antigravityEvents
            case .other:
                requiredEvents = []
            }
            let group = agent == .antigravity ? "agentstats" : "hooks"
            let hooks = root[group] as? [String: Any] ?? [:]
            if agent == .antigravity, hooks["enabled"] as? Bool == false {
                return .needsRepair("Disabled in Antigravity")
            }
            if requiredEvents.contains(where: { !hasHook($0, for: agent, in: hooks) }) {
                return .needsRepair("Hook missing or modified")
            }
        }
        if requiresPreToolHook, foundAnyInstalled {
            if !FileManager.default.isExecutableFile(atPath: forwarderPath) {
                return .needsRepair("Hook helper is missing")
            }
        }
        return foundAnyInstalled ? .installed : .notInstalled
    }

    fileprivate func containsInstalledHooks(for agent: AgentKind) -> Bool {
        existingOrPrimaryConfigURLs(for: agent).contains { url in
            guard FileManager.default.fileExists(atPath: url.path), let root = try? readJSONObject(at: url) else {
                return false
            }
            if agent == .antigravity, (root["agentstats"] as? [String: Any])?["enabled"] as? Bool == false {
                return false
            }
            return !extractAgentStatsCommands(from: root, agent: agent).isEmpty
        }
    }

    private func existingOrPrimaryConfigURLs(for agent: AgentKind) -> [URL] {
        guard let primary = configURL(for: agent) else { return [] }
        if agent == .antigravity {
            let secondary = legacyAntigravityConfigURL
            if FileManager.default.fileExists(atPath: secondary.path) {
                return [primary, secondary]
            }
        }
        return [primary]
    }

    func configurationModifiedAt(for agent: AgentKind) -> Date? {
        existingOrPrimaryConfigURLs(for: agent).compactMap {
            try? $0.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        }.max()
    }

    public func install(for agent: AgentKind) throws {
        let urls = existingOrPrimaryConfigURLs(for: agent)
        guard !urls.isEmpty else {
            throw IntegrationInstallerError.unsupportedAgent(agent)
        }
        if let issue = bundledForwarderIssue() {
            throw CocoaError(.fileReadCorruptFile, userInfo: [NSLocalizedDescriptionKey: issue])
        }

        for url in urls {
            var root = try loadOrEmptyObject(at: url)
            try createBackupIfNeeded(at: url)

            switch agent {
            case .claudeCode:
                root = applyStandardHooks(
                    to: root,
                    agentFlag: "claude",
                    events: Self.claudeEvents + (supportsClaudeModelSwitch ? ["PostModelSwitch"] : [])
                )
            case .codex:
                root = applyStandardHooks(
                    to: root,
                    agentFlag: "codex",
                    events: Self.codexEvents
                )
            case .antigravity:
                root = try applyAntigravityHooks(to: root, at: url)
            case .other:
                throw IntegrationInstallerError.unsupportedAgent(agent)
            }

            try writeJSONObject(root, to: url)
        }
    }

    // These installers identify the CLI version in the symlink destination.
    private var supportsClaudeModelSwitch: Bool {
        let paths = [homeDirectory.appendingPathComponent(".local/bin/claude").path,
                     "/opt/homebrew/bin/claude", "/usr/local/bin/claude"]
        let executables = paths.filter { FileManager.default.isExecutableFile(atPath: $0) }
        return !executables.isEmpty && executables.allSatisfy { path in
            let file = URL(fileURLWithPath: path).resolvingSymlinksInPath()
            let match = #"/(?:versions|Caskroom/claude-code)/(\d+\.\d+\.\d+)(?:/claude)?$"#
            guard FileManager.default.isExecutableFile(atPath: file.path),
                  let range = file.path.range(of: match, options: .regularExpression),
                  let version = file.path[range].split(separator: "/").first(where: { $0.first?.isNumber == true })
            else { return false }
            return String(version).compare("2.1.251", options: .numeric) != .orderedAscending
        }
    }

    func upgradeClaudeModelSwitchHook() throws {
        guard supportsClaudeModelSwitch, containsInstalledHooks(for: .claudeCode),
              let url = configURL(for: .claudeCode) else { return }
        var root = try readJSONObject(at: url)
        guard var hooks = root["hooks"] as? [String: Any],
              Self.claudeEvents.allSatisfy({ hasHook($0, for: .claudeCode, in: hooks) }),
              !hasHook("PostModelSwitch", for: .claudeCode, in: hooks) else { return }
        if let issue = bundledForwarderIssue() {
            throw CocoaError(.fileReadCorruptFile, userInfo: [NSLocalizedDescriptionKey: issue])
        }
        if let existing = hooks["PostModelSwitch"], !(existing is [[String: Any]]) {
            throw IntegrationInstallerError.invalidExistingJSON(url)
        }
        var entries = hooks["PostModelSwitch"] as? [[String: Any]] ?? []
        entries.append(standardHookEntry(agentFlag: "claude", event: "PostModelSwitch"))
        hooks["PostModelSwitch"] = entries
        root["hooks"] = hooks
        try createBackupIfNeeded(at: url)
        try writeJSONObject(root, to: url)
    }

    func upgradeAntigravityToolStartHooks() throws {
        guard containsInstalledHooks(for: .antigravity) else { return }
        for url in existingOrPrimaryConfigURLs(for: .antigravity) where FileManager.default.fileExists(atPath: url.path) {
            var root = try readJSONObject(at: url)
            guard var group = root["agentstats"] as? [String: Any], group["enabled"] as? Bool != false,
                  group["PreToolUse"] == nil,
                  Self.antigravityEvents.filter({ $0 != "PreToolUse" }).allSatisfy({ hasHook($0, for: .antigravity, in: group) })
            else { continue }
            if let issue = bundledForwarderIssue() {
                throw CocoaError(.fileReadCorruptFile, userInfo: [NSLocalizedDescriptionKey: issue])
            }
            group["PreToolUse"] = antigravityToolHook("PreToolUse")
            root["agentstats"] = group
            try createBackupIfNeeded(at: url)
            try writeJSONObject(root, to: url)
        }
    }

    public func uninstall(for agent: AgentKind) throws {
        guard let primary = configURL(for: agent) else {
            throw IntegrationInstallerError.unsupportedAgent(agent)
        }
        let urls = agent == .antigravity ? [primary, legacyAntigravityConfigURL] : [primary]

        var failures: [String] = []
        for url in urls {
            do {
                var root: [String: Any]
                do {
                    root = try readJSONObject(at: url)
                } catch let error as NSError where error.domain == NSPOSIXErrorDomain && error.code == Int(ENOENT) {
                    continue
                }
                switch agent {
                case .claudeCode, .codex:
                    guard !extractAgentStatsCommands(from: root, agent: agent).isEmpty else { continue }
                    root = removeStandardHooks(from: root)
                case .antigravity:
                    guard !extractAgentStatsCommands(from: root, agent: agent).isEmpty else { continue }
                    root = removeHooks(from: root, groupName: "agentstats", includesDirect: true)
                case .other:
                    throw IntegrationInstallerError.unsupportedAgent(agent)
                }
                try writeJSONObject(root, to: url)
            } catch {
                failures.append("\(url.path) — \(error.localizedDescription)")
            }
        }
        if !failures.isEmpty {
            throw IntegrationInstallerError.configurationFailures(failures)
        }
    }

    public func uninstallAll() throws {
        var failures: [String] = []
        for agent in HookLifecycleCoordinator.supportedAgents {
            do {
                try uninstall(for: agent)
            } catch {
                failures.append(error.localizedDescription)
            }
        }
        if !failures.isEmpty {
            throw IntegrationInstallerError.configurationFailures(failures)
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
            entries.append(standardHookEntry(agentFlag: agentFlag, event: event))
            hooksDict[event] = entries
        }

        updatedRoot["hooks"] = hooksDict
        return updatedRoot
    }

    private func standardHookEntry(agentFlag: String, event: String) -> [String: Any] {
        ["hooks": [["type": "command", "command": hookCommand(agentFlag: agentFlag, event: event), "timeout": 5]]]
    }

    private func removeStandardHooks(from root: [String: Any]) -> [String: Any] {
        removeHooks(from: root, groupName: "hooks", includesDirect: false)
    }

    private func removeHooks(from root: [String: Any], groupName: String, includesDirect: Bool) -> [String: Any] {
        var updatedRoot = root
        guard var hooksDict = updatedRoot[groupName] as? [String: Any] else {
            return updatedRoot
        }

        for (event, rawEntries) in hooksDict {
            guard let entries = rawEntries as? [[String: Any]] else { continue }
            var keptEntries: [[String: Any]] = []
            for var entry in entries {
                if includesDirect, isAgentStatsHook(entry) { continue }
                if var innerHooks = entry["hooks"] as? [[String: Any]] {
                    let originalCount = innerHooks.count
                    innerHooks.removeAll { isAgentStatsHook($0) }
                    if innerHooks.count == originalCount {
                        keptEntries.append(entry)
                    } else if !innerHooks.isEmpty {
                        entry["hooks"] = innerHooks
                        keptEntries.append(entry)
                    }
                } else {
                    keptEntries.append(entry)
                }
            }
            if entries.isEmpty { continue }
            if keptEntries.isEmpty {
                hooksDict.removeValue(forKey: event)
            } else {
                hooksDict[event] = keptEntries
            }
        }

        if hooksDict.isEmpty {
            updatedRoot.removeValue(forKey: groupName)
        } else {
            updatedRoot[groupName] = hooksDict
        }
        return updatedRoot
    }

    // MARK: - Antigravity (`agentstats` named group per Antigravity hooks.json spec)

    private func applyAntigravityHooks(to root: [String: Any], at url: URL) throws -> [String: Any] {
        if let group = root["agentstats"], !(group is [String: Any]) {
            throw IntegrationInstallerError.invalidExistingJSON(url)
        }
        var updatedRoot = removeHooks(from: root, groupName: "agentstats", includesDirect: true)
        var group = updatedRoot["agentstats"] as? [String: Any] ?? [:]
        let sessionStartCmd = hookCommand(agentFlag: "antigravity", event: "SessionStart")
        let preInvocationCmd = hookCommand(agentFlag: "antigravity", event: "PreInvocation")
        let postInvocationCmd = hookCommand(agentFlag: "antigravity", event: "PostInvocation")
        let stopCmd = hookCommand(agentFlag: "antigravity", event: "Stop")

        let managedHooks: [String: [[String: Any]]] = [
            "SessionStart": [
                ["type": "command", "command": sessionStartCmd, "timeout": 5]
            ],
            "PreInvocation": [
                ["type": "command", "command": preInvocationCmd, "timeout": 5]
            ],
            "PostInvocation": [
                ["type": "command", "command": postInvocationCmd, "timeout": 5]
            ],
            "PreToolUse": antigravityToolHook("PreToolUse"),
            "PostToolUse": antigravityToolHook("PostToolUse"),
            "Stop": [
                ["type": "command", "command": stopCmd, "timeout": 5]
            ]
        ]
        for (event, entries) in managedHooks {
            if let existing = group[event] {
                guard let handlers = existing as? [[String: Any]] else {
                    throw IntegrationInstallerError.invalidExistingJSON(url)
                }
                group[event] = handlers + entries
            } else {
                group[event] = entries
            }
        }
        updatedRoot["agentstats"] = group
        return updatedRoot
    }

    private func antigravityToolHook(_ event: String) -> [[String: Any]] {
        let command = hookCommand(agentFlag: "antigravity", event: event)
        return [
            [
                "matcher": "",
                "hooks": [["type": "command", "command": command, "timeout": 5]]
            ]
        ]
    }

    // MARK: - Helpers

    private func hasHook(_ event: String, for agent: AgentKind, in hooks: [String: Any]) -> Bool {
        let group = agent == .antigravity ? "agentstats" : "hooks"
        let field = [group: [event: hooks[event] ?? []]]
        let flag = agent == .claudeCode ? "claude" : agent.rawValue
        return extractAgentStatsCommands(from: field, agent: agent).contains(hookCommand(agentFlag: flag, event: event))
    }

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
        guard let command = hook["command"] as? String,
              let path = Self.extractExecutablePath(from: command),
              URL(fileURLWithPath: path).lastPathComponent == Self.markerSubstring else { return false }
        return command.range(of: #"\s--agent\s+(claude|codex|antigravity)\s+--event\s+\w+"#, options: .regularExpression) != nil
    }

    private func hookCommand(agentFlag: String, event: String) -> String {
        let escaped = forwarderPath.reduce(into: "") { result, character in
            switch character.unicodeScalars.first?.value {
            case 34, 36, 92, 96: result.append("\\")
            default: break
            }
            result.append(character)
        }
        return "\"\(escaped)\" --agent \(agentFlag) --event \(event)"
    }

    private static func extractExecutablePath(from command: String) -> String? {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("\"") {
            var path = ""
            var escaped = false
            for character in trimmed.dropFirst() {
                if escaped {
                    path.append(character)
                    escaped = false
                } else if character == "\\" {
                    escaped = true
                } else if character == "\"" {
                    return path
                } else {
                    path.append(character)
                }
            }
            return nil
        }
        return trimmed.split(separator: " ", maxSplits: 1).first.map(String.init)
    }

    func bundledForwarderIssue() -> String? {
        let bundle = Bundle.main.bundleURL
        guard bundle.pathExtension == "app", forwarderPath == Self.defaultForwarderPath() else { return nil }
        guard FileManager.default.isExecutableFile(atPath: forwarderPath) else { return "Bundled hook helper is missing" }
        var runningCode: SecCode?
        var launchCode: SecStaticCode?
        var requirement: SecRequirement?
        var code: SecStaticCode?
        let noFlags = SecCSFlags()
        let validation = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckNestedCode)
        guard SecCodeCopySelf(noFlags, &runningCode) == errSecSuccess, let runningCode,
              SecCodeCopyStaticCode(runningCode, noFlags, &launchCode) == errSecSuccess, let launchCode,
              SecCodeCopyDesignatedRequirement(launchCode, noFlags, &requirement) == errSecSuccess, let requirement,
              SecStaticCodeCreateWithPath(bundle as CFURL, noFlags, &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, validation, requirement) == errSecSuccess else {
            return "AgentStats bundle or hook helper signature is invalid"
        }
        return nil
    }

    private func loadOrEmptyObject(at url: URL) throws -> [String: Any] {
        if !FileManager.default.fileExists(atPath: url.path) {
            return [:]
        }
        return try readJSONObject(at: url)
    }

    private func readJSONObject(at url: URL) throws -> [String: Any] {
        let data = try SecureStorage.readUserFile(url.resolvingSymlinksInPath(), maximumBytes: 4 * 1024 * 1024)
        if data.isEmpty {
            return [:]
        }
        guard let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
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
        if FileManager.default.fileExists(atPath: url.path), try objectsMatch(object, at: url) { return }
        try output.write(to: url.resolvingSymlinksInPath(), options: [.atomic])
    }

    private func objectsMatch(_ object: [String: Any], at url: URL) throws -> Bool {
        try NSDictionary(dictionary: readJSONObject(at: url)).isEqual(to: object)
    }
}

/// Manages hook suspension on app quit and restoration on next launch so exiting `AgentStats.app`
/// leaves zero hooks, zero blocking Guard rules, and zero `event-forwarder` overhead behind.
public enum HookLifecycleCoordinator {
    public static let supportedAgents: [AgentKind] = [.claudeCode, .codex, .antigravity]

    /// Acquires the app-liveness lease at launch.
    public static func acquireLaunchLease(guardPolicyStore: GuardPolicyStore) throws -> AppLivenessLease {
        try AppLivenessLease.acquire(rootDirectory: guardPolicyStore.rootDirectory)
    }

    public static func restoreSuspendedHooks(
        installer: IntegrationInstaller,
        guardPolicyStore: GuardPolicyStore,
        preferences: ActivityPreferences
    ) throws {
        var pending: [AgentKind] = []
        var failures: [String] = []
        for agent in preferences.suspendedHookAgents {
            do {
                guard installer.agentDirectoryExists(for: agent) else {
                    throw CocoaError(.fileNoSuchFile, userInfo: [NSLocalizedDescriptionKey: "Hook configuration directory is missing."])
                }
                if !installer.status(for: agent).isInstalled {
                    try installer.install(for: agent)
                }
                try guardPolicyStore.setHooksDisabled(false, for: agent)
            } catch {
                pending.append(agent)
                failures.append("\(agent.displayName) — \(error.localizedDescription)")
            }
        }
        preferences.saveSuspendedHookAgents(pending)
        do { try installer.upgradeClaudeModelSwitchHook() } catch {
            failures.append("Claude Code — \(error.localizedDescription)")
        }
        do { try installer.upgradeAntigravityToolStartHooks() } catch {
            failures.append("Antigravity — \(error.localizedDescription)")
        }
        if !failures.isEmpty {
            throw IntegrationInstallerError.configurationFailures(failures)
        }
    }

    /// Silently installs or repairs hooks for detected agents unless the user explicitly disabled them.
    @discardableResult
    public static func ensureDetectedHooksInstalled(
        installer: IntegrationInstaller,
        guardPolicyStore: GuardPolicyStore,
        preferences: ActivityPreferences
    ) throws -> [AgentKind] {
        let optedOut = preferences.disabledHookAgents
        var installed: [AgentKind] = []
        var failures: [String] = []
        for agent in supportedAgents {
            guard !optedOut.contains(agent), installer.agentDirectoryExists(for: agent) else {
                continue
            }
            let current = installer.status(for: agent)
            let shouldInstall: Bool
            switch current {
            case .notInstalled:
                shouldInstall = true
            case .needsRepair(let reason):
                shouldInstall = (reason == "Previous app removed"
                    || reason == "App path changed"
                    || reason == "Update hooks"
                    || reason == "Hook missing or modified")
            case .installed:
                shouldInstall = false
            }
            guard shouldInstall else { continue }
            do {
                try installer.install(for: agent)
                try guardPolicyStore.setHooksDisabled(false, for: agent)
                installed.append(agent)
            } catch {
                failures.append("\(agent.displayName) — \(error.localizedDescription)")
            }
        }
        if !failures.isEmpty {
            throw IntegrationInstallerError.configurationFailures(failures)
        }
        return installed
    }

    /// Remembers currently enabled hooks, removes all AgentStats hooks from agent configs,
    /// and releases the app liveness lock.
    public static func suspendOnQuit(
        installer: IntegrationInstaller,
        guardPolicyStore: GuardPolicyStore,
        preferences: ActivityPreferences,
        knownInstalled: Set<AgentKind> = [],
        excludedFromRestore: Set<AgentKind> = [],
        livenessLease: AppLivenessLease?
    ) throws {
        // Any hook a harness has cached must pass through during config cleanup.
        livenessLease?.release()
        let pending = Set(preferences.suspendedHookAgents)
        let activeAgents = supportedAgents.filter { agent in
            guard !excludedFromRestore.contains(agent) else { return false }
            if pending.contains(agent) { return true }
            guard !guardPolicyStore.areHooksDisabled(for: agent) else { return false }
            return installer.containsInstalledHooks(for: agent)
                || (knownInstalled.contains(agent) && installer.status(for: agent) == .needsRepair("Invalid JSON"))
        }
        preferences.saveSuspendedHookAgents(activeAgents)

        do { try installer.uninstallAll() } catch {
            throw IntegrationInstallerError.configurationFailures([error.localizedDescription])
        }
    }
}
