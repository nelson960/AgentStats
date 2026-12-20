import Foundation

public struct CommandRiskFinding: Equatable, Sendable {
    public let riskID: String
    public let summary: String
    public let inferredOperation: RuleOperation
    public let referencedPaths: [String]

    public init(
        riskID: String,
        summary: String,
        inferredOperation: RuleOperation = .execute,
        referencedPaths: [String] = []
    ) {
        self.riskID = riskID
        self.summary = summary
        self.inferredOperation = inferredOperation
        self.referencedPaths = referencedPaths
    }
}

public struct CommandRiskAnalysis: Equatable, Sendable {
    public let findings: [CommandRiskFinding]
    public let referencedPaths: [String]
    public let inferredFileOperation: RuleOperation
    public let operationsByPath: [String: Set<RuleOperation>]

    public init(
        findings: [CommandRiskFinding] = [],
        referencedPaths: [String] = [],
        inferredFileOperation: RuleOperation = .execute,
        operationsByPath: [String: Set<RuleOperation>] = [:]
    ) {
        self.findings = findings
        self.referencedPaths = referencedPaths
        self.inferredFileOperation = inferredFileOperation
        self.operationsByPath = operationsByPath
    }

    public var riskIDs: [String] {
        findings.map(\.riskID)
    }
}

/// Pure deterministic analyzer for shell command risks and referenced file targets.
/// Operates on un-truncated structured input without spawning shells or subprocesses.
public enum CommandRiskAnalyzer {
    public static func analyze(
        rawCommand: String,
        formattedCommand: FormattedShellCommand? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> CommandRiskAnalysis {
        let trimmed = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return CommandRiskAnalysis() }

        var findings: [CommandRiskFinding] = []
        var operationsByPath: [String: Set<RuleOperation>] = [:]
        var paths: [String] = []
        var sawDelete = false
        var sawWrite = false
        var sawNetwork = false
        var sawExecute = false
        var sawRead = false

        func record(_ path: String, operation: RuleOperation) {
            if operationsByPath[path] == nil { paths.append(path) }
            operationsByPath[path, default: []].insert(operation)
            switch operation {
            case .delete: sawDelete = true
            case .write: sawWrite = true
            case .network: sawNetwork = true
            case .execute, .mcp, .process: sawExecute = true
            case .read: sawRead = true
            }
        }

        func inspect(_ raw: String, depth: Int) {
            guard depth < 8 else { return }
            let body = CommandFormatter.stripBoilerplatePrefixes(from: raw).remainder
            let unwrapped = CommandFormatter.unwrapShellWrapper(body)
            if unwrapped != body {
                inspect(unwrapped, depth: depth + 1)
                return
            }
            let (literal, substitutions) = CommandFormatter.separateCommandSubstitutions(body)
            for substitution in substitutions { inspect(substitution, depth: depth + 1) }
            let segments = CommandFormatter.splitShellSegments(literal, separatingPipelines: true)
            var previousExecutable: String?
            var isPipe = false
            for segment in segments {
                if segment == "|" {
                    isPipe = true
                    continue
                }
                let command = CommandFormatter.stripBoilerplatePrefixes(from: segment).remainder
                let nested = CommandFormatter.unwrapShellWrapper(command)
                if nested != command {
                    inspect(nested, depth: depth + 1)
                    previousExecutable = nil
                    isPipe = false
                    continue
                }
                var tokens = CommandFormatter.tokenize(command, homeDirectory: homeDirectory)
                while tokens.count > 1 && ["command", "exec", "builtin", "nohup", "time"].contains(tokens[0]) {
                    tokens.removeFirst()
                }
                guard let first = tokens.first else { continue }
                let executable = URL(fileURLWithPath: first).lastPathComponent.lowercased()
                let lower = tokens.joined(separator: " ").lowercased()
                let operation = inferOperation(executable: executable, tokens: tokens, rawLower: lower)
                let operands = tokens.dropFirst()
                let endOfOptions = tokens.firstIndex(of: "--") ?? tokens.endIndex
                let redirects = Set(operands.indices.compactMap { index -> Int? in
                    guard index > operands.startIndex, [">", ">>", "<"].contains(tokens[index - 1]) else { return nil }
                    return index
                })
                let positional = operands.indices.filter { !tokens[$0].hasPrefix("-") &&
                    ![">", ">>", "<"].contains(tokens[$0]) && !redirects.contains($0) }
                var segmentPaths: [String] = []
                for (index, argument) in operands.enumerated() {
                    let tokenIndex = index + operands.startIndex
                    if tokenIndex < endOfOptions,
                       let (value, optionOperation) = pathOption(executable: executable, tokens: tokens, index: tokenIndex) {
                        if let path = extractReferencedPaths(from: [value][...]).first {
                            segmentPaths.append(path)
                            record(path, operation: optionOperation)
                        }
                        continue
                    }
                    guard let path = extractReferencedPaths(from: [argument][...]).first else { continue }
                    let pathOperation: RuleOperation
                    if redirects.contains(tokenIndex) {
                        pathOperation = tokens[tokenIndex - 1] == "<" ? .read : .write
                    } else if ["cp", "mv", "install"].contains(executable) && positional.count > 1 {
                        pathOperation = tokenIndex == positional.last ? .write : (executable == "mv" ? .delete : .read)
                    } else if executable == "ln", positional.count > 1 {
                        pathOperation = tokenIndex == positional.last ? .write : .execute
                    } else {
                        pathOperation = operation
                    }
                    segmentPaths.append(path)
                    record(path, operation: pathOperation)
                }
                switch operation {
                case .delete: sawDelete = true
                case .write: sawWrite = true
                case .network: sawNetwork = true
                case .execute, .mcp, .process:
                    if redirects.contains(where: { tokens[$0 - 1] != "<" }) {
                        sawWrite = true
                    } else {
                        sawExecute = true
                    }
                case .read: sawRead = true
                }

                let candidates = [
                    detectDestructiveCommand(executable: executable, tokens: tokens, rawLower: lower, homeDirectory: homeDirectory),
                    detectPrivilegeEscalation(executable: executable, rawLower: lower),
                    detectPersistenceInstall(executable: executable, rawLower: lower, referencedPaths: segmentPaths),
                    detectSecurityTampering(executable: executable, rawLower: lower),
                    detectAgentStatsTampering(
                        rawLower: lower, referencedPaths: segmentPaths.filter {
                            operationsByPath[$0]?.contains(.write) == true || operationsByPath[$0]?.contains(.delete) == true
                        }, operation: .write
                    )
                ]
                findings.append(contentsOf: candidates.compactMap { $0 })
                if isPipe, let upstream = previousExecutable, ["curl", "wget"].contains(upstream),
                   ["sh", "bash", "zsh", "dash", "python", "python3", "ruby", "perl", "osascript", "node"].contains(executable) {
                    findings.append(CommandRiskFinding(
                        riskID: "download-and-execute", summary: "Downloading remote payload directly into an interpreter"
                    ))
                }
                previousExecutable = executable
                isPipe = false
            }
        }

        inspect(trimmed, depth: 0)
        let primaryOperation: RuleOperation = sawDelete ? .delete
            : (sawWrite ? .write
            : (sawNetwork ? .network
            : (sawExecute ? .execute
            : (sawRead ? .read : .execute))))
        return CommandRiskAnalysis(
            findings: findings,
            referencedPaths: paths,
            inferredFileOperation: primaryOperation,
            operationsByPath: operationsByPath
        )
    }

    private static func detectDestructiveCommand(
        executable: String,
        tokens: [String],
        rawLower: String,
        homeDirectory: URL
    ) -> CommandRiskFinding? {
        if executable == "rm" {
            let hasRecursive = tokens.contains { token in
                guard token.hasPrefix("-") && !token.hasPrefix("--") else { return false }
                return token.contains("r") || token.contains("R")
            } || tokens.contains("--recursive")

            let criticalTargets: Set<String> = [
                "/", "/*", "~", "~/", "$home", "${home}", "..", "../..", ".git", "~/.ssh", "~/.aws", "/applications", "/users", "/system", "/library"
            ]
            if hasRecursive {
                for token in tokens where !token.hasPrefix("-") && token != "rm" {
                    let norm = token.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    let normalized = norm == "/" ? norm : norm.replacingOccurrences(of: "/+$", with: "", options: .regularExpression)
                    let home = homeDirectory.path.lowercased()
                    let protectedHomePaths = [home, home + "/.ssh", home + "/.aws"]
                    if criticalTargets.contains(normalized) || protectedHomePaths.contains(normalized) ||
                        normalized.hasPrefix("/system/") || normalized.hasPrefix("/library/") {
                        return CommandRiskFinding(
                            riskID: "destructive-commands",
                            summary: "Recursive deletion targeting critical path '\(token)'",
                            inferredOperation: .delete,
                            referencedPaths: [token]
                        )
                    }
                }
            }
        }

        if executable.hasPrefix("mkfs") || (executable == "dd" && rawLower.contains("of=/dev/")) {
            return CommandRiskFinding(
                riskID: "destructive-commands",
                summary: "Low-level disk format or raw device write",
                inferredOperation: .write
            )
        }

        let recursive = tokens.dropFirst().contains {
            $0 == "--recursive" || ($0.hasPrefix("-") && !$0.hasPrefix("--") && $0.contains("R"))
        }
        if recursive, tokens.last == "/",
           executable == "chown" || (executable == "chmod" && tokens.contains(where: { $0 == "777" || $0 == "0777" })) {
            return CommandRiskFinding(
                riskID: "destructive-commands",
                summary: "Recursive root permission change",
                inferredOperation: .execute
            )
        }

        return nil
    }

    private static func detectPrivilegeEscalation(executable: String, rawLower: String) -> CommandRiskFinding? {
        let sudoMatch = ["sudo", "doas", "visudo", "su"].contains(executable)

        if sudoMatch {
            return CommandRiskFinding(
                riskID: "privilege-escalation",
                summary: "Privilege escalation command detected",
                inferredOperation: .execute
            )
        }
        if executable == "osascript" && rawLower.contains("with administrator privileges") {
            return CommandRiskFinding(
                riskID: "privilege-escalation",
                summary: "AppleScript administrator privilege escalation requested",
                inferredOperation: .execute
            )
        }
        return nil
    }

    private static func detectPersistenceInstall(
        executable: String,
        rawLower: String,
        referencedPaths: [String]
    ) -> CommandRiskFinding? {
        if executable == "launchctl" && (rawLower.contains("load") || rawLower.contains("bootstrap") || rawLower.contains("enable")) {
            return CommandRiskFinding(
                riskID: "persistence-install",
                summary: "Configuring LaunchAgent or LaunchDaemon via launchctl",
                inferredOperation: .execute,
                referencedPaths: referencedPaths
            )
        }
        if executable == "crontab" && !rawLower.contains("crontab -l") {
            return CommandRiskFinding(
                riskID: "persistence-install",
                summary: "Modifying scheduled crontab persistence",
                inferredOperation: .write
            )
        }
        return nil
    }

    private static func detectSecurityTampering(executable: String, rawLower: String) -> CommandRiskFinding? {
        if (executable == "csrutil" && rawLower.contains(" disable"))
            || (executable == "spctl" && rawLower.contains(" --master-disable"))
            || (executable == "xattr" && rawLower.contains("com.apple.quarantine") && (rawLower.contains("-d") || rawLower.contains("-c")))
        {
            return CommandRiskFinding(
                riskID: "security-tampering",
                summary: "Attempting to weaken or bypass macOS security protections",
                inferredOperation: .execute
            )
        }
        if executable == "defaults" && rawLower.contains("write") && rawLower.contains("com.apple.security") {
            return CommandRiskFinding(
                riskID: "security-tampering",
                summary: "Modifying macOS security defaults",
                inferredOperation: .write
            )
        }
        return nil
    }

    private static func detectAgentStatsTampering(
        rawLower: String,
        referencedPaths: [String],
        operation: RuleOperation
    ) -> CommandRiskFinding? {
        guard operation == .write || operation == .delete || rawLower.contains(">") else { return nil }
        for path in referencedPaths {
            let lower = path.lowercased()
            if lower.contains("application support/agentstats")
                || lower.contains("guard-config.json")
                || lower.contains("guard-protect.enabled")
                || lower.hasSuffix(".claude/settings.json")
                || lower.hasSuffix(".codex/hooks.json")
                || lower.hasSuffix(".gemini/config/hooks.json")
                || lower.hasSuffix(".gemini/antigravity/hooks.json")
            {
                return CommandRiskFinding(
                    riskID: "agentstats-tampering",
                    summary: "Attempting to modify AgentStats or agent monitoring configuration",
                    inferredOperation: operation,
                    referencedPaths: [path]
                )
            }
        }
        return nil
    }

    private static func inferOperation(executable: String, tokens: [String], rawLower: String) -> RuleOperation {
        let deleteBins: Set<String> = ["rm", "rmdir", "unlink", "srm"]
        if deleteBins.contains(executable) { return .delete }

        if executable == "sed" {
            let mutating = tokens.dropFirst().prefix(while: { $0.hasPrefix("-") }).contains {
                $0.hasPrefix("--in-place") || (!$0.hasPrefix("--") && $0.dropFirst().contains("i"))
            }
            return mutating ? .write : .read
        }

        let writeBins: Set<String> = ["cp", "mv", "tee", "touch", "mkdir", "chmod", "chown", "install", "truncate", "ln", "zip", "scp", "rsync"]
        if writeBins.contains(executable) {
            return .write
        }

        if executable == "base64" {
            return tokens.contains { $0.hasPrefix("-o") || $0.hasPrefix("--output") } ? .write : .read
        }

        if executable == "git", isReadOnlyGitInvocation(tokens: tokens) {
            return .read
        }

        let readBins: Set<String> = [
            "cat", "head", "tail", "grep", "rg", "jq",
            "ls", "stat", "file", "wc", "pwd", "which", "du", "df",
            "readlink", "realpath", "dirname", "basename", "uname", "whoami", "id",
            "echo", "printf"
        ]
        if readBins.contains(executable) {
            return .read
        }

        if ["curl", "wget", "nc"].contains(executable) {
            return .network
        }
        return .execute
    }

    private static func isReadOnlyGitInvocation(tokens: [String]) -> Bool {
        var i = 1
        while i < tokens.count {
            let t = tokens[i]
            if ["-C", "-c", "--git-dir", "--work-tree", "--namespace"].contains(t) {
                i += 2
                continue
            }
            if t.hasPrefix("-") {
                i += 1
                continue
            }
            let readSubcommands: Set<String> = ["status", "diff", "log", "show", "rev-parse", "ls-files", "describe"]
            if readSubcommands.contains(t) { return true }
            if t == "branch" {
                let mutating = tokens.dropFirst(i + 1).contains { ["-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"].contains($0) }
                return !mutating
            }
            return false
        }
        return false
    }

    private static func pathOption(executable: String, tokens: [String], index: Int) -> (String, RuleOperation)? {
        let options: [(String, RuleOperation)]
        switch executable {
        case "grep", "rg": options = [("-f", .read), ("--file", .read)]
        case "ssh", "scp", "sftp": options = [("-i", .read), ("-F", .read)]
        case "curl": options = [("-o", .write), ("--output", .write), ("-K", .read), ("--config", .read), ("--key", .read)]
        case "wget": options = [("-O", .write), ("--output-document", .write)]
        case "base64", "openssl": options = [("-o", .write), ("--output", .write), ("-out", .write)]
        default: return nil
        }
        let token = tokens[index]
        for (flag, operation) in options {
            if index > 1 && tokens[index - 1] == flag { return (token, operation) }
            let prefix = flag.hasPrefix("--") ? flag + "=" : flag
            if token.hasPrefix(prefix), token.count > prefix.count {
                return (String(token.dropFirst(prefix.count)), operation)
            }
        }
        return nil
    }

    private static func extractReferencedPaths(from tokens: ArraySlice<String>) -> [String] {
        var paths: [String] = []
        for token in tokens {
            let clean = token.trimmingCharacters(in: CharacterSet(charactersIn: "\"'(),;"))
            guard !clean.isEmpty, !clean.hasPrefix("-") else { continue }
            if clean.hasPrefix("/")
                || clean.hasPrefix("~/")
                || clean == "~"
                || clean.hasPrefix("./")
                || clean.hasPrefix("../")
                || (clean.contains("/") && !clean.contains("://") && !clean.contains("="))
                || clean == ".env"
                || clean.hasPrefix(".env.")
            {
                if !paths.contains(clean) {
                    paths.append(clean)
                }
            }
        }
        return paths
    }
}
