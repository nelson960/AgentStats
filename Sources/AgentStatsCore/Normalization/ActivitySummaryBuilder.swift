import Foundation

public struct ActivitySummary: Equatable, Sendable {
    public let category: ToolCategory
    public let activeTitle: String
    public let completedTitle: String
    public let summary: String
    public let argumentsSummary: String?
    public let sourceDetail: String

    public init(
        category: ToolCategory,
        activeTitle: String,
        completedTitle: String,
        summary: String,
        argumentsSummary: String? = nil,
        sourceDetail: String
    ) {
        self.category = category
        self.activeTitle = activeTitle
        self.completedTitle = completedTitle
        self.summary = summary
        self.argumentsSummary = argumentsSummary
        self.sourceDetail = sourceDetail
    }
}

/// Deterministic, zero-AI rule engine that derives human-readable operation titles
/// and prominent redacted summaries from harness tool names and inputs.
public enum ActivitySummaryBuilder {
    public static func build(
        toolName: String,
        input: [String: Any],
        workingDirectory: String?
    ) -> ActivitySummary {
        let lower = toolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        if lower.hasPrefix("mcp__") || lower == "call_mcp_tool" || lower.contains("mcp") {
            return buildMCP(toolName: toolName, input: input)
        }

        if isShellTool(lower) {
            return buildShell(toolName: toolName, input: input)
        }

        if isFileReadTool(lower) {
            let path = extractPath(from: input, cwd: workingDirectory) ?? toolName
            return ActivitySummary(
                category: .file,
                activeTitle: "Reading file",
                completedTitle: "Read file",
                summary: SecretRedactor.redact(path, maxLength: 140),
                argumentsSummary: extractLineRange(from: input),
                sourceDetail: "Local file operation"
            )
        }

        if isFileDeleteTool(lower) {
            let path = extractPath(from: input, cwd: workingDirectory) ?? toolName
            return ActivitySummary(
                category: .file,
                activeTitle: "Deleting file",
                completedTitle: "Deleted file",
                summary: SecretRedactor.redact(path, maxLength: 140),
                sourceDetail: "Local file operation"
            )
        }

        if isFilePatchOrEditTool(lower) {
            if lower == "apply_patch" {
                let patchTarget = extractApplyPatchTarget(from: input, cwd: workingDirectory) ?? "patch"
                return ActivitySummary(
                    category: .file,
                    activeTitle: "Applying file patch",
                    completedTitle: "Modified file",
                    summary: SecretRedactor.redact(patchTarget, maxLength: 140),
                    sourceDetail: "Local file operation"
                )
            }
            let path = extractPath(from: input, cwd: workingDirectory) ?? toolName
            let isWrite = lower == "write" || lower == "write_to_file" || lower == "write_file"
            return ActivitySummary(
                category: .file,
                activeTitle: isWrite ? "Writing file" : "Modifying file",
                completedTitle: isWrite ? "Wrote file" : "Modified file",
                summary: SecretRedactor.redact(path, maxLength: 140),
                sourceDetail: "Local file operation"
            )
        }

        if isSearchTool(lower) {
            let pattern = firstString(in: input, keys: ["pattern", "query", "Query", "Pattern", "glob"])
            let dir = extractPath(from: input, cwd: workingDirectory)
            let isCodeSearch = lower.contains("grep") || lower.contains("text")
            let combined: String
            if let pattern, let dir {
                combined = "\(pattern) in \(dir)"
            } else {
                combined = pattern ?? dir ?? toolName
            }
            return ActivitySummary(
                category: .file,
                activeTitle: isCodeSearch ? "Searching code" : "Searching files",
                completedTitle: isCodeSearch ? "Searched code" : "Searched files",
                summary: SecretRedactor.redact(combined, maxLength: 140),
                sourceDetail: "Local file search"
            )
        }

        if isWebSearchTool(lower) {
            let query = firstString(in: input, keys: ["query", "Query", "q", "search_query"]) ?? toolName
            return ActivitySummary(
                category: .web,
                activeTitle: "Searching the web",
                completedTitle: "Searched the web",
                summary: SecretRedactor.redact(query, maxLength: 140),
                sourceDetail: "Web search"
            )
        }

        if isWebFetchTool(lower) {
            let rawURL = firstString(in: input, keys: ["url", "Url", "uri", "URI"]) ?? toolName
            let displayURL = formatURLForDisplay(rawURL)
            return ActivitySummary(
                category: .web,
                activeTitle: "Fetching web page",
                completedTitle: "Fetched web page",
                summary: SecretRedactor.redact(displayURL, maxLength: 140),
                sourceDetail: "Web request"
            )
        }

        if isBrowserTool(lower) {
            let target = firstString(in: input, keys: ["url", "Url", "UrlOrAction", "selector", "action"])
            let summary = target.map { formatURLForDisplay($0) } ?? toolName
            return ActivitySummary(
                category: .browser,
                activeTitle: "Running browser action",
                completedTitle: "Browser action",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                argumentsSummary: toolName,
                sourceDetail: "Browser automation"
            )
        }

        if isSubagentTool(lower) {
            let role = firstString(in: input, keys: ["Role", "role", "subagent_type", "description", "TypeName", "name"]) ?? toolName
            return ActivitySummary(
                category: .subagent,
                activeTitle: "Running subagent",
                completedTitle: "Subagent task",
                summary: SecretRedactor.redact(role, maxLength: 140),
                sourceDetail: "Subagent delegation"
            )
        }

        // Fallback for unrecognized tools: capture original tool name + concise parameter
        let fallbackArg = firstString(in: input, keys: ["summary", "description", "name", "path", "command", "query", "url"])
        return ActivitySummary(
            category: .other,
            activeTitle: "Running \(toolName)",
            completedTitle: "Executed \(toolName)",
            summary: SecretRedactor.redact(fallbackArg ?? toolName, maxLength: 140),
            sourceDetail: "Harness tool"
        )
    }

    private static func buildShell(toolName: String, input: [String: Any]) -> ActivitySummary {
        let rawCmd = firstString(in: input, keys: ["command", "CommandLine", "cmd", "script"]) ?? toolName
        let redactedFull = SecretRedactor.redact(rawCmd, maxLength: 360)
        let primaryCmd = extractExecutableAndArgs(from: redactedFull)
        let displayCmd = SecretRedactor.redact(primaryCmd, maxLength: 140)
        let cmdLower = primaryCmd.lowercased()

        let activeTitle: String
        let completedTitle: String
        let detail: String

        if cmdLower.hasPrefix("swift build") {
            activeTitle = "Building Swift application"
            completedTitle = "Built Swift application"
            detail = "Shell execution"
        } else if cmdLower.hasPrefix("swift test") {
            activeTitle = "Running Swift tests"
            completedTitle = "Ran Swift tests"
            detail = "Shell execution"
        } else if cmdLower.hasPrefix("xcodebuild") {
            activeTitle = "Building Xcode project"
            completedTitle = "Built Xcode project"
            detail = "Shell execution"
        } else if cmdLower.hasPrefix("git ") || cmdLower == "git" {
            activeTitle = "Running Git command"
            completedTitle = "Executed Git command"
            detail = "Git operation"
        } else if cmdLower.hasPrefix("python") || cmdLower.hasPrefix("pytest") || cmdLower.hasPrefix("uv ") {
            activeTitle = "Running Python script"
            completedTitle = "Ran Python script"
            detail = "Python execution"
        } else if cmdLower.hasPrefix("npm ") || cmdLower.hasPrefix("pnpm ") || cmdLower.hasPrefix("yarn ") || cmdLower.hasPrefix("bun ") || cmdLower.hasPrefix("node ") {
            activeTitle = "Running Node command"
            completedTitle = "Ran Node command"
            detail = "Node execution"
        } else if cmdLower.hasPrefix("cargo ") {
            activeTitle = "Running Cargo command"
            completedTitle = "Ran Cargo command"
            detail = "Cargo execution"
        } else {
            activeTitle = "Executing shell command"
            completedTitle = "Executed command"
            detail = "Shell execution"
        }

        let description = firstString(in: input, keys: ["description"])
        let fullDetails: String?
        if redactedFull != displayCmd {
            fullDetails = redactedFull
        } else if let description {
            fullDetails = SecretRedactor.redact(description, maxLength: 200)
        } else {
            fullDetails = nil
        }

        return ActivitySummary(
            category: .shell,
            activeTitle: activeTitle,
            completedTitle: completedTitle,
            summary: displayCmd,
            argumentsSummary: fullDetails,
            sourceDetail: detail
        )
    }

    /// Strips leading `env` and `KEY=VALUE` environment variable prefixes so the row shows
    /// the actual executable and meaningful arguments while keeping the full command in details.
    public static func extractExecutableAndArgs(from command: String) -> String {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        var idx = trimmed.startIndex
        var consumedPrefix = false

        while idx < trimmed.endIndex {
            while idx < trimmed.endIndex && trimmed[idx].isWhitespace {
                idx = trimmed.index(after: idx)
            }
            guard idx < trimmed.endIndex else { break }

            let tokenStart = idx
            var inSingle = false
            var inDouble = false
            var hasEqualsBeforeQuote = false
            var sawQuoteOrSpace = false

            while idx < trimmed.endIndex {
                let ch = trimmed[idx]
                if ch == "'" && !inDouble {
                    inSingle.toggle()
                    sawQuoteOrSpace = true
                } else if ch == "\"" && !inSingle {
                    inDouble.toggle()
                    sawQuoteOrSpace = true
                } else if ch == "\\" && !inSingle {
                    let next = trimmed.index(after: idx)
                    if next < trimmed.endIndex {
                        idx = next
                    }
                } else if ch == "=" && !inSingle && !inDouble && !sawQuoteOrSpace {
                    hasEqualsBeforeQuote = true
                } else if ch.isWhitespace && !inSingle && !inDouble {
                    break
                }
                idx = trimmed.index(after: idx)
            }

            let rawToken = String(trimmed[tokenStart..<idx])
            let token = rawToken.trimmingCharacters(in: CharacterSet(charactersIn: ";"))

            // Skip common shell boilerplate prefixes (`set -e`, `set -euo pipefail`, `export`, `env`, `KEY=VAL`)
            if token == "env" || token == "export" {
                consumedPrefix = true
                continue
            }
            if token == "set" {
                // Skip `set` and its flag token (`-e`, `-euo`, `pipefail`, `-o`, etc.)
                consumedPrefix = true
                while idx < trimmed.endIndex {
                    while idx < trimmed.endIndex && trimmed[idx].isWhitespace {
                        idx = trimmed.index(after: idx)
                    }
                    guard idx < trimmed.endIndex else { break }
                    let flagStart = idx
                    while idx < trimmed.endIndex && !trimmed[idx].isWhitespace {
                        idx = trimmed.index(after: idx)
                    }
                    let nextTok = String(trimmed[flagStart..<idx]).trimmingCharacters(in: CharacterSet(charactersIn: ";"))
                    if nextTok == "-o" || nextTok.hasPrefix("-") {
                        continue
                    }
                    if nextTok == "pipefail" || nextTok == "errexit" || nextTok == "nounset" {
                        continue
                    }
                    // Rewind to start of real command
                    idx = flagStart
                    break
                }
                continue
            }
            if hasEqualsBeforeQuote && isValidEnvVarAssignment(token) {
                consumedPrefix = true
                continue
            }
            if (token == "--" || token == "&&" || token == ";") && consumedPrefix {
                continue
            }

            let remainder = String(trimmed[tokenStart...]).trimmingCharacters(in: .whitespacesAndNewlines)
            return remainder.isEmpty ? trimmed : remainder
        }

        return trimmed
    }

    private static func isValidEnvVarAssignment(_ token: String) -> Bool {
        guard let eqIdx = token.firstIndex(of: "="), eqIdx > token.startIndex else {
            return false
        }
        let key = token[..<eqIdx]
        return key.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
    }

    private static func buildMCP(toolName: String, input: [String: Any]) -> ActivitySummary {
        var display = toolName
        if toolName.lowercased().hasPrefix("mcp__") {
            let parts = toolName.dropFirst(5).components(separatedBy: "__")
            if parts.count >= 2 {
                display = "\(parts[0]).\(parts.dropFirst().joined(separator: "_"))"
            }
        } else if let server = firstString(in: input, keys: ["ServerName", "server", "mcp_server"]),
                  let tool = firstString(in: input, keys: ["ToolName", "tool"]) {
            display = "\(server).\(tool)"
        }

        return ActivitySummary(
            category: .mcp,
            activeTitle: "Calling MCP tool",
            completedTitle: "Called MCP tool",
            summary: SecretRedactor.redact(display, maxLength: 140),
            sourceDetail: "MCP tool call"
        )
    }

    private static func isShellTool(_ lower: String) -> Bool {
        ["bash", "sh", "zsh", "shell", "run_command", "code_execution", "exec_command", "terminal"].contains(lower)
    }

    private static func isFileReadTool(_ lower: String) -> Bool {
        ["read", "read_file", "view_file", "view_file_outline", "view_code_item", "cat"].contains(lower)
    }

    private static func isFileDeleteTool(_ lower: String) -> Bool {
        ["delete_file", "remove_file", "unlink"].contains(lower)
    }

    private static func isFilePatchOrEditTool(_ lower: String) -> Bool {
        [
            "write", "edit", "multiedit", "apply_patch",
            "write_to_file", "write_file", "edit_file",
            "replace_file_content", "multi_replace_file_content"
        ].contains(lower)
    }

    private static func isSearchTool(_ lower: String) -> Bool {
        ["glob", "grep", "find_by_name", "grep_search", "list_dir", "find_files", "ripgrep"].contains(lower)
    }

    private static func isWebSearchTool(_ lower: String) -> Bool {
        ["websearch", "web_search", "search_web", "web_search_call", "webrun", "web_run"].contains(lower)
    }

    private static func isWebFetchTool(_ lower: String) -> Bool {
        ["webfetch", "web_fetch", "read_url_content", "fetch_url"].contains(lower)
    }

    private static func isBrowserTool(_ lower: String) -> Bool {
        lower.hasPrefix("browser") || lower.contains("playwright") || lower == "open_browser_url"
    }

    private static func isSubagentTool(_ lower: String) -> Bool {
        ["task", "agent", "invoke_subagent", "subagent", "spawn_agent"].contains(lower)
    }

    private static func extractPath(from input: [String: Any], cwd: String?) -> String? {
        guard let raw = firstString(in: input, keys: [
            "file_path", "path", "Path", "TargetFile", "target_file", "Target",
            "AbsolutePath", "filePath", "FilePath", "SearchDirectory",
            "SearchPath", "DirectoryPath", "file", "filename", "uri", "URI"
        ]) else {
            return nil
        }
        return SecretRedactor.shortenPath(raw, workingDirectory: cwd)
    }

    private static func extractApplyPatchTarget(from input: [String: Any], cwd: String?) -> String? {
        if let path = extractPath(from: input, cwd: cwd) {
            return path
        }
        guard let patch = firstString(in: input, keys: ["patch", "input", "raw"]) else {
            return nil
        }
        for line in patch.components(separatedBy: .newlines) {
            let trimmedLine = line.trimmingCharacters(in: .whitespaces)
            for prefix in [
                "*** Update File: ", "*** Add File: ", "*** Delete File: ", "*** Move to: ",
                "+++ b/", "--- a/", "+++ ", "--- "
            ] {
                if trimmedLine.hasPrefix(prefix) {
                    let raw = String(trimmedLine.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
                    if !raw.isEmpty && raw != "/dev/null" {
                        return SecretRedactor.shortenPath(raw, workingDirectory: cwd)
                    }
                }
            }
        }
        return nil
    }

    private static func extractLineRange(from input: [String: Any]) -> String? {
        if let start = input["StartLine"] as? Int, let end = input["EndLine"] as? Int {
            return "Lines \(start)-\(end)"
        }
        if let offset = input["offset"] as? Int, let limit = input["limit"] as? Int {
            return "Offset \(offset), limit \(limit)"
        }
        return nil
    }

    private static func formatURLForDisplay(_ raw: String) -> String {
        let redacted = SecretRedactor.redact(raw, maxLength: 140)
        if let url = URL(string: redacted), let host = url.host {
            let path = url.path
            if path.isEmpty || path == "/" {
                return host
            }
            return host + path
        }
        return redacted
    }

    private static func firstString(in dict: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let value = dict[key] as? String {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    return trimmed
                }
            }
        }
        return nil
    }
}
