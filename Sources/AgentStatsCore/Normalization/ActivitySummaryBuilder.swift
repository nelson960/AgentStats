import Foundation

public struct ActivitySummary: Equatable, Sendable {
    public let category: ToolCategory
    public let activeTitle: String
    public let completedTitle: String
    public let summary: String
    public let argumentsSummary: String?
    public let sourceDetail: String
    public let fileOperations: [FileOperationRecord]
    public let formattedCommand: FormattedShellCommand?
    public let reportedHostname: String?

    public init(
        category: ToolCategory,
        activeTitle: String,
        completedTitle: String,
        summary: String,
        argumentsSummary: String? = nil,
        sourceDetail: String,
        fileOperations: [FileOperationRecord] = [],
        formattedCommand: FormattedShellCommand? = nil,
        reportedHostname: String? = nil
    ) {
        self.category = category
        self.activeTitle = activeTitle
        self.completedTitle = completedTitle
        self.summary = summary
        self.argumentsSummary = argumentsSummary
        self.sourceDetail = sourceDetail
        self.fileOperations = fileOperations
        self.formattedCommand = formattedCommand
        self.reportedHostname = reportedHostname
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
            return buildShell(toolName: toolName, input: input, workingDirectory: workingDirectory)
        }

        if isFileReadTool(lower) {
            let raw = extractRawPath(from: input)
            let path = raw.map { SecretRedactor.shortenPath($0, workingDirectory: workingDirectory) } ?? toolName
            let ops = raw.map { [makeFileRecord(rawPath: $0, operation: .read, workingDirectory: workingDirectory)] } ?? []
            return ActivitySummary(
                category: .file,
                activeTitle: "Reading file",
                completedTitle: "Read file",
                summary: SecretRedactor.redact(path, maxLength: 140),
                argumentsSummary: extractLineRange(from: input),
                sourceDetail: "Local file operation",
                fileOperations: ops
            )
        }

        if isFileDeleteTool(lower) {
            let raw = extractRawPath(from: input)
            let path = raw.map { SecretRedactor.shortenPath($0, workingDirectory: workingDirectory) } ?? toolName
            let ops = raw.map { [makeFileRecord(rawPath: $0, operation: .delete, workingDirectory: workingDirectory)] } ?? []
            return ActivitySummary(
                category: .file,
                activeTitle: "Deleting file",
                completedTitle: "Deleted file",
                summary: SecretRedactor.redact(path, maxLength: 140),
                sourceDetail: "Local file operation",
                fileOperations: ops
            )
        }

        if isFilePatchOrEditTool(lower) {
            if lower == "apply_patch" {
                let ops = parseApplyPatchOperations(from: input, cwd: workingDirectory)
                if ops.count > 1 {
                    let names = ops.prefix(3).map { "\($0.fileName) (\($0.operation.displayVerb))" }
                    let extra = ops.count > 3 ? ", +\(ops.count - 3) more" : ""
                    let detailList = ops.prefix(6).map { "\($0.path) (\($0.operation.displayVerb))" }.joined(separator: ", ")
                    return ActivitySummary(
                        category: .file,
                        activeTitle: "Patching \(ops.count) files",
                        completedTitle: "Modified \(ops.count) files",
                        summary: SecretRedactor.redact(names.joined(separator: ", ") + extra, maxLength: 140),
                        argumentsSummary: SecretRedactor.redact(detailList, maxLength: 220),
                        sourceDetail: "Local file patch",
                        fileOperations: ops
                    )
                } else if let first = ops.first {
                    let isCreate = first.operation == .create
                    let isDelete = first.operation == .delete
                    let verbDone = isCreate ? "Created file" : (isDelete ? "Deleted file" : "Modified file")
                    return ActivitySummary(
                        category: .file,
                        activeTitle: "Applying file patch",
                        completedTitle: verbDone,
                        summary: SecretRedactor.redact(first.path, maxLength: 140),
                        sourceDetail: "Local file patch",
                        fileOperations: ops
                    )
                }
            }
            let raw = extractRawPath(from: input)
            let path = raw.map { SecretRedactor.shortenPath($0, workingDirectory: workingDirectory) } ?? toolName
            let isWrite = lower == "write" || lower == "write_to_file" || lower == "write_file"
            let ops = raw.map { [makeFileRecord(rawPath: $0, operation: isWrite ? .create : .edit, workingDirectory: workingDirectory)] } ?? []
            return ActivitySummary(
                category: .file,
                activeTitle: isWrite ? "Writing file" : "Modifying file",
                completedTitle: isWrite ? "Wrote file" : "Modified file",
                summary: SecretRedactor.redact(path, maxLength: 140),
                sourceDetail: "Local file operation",
                fileOperations: ops
            )
        }

        if isSearchTool(lower) {
            let pattern = AdapterHelpers.stringValue(input, keys: ["pattern", "query", "Query", "Pattern", "glob"])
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
            let query = AdapterHelpers.stringValue(input, keys: ["query", "Query", "q", "search_query"]) ?? toolName
            return ActivitySummary(
                category: .web,
                activeTitle: "Searching the web",
                completedTitle: "Searched the web",
                summary: SecretRedactor.redact(query, maxLength: 140),
                sourceDetail: "Web search"
            )
        }

        if isWebFetchTool(lower) {
            let rawURL = AdapterHelpers.stringValue(input, keys: ["url", "Url", "uri", "URI"]) ?? toolName
            let displayURL = formatURLForDisplay(rawURL)
            let hostname = URL(string: rawURL)?.host
            return ActivitySummary(
                category: .web,
                activeTitle: "Fetching web page",
                completedTitle: "Fetched web page",
                summary: SecretRedactor.redact(displayURL, maxLength: 140),
                sourceDetail: "Web request",
                reportedHostname: hostname
            )
        }

        if isBrowserTool(lower) {
            let target = AdapterHelpers.stringValue(input, keys: ["url", "Url", "UrlOrAction", "selector", "action"])
            let summary = target.map { formatURLForDisplay($0) } ?? toolName
            let hostname = target.flatMap { URL(string: $0)?.host }
            return ActivitySummary(
                category: .browser,
                activeTitle: "Running browser action",
                completedTitle: "Browser action",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                argumentsSummary: toolName,
                sourceDetail: "Browser automation",
                reportedHostname: hostname
            )
        }

        if isSubagentTool(lower) {
            let role = AdapterHelpers.stringValue(input, keys: ["Role", "role", "subagent_type", "description", "TypeName", "name"]) ?? toolName
            return ActivitySummary(
                category: .subagent,
                activeTitle: "Running subagent",
                completedTitle: "Subagent task",
                summary: SecretRedactor.redact(role, maxLength: 140),
                sourceDetail: "Subagent delegation"
            )
        }

        // Fallback for unrecognized tools: capture original tool name + concise parameter
        let fallbackArg = AdapterHelpers.stringValue(input, keys: ["summary", "description", "name", "path", "command", "query", "url"])
        return ActivitySummary(
            category: .other,
            activeTitle: "Running \(toolName)",
            completedTitle: "Executed \(toolName)",
            summary: SecretRedactor.redact(fallbackArg ?? toolName, maxLength: 140),
            sourceDetail: "Harness tool"
        )
    }

    private static func buildShell(toolName: String, input: [String: Any], workingDirectory: String?) -> ActivitySummary {
        guard let rawCmd = AdapterHelpers.commandValue(input) else {
            return ActivitySummary(
                category: .shell,
                activeTitle: "Executing shell command",
                completedTitle: "Executed command",
                summary: toolName,
                sourceDetail: "Shell execution"
            )
        }
        let formatted = CommandFormatter.format(rawCmd, workingDirectory: workingDirectory)
        let displayCmd = formatted.displaySummary
        let cmdLower = displayCmd.lowercased()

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

        let description = AdapterHelpers.stringValue(input, keys: ["description"])
        let fullDetails: String?
        if formatted.rawRedactedCommand != displayCmd {
            fullDetails = formatted.rawRedactedCommand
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
            sourceDetail: detail,
            formattedCommand: formatted
        )
    }

    private static func buildMCP(toolName: String, input: [String: Any]) -> ActivitySummary {
        var display = toolName
        if toolName.lowercased().hasPrefix("mcp__") {
            let parts = toolName.dropFirst(5).components(separatedBy: "__")
            if parts.count >= 2 {
                display = "\(parts[0]).\(parts.dropFirst().joined(separator: "_"))"
            }
        } else if let server = AdapterHelpers.stringValue(input, keys: ["ServerName", "server", "mcp_server"]),
                  let tool = AdapterHelpers.stringValue(input, keys: ["ToolName", "tool"]) {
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

    private static func extractRawPath(from input: [String: Any]) -> String? {
        AdapterHelpers.stringValue(input, keys: [
            "file_path", "path", "Path", "TargetFile", "target_file", "Target",
            "AbsolutePath", "filePath", "FilePath", "SearchDirectory",
            "SearchPath", "DirectoryPath", "file", "filename", "uri", "URI"
        ])
    }

    private static func extractPath(from input: [String: Any], cwd: String?) -> String? {
        guard let raw = extractRawPath(from: input) else {
            return nil
        }
        return SecretRedactor.shortenPath(raw, workingDirectory: cwd)
    }

    static func makeFileRecord(
        rawPath: String,
        operation: FileOperationKind,
        workingDirectory: String?
    ) -> FileOperationRecord {
        let shortened = SecretRedactor.shortenPath(rawPath, workingDirectory: workingDirectory)
        let isOutside: Bool = {
            guard let cwd = workingDirectory, !cwd.isEmpty else { return false }
            let expandedRaw = (rawPath as NSString).expandingTildeInPath
            guard expandedRaw.hasPrefix("/") else { return false }
            let resolvedTarget = URL(fileURLWithPath: expandedRaw).standardizedFileURL.path
            let resolvedCwd = URL(fileURLWithPath: cwd).standardizedFileURL.path
            return resolvedTarget != resolvedCwd && !resolvedTarget.hasPrefix(resolvedCwd.hasSuffix("/") ? resolvedCwd : resolvedCwd + "/")
        }()
        return FileOperationRecord(
            path: SecretRedactor.redact(shortened, maxLength: 240),
            rawPath: SecretRedactor.redact(rawPath, maxLength: 240),
            operation: operation,
            isOutsideWorkspace: isOutside
        )
    }

    public static func parseApplyPatchOperations(from input: [String: Any], cwd: String?) -> [FileOperationRecord] {
        var results: [FileOperationRecord] = []
        var seen: Set<String> = []

        if let raw = extractRawPath(from: input) {
            let rec = makeFileRecord(rawPath: raw, operation: .edit, workingDirectory: cwd)
            seen.insert(rec.id)
            results.append(rec)
        }

        guard let patch = AdapterHelpers.stringValue(input, keys: ["patch", "input", "raw"]) else {
            return results
        }

        let mappings: [(String, FileOperationKind)] = [
            ("*** Add File: ", .create),
            ("*** Update File: ", .edit),
            ("*** Delete File: ", .delete),
            ("*** Move to: ", .rename),
            ("+++ b/", .edit),
            ("--- a/", .edit),
            ("+++ ", .edit),
            ("--- ", .edit)
        ]

        for line in patch.components(separatedBy: .newlines) {
            let trimmedLine = line.trimmingCharacters(in: .whitespaces)
            for (prefix, op) in mappings {
                if trimmedLine.hasPrefix(prefix) {
                    let raw = String(trimmedLine.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
                    if !raw.isEmpty && raw != "/dev/null" {
                        let rec = makeFileRecord(rawPath: raw, operation: op, workingDirectory: cwd)
                        if !seen.contains(rec.id) {
                            seen.insert(rec.id)
                            results.append(rec)
                        }
                    }
                    break
                }
            }
        }
        return results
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
}
