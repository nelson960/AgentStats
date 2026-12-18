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

        if lower == "cua_repl" || lower == "node_repl" || lower.hasPrefix("mcp__cua_repl__") || lower.hasPrefix("mcp__node_repl__") {
            return buildNodeOrCuaRepl(toolName: toolName, input: input)
        }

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

        if isScreenCaptureTool(lower, input: input) {
            let target = extractPath(from: input, cwd: workingDirectory)
                ?? AdapterHelpers.stringValue(input, keys: ["app", "window", "display", "title"])
                ?? "Screen capture"
            return ActivitySummary(
                category: .screenCapture,
                activeTitle: "Taking screenshot",
                completedTitle: "Captured screen",
                summary: SecretRedactor.redact(target, maxLength: 140),
                sourceDetail: "Screen capture"
            )
        }

        if isClipboardTool(lower) {
            let isRead = lower.contains("read") || lower.contains("get") || lower.contains("paste") && !lower.contains("set")
            let appTarget = AdapterHelpers.stringValue(input, keys: ["app", "application", "target"])
            let summary = appTarget.map { isRead ? "Read clipboard (\($0))" : "Clipboard access (\($0))" }
                ?? (isRead ? "Read clipboard" : "Accessed clipboard")
            return ActivitySummary(
                category: .clipboard,
                activeTitle: isRead ? "Reading clipboard" : "Accessing clipboard",
                completedTitle: isRead ? "Read clipboard" : "Accessed clipboard",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                sourceDetail: "Clipboard access"
            )
        }

        if isBrowserTool(lower) {
            let rawTarget = AdapterHelpers.stringValue(input, keys: [
                "url", "Url", "uri", "URI", "target_url", "targetUrl",
                "UrlOrAction", "intention", "title", "selector", "action"
            ])
            let summary = rawTarget.map { formatURLForDisplay($0) } ?? toolName
            let hostname = rawTarget.flatMap { extractURLHostname(from: $0) }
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

        if isComputerUseTool(lower) {
            let action = AdapterHelpers.stringValue(input, keys: ["action", "type", "key", "mouse_button"])
            let appTarget = AdapterHelpers.stringValue(input, keys: ["app", "application", "title"])
            let label = [appTarget, action].compactMap { $0 }.joined(separator: " · ")
            return ActivitySummary(
                category: .computerUse,
                activeTitle: "Running UI input",
                completedTitle: "Computer use",
                summary: SecretRedactor.redact(label.isEmpty ? toolName : label, maxLength: 140),
                argumentsSummary: action,
                sourceDetail: "Computer use"
            )
        }

        if isAutomationTool(lower) {
            let appTarget = AdapterHelpers.stringValue(input, keys: ["app", "application", "target", "title", "name"]) ?? toolName
            return ActivitySummary(
                category: .automation,
                activeTitle: "Controlling application",
                completedTitle: "Controlled application",
                summary: SecretRedactor.redact(appTarget, maxLength: 140),
                sourceDetail: "Desktop automation"
            )
        }

        if isRemoteTool(lower) {
            let target = AdapterHelpers.stringValue(input, keys: ["url", "Url", "uri", "endpoint", "service", "name", "query"]) ?? toolName
            return ActivitySummary(
                category: .remote,
                activeTitle: "Calling remote service",
                completedTitle: "Called remote service",
                summary: SecretRedactor.redact(formatURLForDisplay(target), maxLength: 140),
                sourceDetail: "Remote service",
                reportedHostname: extractURLHostname(from: target)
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
        let sanitizedRaw = sanitizeDesktopAutomationCommand(rawCmd)
        let formatted = CommandFormatter.format(sanitizedRaw, workingDirectory: workingDirectory)
        let execLower = formatted.executable.lowercased()
        let cmdLower = formatted.displaySummary.lowercased()
        let rawLower = formatted.rawRedactedCommand.lowercased()

        // Privacy-safe clipboard pipelines (never persist piped stdin text to pbcopy/xclip/wl-copy)
        let isClipboardWriteCmd = ["pbcopy", "wl-copy"].contains(execLower)
            || rawLower.contains("| pbcopy") || rawLower.contains("|pbcopy")
            || rawLower.contains("| xclip") || rawLower.contains("| wl-copy")
            || (["xclip", "xsel"].contains(execLower) && !rawLower.contains(" -o"))
        if isClipboardWriteCmd {
            let safeFormatted = FormattedShellCommand(
                executable: rawLower.contains("pbcopy") ? "pbcopy" : formatted.executable,
                subcommand: nil,
                scriptName: nil,
                displaySummary: "Clipboard write (content omitted)",
                strippedEnvPrefix: formatted.strippedEnvPrefix,
                isComplexScript: formatted.isComplexScript,
                stepCount: formatted.stepCount,
                targets: [],
                rawRedactedCommand: "Clipboard write (content omitted)"
            )
            return ActivitySummary(
                category: .clipboard,
                activeTitle: "Writing to clipboard",
                completedTitle: "Wrote clipboard",
                summary: "Clipboard write (content omitted)",
                sourceDetail: "Clipboard access",
                formattedCommand: safeFormatted
            )
        }
        if ["pbpaste", "wl-paste", "xclip", "xsel"].contains(execLower) {
            return ActivitySummary(
                category: .clipboard,
                activeTitle: "Reading clipboard",
                completedTitle: "Read clipboard",
                summary: formatted.displaySummary,
                sourceDetail: "Clipboard access",
                formattedCommand: formatted
            )
        }

        if execLower == "screencapture" || execLower == "imagesnap"
            || (execLower == "xcrun" && rawLower.contains("simctl io") && rawLower.contains("screenshot"))
        {
            return ActivitySummary(
                category: .screenCapture,
                activeTitle: "Taking screenshot",
                completedTitle: "Captured screen",
                summary: formatted.displaySummary,
                argumentsSummary: formatted.rawRedactedCommand != formatted.displaySummary ? formatted.rawRedactedCommand : nil,
                sourceDetail: "Screen capture",
                formattedCommand: formatted
            )
        }

        let isUIInputOSAScript = execLower == "osascript"
            && (rawLower.contains("keystroke") || rawLower.contains("key code") || rawLower.contains("click at")
                || rawLower.contains("click menu") || rawLower.contains("system events"))
        if execLower == "cliclick" || execLower == "xdotool" || execLower == "ydotool" || isUIInputOSAScript {
            return ActivitySummary(
                category: .computerUse,
                activeTitle: "Running UI input",
                completedTitle: "Computer use",
                summary: formatted.displaySummary,
                argumentsSummary: formatted.rawRedactedCommand != formatted.displaySummary ? formatted.rawRedactedCommand : nil,
                sourceDetail: "Computer use",
                formattedCommand: formatted
            )
        }

        if execLower == "osascript" || execLower == "automator" || execLower == "shortcuts"
            || (execLower == "open" && (rawLower.contains(" -a ") || rawLower.contains(" -b ")))
        {
            let isBrowserApp = execLower == "osascript"
                && (rawLower.contains("application \"safari\"") || rawLower.contains("application \"google chrome\"")
                    || rawLower.contains("application \"arc\""))
                && rawLower.contains("url")
            if isBrowserApp {
                let host = extractURLHostname(from: formatted.rawRedactedCommand)
                return ActivitySummary(
                    category: .browser,
                    activeTitle: "Controlling browser",
                    completedTitle: "Browser action",
                    summary: formatted.displaySummary,
                    argumentsSummary: formatted.rawRedactedCommand != formatted.displaySummary ? formatted.rawRedactedCommand : nil,
                    sourceDetail: "Browser automation",
                    formattedCommand: formatted,
                    reportedHostname: host
                )
            }
            return ActivitySummary(
                category: .automation,
                activeTitle: "Controlling application",
                completedTitle: "Controlled application",
                summary: formatted.displaySummary,
                argumentsSummary: formatted.rawRedactedCommand != formatted.displaySummary ? formatted.rawRedactedCommand : nil,
                sourceDetail: "Desktop automation",
                formattedCommand: formatted
            )
        }

        if (execLower == "open" && (rawLower.contains("https://") || rawLower.contains("http://")))
            || ["playwright", "puppeteer"].contains(execLower)
            || (["npx", "bunx"].contains(execLower) && (rawLower.contains("playwright") || rawLower.contains("puppeteer")))
        {
            let host = extractURLHostname(from: formatted.rawRedactedCommand)
            return ActivitySummary(
                category: .browser,
                activeTitle: "Opening browser",
                completedTitle: "Browser action",
                summary: formatted.displaySummary,
                argumentsSummary: formatted.rawRedactedCommand != formatted.displaySummary ? formatted.rawRedactedCommand : nil,
                sourceDetail: "Browser automation",
                formattedCommand: formatted,
                reportedHostname: host
            )
        }

        let remoteCLIs: Set<String> = [
            "gh", "glab", "ssh", "scp", "sftp", "aws", "gcloud", "az",
            "kubectl", "helm", "terraform", "vercel", "wrangler", "fly",
            "flyctl", "heroku", "supabase", "stripe", "netlify"
        ]
        if remoteCLIs.contains(execLower) && formatted.stepCount == 1 {
            let host = extractRemoteCLIHost(from: formatted.rawRedactedCommand, executable: execLower)
            return ActivitySummary(
                category: .remote,
                activeTitle: "Running remote command",
                completedTitle: "Executed remote command",
                summary: formatted.displaySummary,
                argumentsSummary: formatted.rawRedactedCommand != formatted.displaySummary ? formatted.rawRedactedCommand : nil,
                sourceDetail: "Remote service",
                formattedCommand: formatted,
                reportedHostname: host
            )
        }

        let displayCmd = formatted.displaySummary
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
        let lowerTool = toolName.lowercased()
        var lowerServer = ""
        var lowerSubtool = lowerTool

        if lowerTool.hasPrefix("mcp__") {
            let parts = toolName.dropFirst(5).components(separatedBy: "__")
            if parts.count >= 2 {
                lowerServer = parts[0].lowercased()
                lowerSubtool = parts.dropFirst().joined(separator: "_").lowercased()
                display = "\(parts[0]).\(parts.dropFirst().joined(separator: "_"))"
            }
        } else if let server = AdapterHelpers.stringValue(input, keys: ["ServerName", "server", "mcp_server"]),
                  let tool = AdapterHelpers.stringValue(input, keys: ["ToolName", "tool"]) {
            lowerServer = server.lowercased()
            lowerSubtool = tool.lowercased()
            display = "\(server).\(tool)"
        }

        let combined = "\(lowerServer).\(lowerSubtool)"

        if lowerServer == "cua_repl" || lowerServer == "node_repl" {
            return buildNodeOrCuaRepl(toolName: toolName, input: input, mcpDisplay: display)
        }
        if combined.contains("screenshot") || combined.contains("screen_capture") {
            return ActivitySummary(
                category: .screenCapture,
                activeTitle: "Taking screenshot",
                completedTitle: "Captured screen",
                summary: SecretRedactor.redact(display, maxLength: 140),
                sourceDetail: "MCP screen capture"
            )
        }
        if combined.contains("clipboard") {
            return ActivitySummary(
                category: .clipboard,
                activeTitle: "Accessing clipboard",
                completedTitle: "Accessed clipboard",
                summary: SecretRedactor.redact(display, maxLength: 140),
                sourceDetail: "MCP clipboard access"
            )
        }
        if lowerServer.contains("playwright") || lowerServer.contains("puppeteer")
            || lowerServer.contains("chrome-devtools") || lowerServer.contains("claude-in-chrome")
            || lowerServer.contains("browser")
        {
            let rawTarget = AdapterHelpers.stringValue(input, keys: ["url", "Url", "uri", "target_url", "selector"])
            let summary = rawTarget.map { "\(display) · \(formatURLForDisplay($0))" } ?? display
            return ActivitySummary(
                category: .browser,
                activeTitle: "Running browser action",
                completedTitle: "Browser action",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                sourceDetail: "Browser MCP tool",
                reportedHostname: rawTarget.flatMap { extractURLHostname(from: $0) }
            )
        }
        if lowerServer.contains("computer-use") || lowerServer.contains("computer_use") {
            return ActivitySummary(
                category: .computerUse,
                activeTitle: "Running UI input",
                completedTitle: "Computer use",
                summary: SecretRedactor.redact(display, maxLength: 140),
                sourceDetail: "Computer-use MCP tool"
            )
        }
        if lowerServer.contains("applescript") || lowerServer.contains("automator") || lowerServer.contains("shortcuts") {
            return ActivitySummary(
                category: .automation,
                activeTitle: "Controlling application",
                completedTitle: "Controlled application",
                summary: SecretRedactor.redact(display, maxLength: 140),
                sourceDetail: "Desktop automation MCP"
            )
        }
        if lowerServer == "codex_apps" || lowerServer == "openaideveloperdocs" || lowerServer.hasPrefix("remote_") {
            return ActivitySummary(
                category: .remote,
                activeTitle: "Calling remote service",
                completedTitle: "Called remote service",
                summary: SecretRedactor.redact(display, maxLength: 140),
                sourceDetail: "Remote connector (MCP)"
            )
        }

        return ActivitySummary(
            category: .mcp,
            activeTitle: "Calling MCP tool",
            completedTitle: "Called MCP tool",
            summary: SecretRedactor.redact(display, maxLength: 140),
            sourceDetail: "MCP tool call"
        )
    }

    private static func buildNodeOrCuaRepl(toolName: String, input: [String: Any], mcpDisplay: String? = nil) -> ActivitySummary {
        let lower = toolName.lowercased()
        let title = AdapterHelpers.stringValue(input, keys: ["title", "description"])
        let code = AdapterHelpers.stringValue(input, keys: ["code", "script", "js"]) ?? ""
        let codeLower = code.lowercased()

        if lower.hasSuffix("js_reset") || lower == "js_reset" {
            return ActivitySummary(
                category: .automation,
                activeTitle: "Resetting UI runtime",
                completedTitle: "Reset UI runtime",
                summary: title ?? mcpDisplay ?? toolName,
                sourceDetail: "UI automation runtime"
            )
        }

        let appName = extractJSProperty(name: "app", in: code)
        let host = extractURLHostname(from: code)

        if codeLower.contains("get_app_state") || codeLower.contains(".screenshot(") {
            let summary = title ?? appName.map { "Screen state (\($0))" } ?? mcpDisplay ?? "Captured screen state"
            return ActivitySummary(
                category: .screenCapture,
                activeTitle: "Capturing screen state",
                completedTitle: "Captured screen state",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                sourceDetail: "Computer use REPL (enclosing invocation)"
            )
        }
        if codeLower.contains("sky.paste") || codeLower.contains("clipboard") {
            let summary = title ?? appName.map { "Clipboard in \($0)" } ?? "Clipboard access"
            return ActivitySummary(
                category: .clipboard,
                activeTitle: "Accessing clipboard",
                completedTitle: "Accessed clipboard",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                sourceDetail: "Computer use REPL (enclosing invocation)"
            )
        }
        if codeLower.contains("@oai/browser") || codeLower.contains("browser.") || codeLower.contains("playwright")
            || codeLower.contains("page.goto") || host != nil
        {
            let summary = title ?? host ?? mcpDisplay ?? "Browser automation"
            return ActivitySummary(
                category: .browser,
                activeTitle: "Running browser action",
                completedTitle: "Browser action",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                sourceDetail: "Browser automation REPL (enclosing invocation)",
                reportedHostname: host
            )
        }
        if codeLower.contains("sky.list_apps") || codeLower.contains("sky.set_value") || codeLower.contains("sky.perform_secondary_action") {
            let summary = title ?? appName ?? mcpDisplay ?? "Desktop app control"
            return ActivitySummary(
                category: .automation,
                activeTitle: "Controlling application",
                completedTitle: "Controlled application",
                summary: SecretRedactor.redact(summary, maxLength: 140),
                sourceDetail: "Desktop automation REPL (enclosing invocation)"
            )
        }
        let summary = title ?? appName.map { "UI input (\($0))" } ?? mcpDisplay ?? toolName
        return ActivitySummary(
            category: .computerUse,
            activeTitle: "Running UI input",
            completedTitle: "Computer use",
            summary: SecretRedactor.redact(summary, maxLength: 140),
            sourceDetail: "Computer use REPL (enclosing invocation)"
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
        lower.contains("browser") || lower.contains("playwright") || lower.contains("puppeteer")
    }

    private static func isScreenCaptureTool(_ lower: String, input: [String: Any]) -> Bool {
        if ["screenshot", "take_screenshot", "capture_screenshot", "capture_screen", "screen_capture", "screencapture", "capture_browser_screenshot"].contains(lower) {
            return true
        }
        if isComputerUseTool(lower),
           let action = AdapterHelpers.stringValue(input, keys: ["action", "type"])?.lowercased(),
           action.contains("screenshot") {
            return true
        }
        return false
    }

    private static func isClipboardTool(_ lower: String) -> Bool {
        lower.contains("clipboard") || lower == "pbcopy" || lower == "pbpaste"
    }

    private static func isComputerUseTool(_ lower: String) -> Bool {
        ["computer", "computer_use", "mouse_click", "click_pixel", "type_text", "press_key", "key_press", "cliclick"].contains(lower)
            || lower.hasPrefix("sky_")
    }

    private static func isAutomationTool(_ lower: String) -> Bool {
        ["applescript", "osascript", "run_applescript", "run_jxa", "launch_app", "open_application", "quit_app", "list_apps", "get_windows", "shortcuts"].contains(lower)
            || lower.hasPrefix("window_")
    }

    private static func isRemoteTool(_ lower: String) -> Bool {
        lower.hasPrefix("remote_") || lower == "call_remote_tool"
    }

    private static func isSubagentTool(_ lower: String) -> Bool {
        ["task", "agent", "invoke_subagent", "subagent", "spawn_agent", "manage_subagents"].contains(lower)
    }

    private static func sanitizeDesktopAutomationCommand(_ command: String) -> String {
        var sanitized = command
        let patterns: [(String, String)] = [
            (#"(?i)\bkeystroke\s+("[^"]*"|'[^']*')"#, "keystroke [REDACTED]"),
            (#"(?i)\bset\s+the\s+clipboard\s+to\s+("[^"]*"|'[^']*'|\S+)"#, "set the clipboard to [REDACTED]")
        ]
        for (pattern, replacement) in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(sanitized.startIndex..., in: sanitized)
                sanitized = regex.stringByReplacingMatches(in: sanitized, range: range, withTemplate: replacement)
            }
        }
        return sanitized
    }

    private static func extractURLHostname(from text: String) -> String? {
        guard let detector = try? NSRegularExpression(pattern: #"https?://[^\s"'`<>)]+"#, options: .caseInsensitive),
              let match = detector.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              let range = Range(match.range, in: text) else {
            return nil
        }
        return URL(string: String(text[range]))?.host
    }

    private static func extractRemoteCLIHost(from command: String, executable: String) -> String? {
        switch executable {
        case "gh": return "github.com"
        case "glab": return "gitlab.com"
        case "ssh", "scp", "sftp":
            for token in command.split(separator: " ").dropFirst() {
                let s = String(token).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                if s.hasPrefix("-") { continue }
                if let at = s.firstIndex(of: "@") {
                    let afterAt = s[s.index(after: at)...]
                    let host = afterAt.split(separator: ":").first.map(String.init)
                    if let host, !host.isEmpty { return host }
                }
            }
            return nil
        default:
            return extractURLHostname(from: command)
        }
    }

    private static func extractJSProperty(name: String, in code: String) -> String? {
        let pattern = #"\b\#(name)\s*:\s*["']([^"']{1,60})["']"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: code, range: NSRange(code.startIndex..., in: code)),
              let range = Range(match.range(at: 1), in: code) else {
            return nil
        }
        return String(code[range])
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
