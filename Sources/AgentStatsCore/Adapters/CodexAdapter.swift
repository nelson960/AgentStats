import Foundation

public struct CodexAdapter: AgentAdapter {
    public let agent: AgentKind = .codex

    public init() {}

    public func normalizeHookPayload(
        _ json: [String: Any],
        hookEventHint: String?,
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        let hookEvent = hookEventHint ?? AdapterHelpers.stringValue(json, keys: ["hook_event_name", "hookEventName", "event"])
            ?? ""
        let sessionID = AdapterHelpers.stringValue(json, keys: ["session_id", "sessionId", "thread_id"]) ?? "codex-default"
        let cwd = AdapterHelpers.stringValue(json, keys: ["cwd", "working_directory"])
        let callID = AdapterHelpers.stringValue(json, keys: ["tool_use_id", "call_id", "tool_call_id"])
        let pid = AdapterHelpers.intValue(json, keys: ["pid"]).flatMap { Int32(exactly: $0) }

        let phase = mapPhase(hookEvent)
        guard phase != .unknown else { return nil }

        if phase == .sessionStart || phase == .sessionEnd || phase == .stop {
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .codex,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Session lifecycle",
                processID: pid
            )
        }

        let toolName = AdapterHelpers.stringValue(json, keys: ["tool_name", "toolName", "tool"]) ?? "UnknownTool"
        let input = AdapterHelpers.hookToolInput(json, agent: agent, toolName: toolName)
        let summaryInfo = ActivitySummaryBuilder.build(
            toolName: toolName,
            input: input,
            workingDirectory: cwd
        )

        let exitCode = AdapterHelpers.extractExitCode(from: json)
        let errorMsg = AdapterHelpers.extractErrorMessage(from: json)
        let isInterrupt = AdapterHelpers.boolValue(json, keys: ["is_interrupt", "cancelled"])

        let finalPhase: HookPhase
        if phase == .toolComplete && ((exitCode ?? 0) != 0 || errorMsg != nil) {
            finalPhase = .toolFail
        } else {
            finalPhase = phase
        }

        return HookEnvelope(
            receivedAt: receivedAt,
            agent: .codex,
            hookEvent: hookEvent,
            phase: finalPhase,
            sessionID: sessionID,
            toolCallID: callID,
            toolName: toolName,
            category: summaryInfo.category,
            activeTitle: summaryInfo.activeTitle,
            completedTitle: summaryInfo.completedTitle,
            summary: summaryInfo.summary,
            argumentsSummary: summaryInfo.argumentsSummary,
            workingDirectory: cwd,
            exitCode: exitCode,
            errorMessage: errorMsg,
            isInterrupt: isInterrupt,
            source: .harnessHook,
            sourceDetail: summaryInfo.sourceDetail,
            processID: pid,
            fileOperations: summaryInfo.fileOperations.isEmpty ? nil : summaryInfo.fileOperations,
            formattedCommand: summaryInfo.formattedCommand,
            reportedHostname: summaryInfo.reportedHostname
        )
    }

    public struct SessionLogContext: Sendable {
        public var sessionID: String
        public var cwd: String?
        var modelProvider: String?
        var isAuxiliary = false
        var turnID: String?
        var turnModel: ReportedModel?
        var codeModeWrappers: Set<String> = []
        public var lastToolsByCallID: [String: String] = [:]
        public var lastSummaryByCallID: [String: ActivitySummary] = [:]

        public init(sessionID: String, cwd: String? = nil) {
            self.sessionID = sessionID
            self.cwd = cwd
        }
    }

    public enum SessionLogParseOutcome: Sendable {
        case envelope(HookEnvelope)
        case metadataUpdated
        case ignored
        case parseError
    }

    /// Convenience wrapper for single-line callers and unit tests.
    public func parseSessionLogLine(
        _ line: String,
        sessionIDHint: String,
        cwdHint: String? = nil
    ) -> HookEnvelope? {
        var context = SessionLogContext(sessionID: sessionIDHint, cwd: cwdHint)
        if case .envelope(let env) = parseSessionLogLineWithOutcome(line, context: &context) {
            return env
        }
        return nil
    }

    /// Parses a single JSONL line from `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`
    /// across Codex CLI and Codex Desktop schemas, maintaining per-file session metadata.
    public func parseSessionLogLineWithOutcome(
        _ line: String,
        context: inout SessionLogContext,
        codeModeOperationsSince: Date? = nil
    ) -> SessionLogParseOutcome {
        guard let data = line.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return .parseError
        }

        let timestamp = AdapterHelpers.parseISO8601(AdapterHelpers.stringValue(json, keys: ["timestamp", "created_at"])) ?? Date()
        let entryType = (AdapterHelpers.stringValue(json, keys: ["type"]) ?? "").lowercased()
        let sessionID = AdapterHelpers.stringValue(json, keys: ["session_id", "thread_id"]) ?? context.sessionID
        let cwd = AdapterHelpers.stringValue(json, keys: ["cwd"]) ?? context.cwd

        if entryType == "session_meta" {
            let payload = AdapterHelpers.dictValue(json, keys: ["payload"])
            context.modelProvider = AdapterHelpers.stringValue(payload, keys: ["model_provider"])
            context.isAuxiliary = AdapterHelpers.dictValue(payload, keys: ["source"])["subagent"] != nil
            if let metaID = AdapterHelpers.stringValue(payload, keys: ["id", "session_id", "thread_id"]) {
                context.sessionID = metaID
            }
            if let metaCWD = AdapterHelpers.stringValue(payload, keys: ["cwd"]) {
                context.cwd = metaCWD
            }
            return .envelope(
                HookEnvelope(
                    receivedAt: timestamp,
                    agent: .codex,
                    hookEvent: "session_meta",
                    phase: .sessionStart,
                    sessionID: context.sessionID,
                    workingDirectory: context.cwd,
                    source: .sessionLog,
                    sourceDetail: "Session metadata"
                )
            )
        }

        if entryType == "turn_context" {
            let payload = AdapterHelpers.dictValue(json, keys: ["payload"])
            if let nextCWD = AdapterHelpers.stringValue(payload, keys: ["cwd"]) {
                context.cwd = nextCWD
            }
            context.turnID = AdapterHelpers.stringValue(payload, keys: ["turn_id"])
            context.turnModel = ReportedModel(
                AdapterHelpers.stringValue(payload, keys: ["model"]),
                provider: AdapterHelpers.stringValue(payload, keys: ["model_provider"]) ?? context.modelProvider,
                effort: AdapterHelpers.stringValue(payload, keys: ["effort", "reasoning_effort"]),
                isAuxiliary: context.isAuxiliary
            )
            guard let model = context.turnModel else { return .metadataUpdated }
            return .envelope(HookEnvelope(
                receivedAt: timestamp, agent: .codex, hookEvent: entryType, phase: .modelUpdate,
                sessionID: sessionID, model: model, turnID: context.turnID,
                workingDirectory: context.cwd, source: .sessionLog
            ))
        }

        if entryType == "event_msg" {
            let payload = AdapterHelpers.dictValue(json, keys: ["payload"])
            let msgType = (AdapterHelpers.stringValue(payload, keys: ["type"]) ?? "").lowercased()
            switch msgType {
            case "item_completed":
                let item = AdapterHelpers.dictValue(payload, keys: ["item"])
                guard let callID = AdapterHelpers.stringValue(item, keys: ["id"]), !callID.isEmpty else { return .ignored }
                let turnID = AdapterHelpers.stringValue(payload, keys: ["turn_id"])
                let codeModeOperation = callID.hasPrefix("exec-") && turnID != nil &&
                    (codeModeOperationsSince.map { timestamp >= $0 } ?? true)
                if AdapterHelpers.stringValue(item, keys: ["type"])?.lowercased() != "filechange" {
                    guard codeModeOperation, let event = reportedCodeModeOperation(
                        item, callID: callID, turnID: turnID, sessionID: sessionID, cwd: cwd, timestamp: timestamp
                    ) else { return .ignored }
                    return .envelope(event)
                }
                guard AdapterHelpers.stringValue(item, keys: ["status"])?.lowercased() == "completed",
                      let changes = item["changes"] as? [String: Any] else { return .ignored }

                var files: [FileOperationRecord] = []
                for path in changes.keys.sorted().prefix(256) where !path.isEmpty {
                    guard let change = changes[path] as? [String: Any] else { continue }
                    let movePath = AdapterHelpers.stringValue(change, keys: ["move_path", "movePath"])
                    let operation: FileOperationKind
                    switch AdapterHelpers.stringValue(change, keys: ["type"])?.lowercased() {
                    case "add": operation = .create
                    case "delete": operation = .delete
                    case "update": operation = movePath == nil ? .edit : .rename
                    default: continue
                    }
                    files.append(ActivitySummaryBuilder.makeFileRecord(rawPath: path, operation: operation, workingDirectory: cwd))
                    if operation == .rename, let movePath, movePath != path {
                        files.append(ActivitySummaryBuilder.makeFileRecord(rawPath: movePath, operation: .rename, workingDirectory: cwd))
                    }
                }
                guard !files.isEmpty else { return .ignored }
                let summary = files.count == 1 ? files[0].path : "\(files.count) affected paths"
                return .envelope(HookEnvelope(
                    receivedAt: timestamp, agent: .codex, hookEvent: msgType,
                    phase: codeModeOperation ? .toolComplete : .toolFileDetails,
                    sessionID: sessionID, toolCallID: callID, toolName: "apply_patch", category: .file,
                    completedTitle: "Modified files", summary: summary,
                    model: codeModeOperation && turnID == context.turnID ? context.turnModel : nil, turnID: turnID,
                    workingDirectory: cwd, source: .sessionLog,
                    sourceDetail: "Codex file change", fileOperations: files
                ))
            case "task_started", "turn_started":
                let turnID = AdapterHelpers.stringValue(payload, keys: ["turn_id"])
                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: msgType,
                        phase: .invocationStart,
                        sessionID: sessionID,
                        toolName: "model_invocation",
                        category: .other,
                        activeTitle: "Generating response",
                        completedTitle: "Agent interaction",
                        summary: "Chat turn",
                        model: turnID != nil && turnID == context.turnID ? context.turnModel : nil,
                        turnID: turnID,
                        workingDirectory: cwd,
                        source: .sessionLog,
                        sourceDetail: "Model turn (metadata only)"
                    )
                )
            case "task_complete", "turn_complete":
                let turnID = AdapterHelpers.stringValue(payload, keys: ["turn_id"])
                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: msgType,
                        phase: .invocationEnd,
                        sessionID: sessionID,
                        toolName: "model_invocation",
                        category: .other,
                        activeTitle: "Generating response",
                        completedTitle: "Agent interaction",
                        summary: "Chat turn",
                        turnID: turnID,
                        workingDirectory: cwd,
                        source: .sessionLog,
                        sourceDetail: "Model turn (metadata only)"
                    )
                )
            case "turn_aborted":
                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: msgType,
                        phase: .stop,
                        sessionID: sessionID,
                        workingDirectory: cwd,
                        isInterrupt: true,
                        source: .sessionLog,
                        sourceDetail: "Turn interrupted"
                    )
                )
            default:
                return .ignored
            }
        }

        // Format 1: response_item wrapping web_search_call, function_call, custom_tool_call, local_shell_call
        if entryType == "response_item" {
            let payload = AdapterHelpers.dictValue(json, keys: ["payload"])
            let payloadType = (AdapterHelpers.stringValue(payload, keys: ["type"]) ?? "").lowercased()

            if payloadType == "web_search_call" || payloadType == "web_search" {
                let action = AdapterHelpers.dictValue(payload, keys: ["action"])
                let query = AdapterHelpers.stringValue(action, keys: ["query", "q"])
                    ?? AdapterHelpers.stringValue(payload, keys: ["query"])
                    ?? "Hosted web search"
                let callID = AdapterHelpers.stringValue(payload, keys: ["id", "call_id"])
                let statusStr = (AdapterHelpers.stringValue(payload, keys: ["status"]) ?? "completed").lowercased()
                let phase: HookPhase = statusStr == "in_progress" ? .toolStart : .toolComplete

                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: "web_search_call",
                        phase: phase,
                        sessionID: sessionID,
                        toolCallID: callID,
                        toolName: "web_search",
                        category: .web,
                        activeTitle: "Searching the web",
                        completedTitle: "Searched the web",
                        summary: SecretRedactor.redact(query, maxLength: 140),
                        workingDirectory: cwd,
                        source: .sessionLog,
                        sourceDetail: "Hosted web search"
                    )
                )
            }

            if payloadType == "function_call" || payloadType == "custom_tool_call" {
                let toolName = AdapterHelpers.stringValue(payload, keys: ["name", "tool_name"]) ?? "UnknownTool"
                let callID = AdapterHelpers.stringValue(payload, keys: ["call_id", "id"])
                let metadata = AdapterHelpers.dictValue(payload, keys: ["internal_chat_message_metadata_passthrough"])
                // Code Mode reports its child tools separately, so counting this wrapper would count them twice.
                if payloadType == "custom_tool_call", toolName == "exec", let callID,
                   AdapterHelpers.stringValue(payload, keys: ["id"])?.hasPrefix("ctc_") == true,
                   AdapterHelpers.stringValue(metadata, keys: ["turn_id"]) != nil {
                    if context.codeModeWrappers.count >= 512, let oldest = context.codeModeWrappers.first {
                        context.codeModeWrappers.remove(oldest)
                    }
                    context.codeModeWrappers.insert(callID)
                    return .ignored
                }
                let argsDict = Self.decodeCodexArgs(from: payload, keys: ["arguments", "input"], toolName: toolName)
                let summaryInfo = ActivitySummaryBuilder.build(toolName: toolName, input: argsDict, workingDirectory: cwd)
                if let callID {
                    if context.lastToolsByCallID.count >= 512, let oldest = context.lastToolsByCallID.keys.first {
                        context.lastToolsByCallID.removeValue(forKey: oldest)
                        context.lastSummaryByCallID.removeValue(forKey: oldest)
                    }
                    context.lastToolsByCallID[callID] = toolName
                    context.lastSummaryByCallID[callID] = summaryInfo
                }

                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: payloadType,
                        phase: .toolStart,
                        sessionID: sessionID,
                        toolCallID: callID,
                        toolName: toolName,
                        category: summaryInfo.category,
                        activeTitle: summaryInfo.activeTitle,
                        completedTitle: summaryInfo.completedTitle,
                        summary: summaryInfo.summary,
                        argumentsSummary: summaryInfo.argumentsSummary,
                        workingDirectory: cwd,
                        source: .sessionLog,
                        sourceDetail: summaryInfo.sourceDetail,
                        fileOperations: summaryInfo.fileOperations.isEmpty ? nil : summaryInfo.fileOperations,
                        formattedCommand: summaryInfo.formattedCommand,
                        reportedHostname: summaryInfo.reportedHostname
                    )
                )
            }

            if payloadType == "function_call_output" || payloadType == "custom_tool_call_output" {
                let callID = AdapterHelpers.stringValue(payload, keys: ["call_id", "id"])
                if let callID, context.codeModeWrappers.remove(callID) != nil { return .ignored }
                let toolName = callID.flatMap { context.lastToolsByCallID.removeValue(forKey: $0) } ?? "tool"
                let exitCode = extractExitCodeFromOutput(payload["output"])
                let failed = (exitCode ?? 0) != 0
                let summaryInfo = callID.flatMap { context.lastSummaryByCallID.removeValue(forKey: $0) }
                    ?? ActivitySummaryBuilder.build(toolName: toolName, input: [:], workingDirectory: cwd)

                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: payloadType,
                        phase: failed ? .toolFail : .toolComplete,
                        sessionID: sessionID,
                        toolCallID: callID,
                        toolName: toolName,
                        category: summaryInfo.category,
                        activeTitle: summaryInfo.activeTitle,
                        completedTitle: summaryInfo.completedTitle,
                        summary: summaryInfo.summary,
                        argumentsSummary: summaryInfo.argumentsSummary,
                        workingDirectory: cwd,
                        exitCode: exitCode,
                        errorMessage: failed ? "Exited with code \(exitCode ?? 1)" : nil,
                        source: .sessionLog,
                        sourceDetail: summaryInfo.sourceDetail,
                        fileOperations: summaryInfo.fileOperations.isEmpty ? nil : summaryInfo.fileOperations,
                        formattedCommand: summaryInfo.formattedCommand,
                        reportedHostname: summaryInfo.reportedHostname
                    )
                )
            }

            if payloadType == "local_shell_call" {
                let action = AdapterHelpers.dictValue(payload, keys: ["action"])
                let cmdString: String
                if let arr = action["command"] as? [String] {
                    cmdString = arr.joined(separator: " ")
                } else {
                    cmdString = AdapterHelpers.stringValue(action, keys: ["command"]) ?? "shell"
                }
                let callID = AdapterHelpers.stringValue(payload, keys: ["call_id", "id"])
                let statusStr = (AdapterHelpers.stringValue(payload, keys: ["status"]) ?? "completed").lowercased()
                let phase: HookPhase = statusStr == "in_progress" ? .toolStart : .toolComplete
                let summaryInfo = ActivitySummaryBuilder.build(
                    toolName: "shell",
                    input: ["command": cmdString],
                    workingDirectory: cwd
                )
                return .envelope(
                    HookEnvelope(
                        receivedAt: timestamp,
                        agent: .codex,
                        hookEvent: payloadType,
                        phase: phase,
                        sessionID: sessionID,
                        toolCallID: callID,
                        toolName: "shell",
                        category: .shell,
                        activeTitle: summaryInfo.activeTitle,
                        completedTitle: summaryInfo.completedTitle,
                        summary: summaryInfo.summary,
                        argumentsSummary: summaryInfo.argumentsSummary,
                        workingDirectory: cwd,
                        source: .sessionLog,
                        sourceDetail: summaryInfo.sourceDetail,
                        fileOperations: summaryInfo.fileOperations.isEmpty ? nil : summaryInfo.fileOperations,
                        formattedCommand: summaryInfo.formattedCommand,
                        reportedHostname: summaryInfo.reportedHostname
                    )
                )
            }

            return .ignored
        }

        // Format 2: direct codex.tool_call / codex.tool_result / web_search_call
        if entryType == "web_search_call" || entryType == "web_search" {
            let query = AdapterHelpers.stringValue(json, keys: ["query"])
                ?? AdapterHelpers.stringValue(AdapterHelpers.dictValue(json, keys: ["action"]), keys: ["query"])
                ?? "Hosted web search"
            let callID = AdapterHelpers.stringValue(json, keys: ["id", "call_id"])
            return .envelope(
                HookEnvelope(
                    receivedAt: timestamp,
                    agent: .codex,
                    hookEvent: entryType,
                    phase: .toolComplete,
                    sessionID: sessionID,
                    toolCallID: callID,
                    toolName: "web_search",
                    category: .web,
                    activeTitle: "Searching the web",
                    completedTitle: "Searched the web",
                    summary: SecretRedactor.redact(query, maxLength: 140),
                    workingDirectory: cwd,
                    source: .sessionLog,
                    sourceDetail: "Hosted web search"
                )
            )
        }

        if entryType == "codex.tool_call" || entryType == "codex.tool_result" {
            let toolName = AdapterHelpers.stringValue(json, keys: ["tool", "tool_name", "name"]) ?? "UnknownTool"
            let args = Self.decodeCodexArgs(from: json, keys: ["arguments", "tool_input", "input"], toolName: toolName)
            let summaryInfo = ActivitySummaryBuilder.build(toolName: toolName, input: args, workingDirectory: cwd)
            let callID = AdapterHelpers.stringValue(json, keys: ["call_id", "tool_use_id", "id"])
            let exitCode = AdapterHelpers.intValue(json, keys: ["exit_code", "exitCode"])
            let errorMsg = AdapterHelpers.extractErrorMessage(from: json)

            let phase: HookPhase
            if entryType == "codex.tool_call" {
                phase = .toolStart
            } else if (exitCode ?? 0) != 0 || errorMsg != nil {
                phase = .toolFail
            } else {
                phase = .toolComplete
            }

            return .envelope(
                HookEnvelope(
                    receivedAt: timestamp,
                    agent: .codex,
                    hookEvent: entryType,
                    phase: phase,
                    sessionID: sessionID,
                    toolCallID: callID,
                    toolName: toolName,
                    category: summaryInfo.category,
                    activeTitle: summaryInfo.activeTitle,
                    completedTitle: summaryInfo.completedTitle,
                    summary: summaryInfo.summary,
                    argumentsSummary: summaryInfo.argumentsSummary,
                    workingDirectory: cwd,
                    exitCode: exitCode,
                    errorMessage: errorMsg,
                    source: .sessionLog,
                    sourceDetail: summaryInfo.sourceDetail,
                    fileOperations: summaryInfo.fileOperations.isEmpty ? nil : summaryInfo.fileOperations,
                    formattedCommand: summaryInfo.formattedCommand,
                    reportedHostname: summaryInfo.reportedHostname
                )
            )
        }

        return .ignored
    }

    private func reportedCodeModeOperation(
        _ item: [String: Any], callID: String, turnID: String?, sessionID: String, cwd: String?, timestamp: Date
    ) -> HookEnvelope? {
        let workingDirectory = AdapterHelpers.stringValue(item, keys: ["cwd"]) ?? cwd
        let toolName: String
        let input: [String: Any]
        switch AdapterHelpers.stringValue(item, keys: ["type"])?.lowercased() {
        case "commandexecution":
            toolName = "exec_command"
            let args = item["command"] as? [String] ?? []
            let isShellScript = args.count == 3 && ["sh", "bash", "zsh", "fish"].contains(URL(fileURLWithPath: args[0]).lastPathComponent)
                && ["-c", "-lc"].contains(args[1])
            let command = isShellScript ? args[2] : args.map { argument in
                "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
            }.joined(separator: " ")
            input = ["cmd": command]
        case "mcptoolcall":
            guard let server = AdapterHelpers.stringValue(item, keys: ["server"]),
                  let tool = AdapterHelpers.stringValue(item, keys: ["tool"]) else { return nil }
            toolName = SecretRedactor.redact("mcp__\(server)__\(tool)", maxLength: 140)
            input = [:]
        case "extension" where AdapterHelpers.stringValue(item, keys: ["kind"]) == "web.search":
            toolName = "web_search"
            input = ["query": AdapterHelpers.stringValue(item, keys: ["query"]) ?? "Hosted web search"]
        case "imageview":
            toolName = "read_file"
            input = ["path": AdapterHelpers.stringValue(item, keys: ["path"]) ?? "Image"]
        default:
            return nil
        }
        let summary = ActivitySummaryBuilder.build(toolName: toolName, input: input, workingDirectory: workingDirectory)
        let status = AdapterHelpers.stringValue(item, keys: ["status"])?.lowercased()
        let exitCode = AdapterHelpers.intValue(item, keys: ["exit_code"])
        let cancelled = status == "cancelled" || status == "aborted"
        let failed = cancelled || status == "failed" || (exitCode ?? 0) != 0
        let duration = AdapterHelpers.dictValue(item, keys: ["duration"])
        let seconds = AdapterHelpers.intValue(duration, keys: ["secs"])
        let nanoseconds = AdapterHelpers.intValue(duration, keys: ["nanos"])
        let elapsed = seconds.flatMap { seconds -> TimeInterval? in
            guard seconds >= 0, let nanoseconds, (0..<1_000_000_000).contains(nanoseconds) else { return nil }
            let duration = Double(seconds) + Double(nanoseconds) / 1_000_000_000
            return duration < Double(Int.max) ? duration : nil
        }
        return HookEnvelope(
            receivedAt: timestamp, agent: .codex, hookEvent: "item_completed", phase: failed ? .toolFail : .toolComplete,
            sessionID: sessionID, toolCallID: callID, toolName: toolName, category: summary.category,
            activeTitle: summary.activeTitle, completedTitle: summary.completedTitle, summary: summary.summary, turnID: turnID,
            reportedDuration: elapsed, argumentsSummary: summary.argumentsSummary, workingDirectory: workingDirectory,
            exitCode: exitCode, isInterrupt: cancelled,
            source: .sessionLog, sourceDetail: summary.sourceDetail,
            fileOperations: summary.fileOperations.isEmpty ? nil : summary.fileOperations, formattedCommand: summary.formattedCommand,
            reportedHostname: summary.reportedHostname
        )
    }

    static func decodeCodexArgs(from payload: [String: Any], keys: [String], toolName: String) -> [String: Any] {
        for key in keys {
            if let dict = payload[key] as? [String: Any] {
                return dict
            }
            if let rawStr = payload[key] as? String {
                if let data = rawStr.data(using: .utf8),
                   let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    return parsed
                }
                if toolName.lowercased() == "apply_patch", !rawStr.isEmpty {
                    return ["patch": rawStr]
                }
            }
        }
        return [:]
    }

    private func extractExitCodeFromOutput(_ rawOutput: Any?) -> Int? {
        if let dict = rawOutput as? [String: Any] {
            let meta = dict["metadata"] as? [String: Any] ?? dict
            return AdapterHelpers.intValue(meta, keys: ["exit_code", "exitCode"])
        }
        if let str = rawOutput as? String,
           let data = str.data(using: .utf8),
           let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let meta = dict["metadata"] as? [String: Any] ?? dict
            return AdapterHelpers.intValue(meta, keys: ["exit_code", "exitCode"])
        }
        return nil
    }

    private func mapPhase(_ hookEvent: String) -> HookPhase {
        switch hookEvent.lowercased() {
        case "sessionstart", "session_start":
            return .sessionStart
        case "sessionend", "session_end":
            return .sessionEnd
        case "pretooluse", "pre_tool_use":
            return .toolStart
        case "posttooluse", "post_tool_use":
            return .toolComplete
        case "posttoolusefailure", "post_tool_use_failure":
            return .toolFail
        case "stop":
            return .stop
        default:
            return .unknown
        }
    }
}
