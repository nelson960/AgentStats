import Foundation

public struct CodexAdapter: AgentAdapter {
    public let agent: AgentKind = .codex

    public init() {}

    public func normalizeHookPayload(
        _ json: [String: Any],
        hookEventHint: String?,
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        let hookEvent = AdapterHelpers.stringValue(json, keys: ["hook_event_name", "hookEventName", "event"])
            ?? hookEventHint
            ?? ""
        let sessionID = AdapterHelpers.stringValue(json, keys: ["session_id", "sessionId", "thread_id"]) ?? "codex-default"
        let cwd = AdapterHelpers.stringValue(json, keys: ["cwd", "working_directory"])
        let callID = AdapterHelpers.stringValue(json, keys: ["tool_use_id", "call_id", "tool_call_id"])
        let pid = AdapterHelpers.intValue(json, keys: ["pid"]).map { Int32($0) }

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
        let input = AdapterHelpers.dictValue(json, keys: ["tool_input", "toolInput", "arguments", "input"])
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
            processID: pid
        )
    }

    public struct SessionLogContext: Sendable {
        public var sessionID: String
        public var cwd: String?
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
        context: inout SessionLogContext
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
            if let nextCWD = AdapterHelpers.stringValue(AdapterHelpers.dictValue(json, keys: ["payload"]), keys: ["cwd"]) {
                context.cwd = nextCWD
                return .metadataUpdated
            }
            return .ignored
        }

        if entryType == "event_msg" {
            let payload = AdapterHelpers.dictValue(json, keys: ["payload"])
            let msgType = (AdapterHelpers.stringValue(payload, keys: ["type"]) ?? "").lowercased()
            switch msgType {
            case "task_started", "turn_started":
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
                        workingDirectory: cwd,
                        source: .sessionLog,
                        sourceDetail: "Model turn (metadata only)"
                    )
                )
            case "task_complete", "turn_complete":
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
                let argsDict = decodeCodexArgs(from: payload, keys: ["arguments", "input"])
                let summaryInfo = ActivitySummaryBuilder.build(toolName: toolName, input: argsDict, workingDirectory: cwd)
                if let callID {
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
                        sourceDetail: summaryInfo.sourceDetail
                    )
                )
            }

            if payloadType == "function_call_output" || payloadType == "custom_tool_call_output" {
                let callID = AdapterHelpers.stringValue(payload, keys: ["call_id", "id"])
                let toolName = callID.flatMap { context.lastToolsByCallID[$0] } ?? "tool"
                let exitCode = extractExitCodeFromOutput(payload["output"])
                let failed = (exitCode ?? 0) != 0
                let summaryInfo = callID.flatMap { context.lastSummaryByCallID[$0] }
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
                        sourceDetail: summaryInfo.sourceDetail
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
                        sourceDetail: summaryInfo.sourceDetail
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
            let args = AdapterHelpers.dictValue(json, keys: ["arguments", "tool_input", "input"])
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
                    sourceDetail: summaryInfo.sourceDetail
                )
            )
        }

        return .ignored
    }

    private func decodeCodexArgs(from payload: [String: Any], keys: [String]) -> [String: Any] {
        for key in keys {
            if let dict = payload[key] as? [String: Any] {
                return dict
            }
            if let rawStr = payload[key] as? String {
                if let data = rawStr.data(using: .utf8),
                   let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    return parsed
                }
                if !rawStr.isEmpty {
                    // For custom_tool_call like apply_patch where `input` is raw patch text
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
