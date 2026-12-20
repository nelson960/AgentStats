import Foundation

public struct AntigravityAdapter: AgentAdapter {
    public let agent: AgentKind = .antigravity

    public init() {}

    public func normalizeHookPayload(
        _ json: [String: Any],
        hookEventHint: String?,
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        let hookEvent = hookEventHint ?? AdapterHelpers.stringValue(json, keys: [
            "hook_event_name", "hookEventName", "event", "lifecycle_event"
        ]) ?? ""

        let sessionID = AdapterHelpers.stringValue(json, keys: [
            "session_id", "sessionId", "conversation_id", "conversationId"
        ]) ?? "antigravity-default"

        let cwd = AdapterHelpers.stringValue(json, keys: ["cwd", "workspace", "working_directory"])
        let toolCall = AdapterHelpers.dictValue(json, keys: ["tool_call", "toolCall"])
        let callID = AdapterHelpers.stringValue(toolCall, keys: ["id", "tool_call_id", "tool_use_id"])
            ?? AdapterHelpers.stringValue(json, keys: ["tool_use_id", "tool_call_id", "call_id"])
        let pid = AdapterHelpers.intValue(json, keys: ["pid"]).flatMap { Int32(exactly: $0) }

        let phase = mapPhase(hookEvent)
        guard phase != .unknown else { return nil }
        let turnID = AdapterHelpers.stringValue(json, keys: ["turn_id", "turnId"])
        let invocationID = AdapterHelpers.stringValue(json, keys: ["invocation_id", "invocationId", "response_id", "responseId"])
        let parentSessionID = AdapterHelpers.stringValue(json, keys: ["parent_conversation_id", "parentConversationId", "parent_session_id", "parentSessionId"])
        let agentNameTag = AdapterHelpers.stringValue(json, keys: ["agent_name", "agentName"])
        let isSubagent = AdapterHelpers.boolValue(json, keys: ["is_subagent", "isSubagent"]) || parentSessionID != nil || agentNameTag != nil
        let surface: SessionSurface = isSubagent ? .subagent : .desktop

        if phase == .sessionStart || phase == .sessionEnd || phase == .stop {
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .antigravity,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                model: phase == .sessionStart
                    ? ReportedModel(AdapterHelpers.stringValue(json, keys: ["modelName", "model_name"])) : nil,
                turnID: turnID,
                invocationID: invocationID,
                parentSessionID: parentSessionID,
                surface: surface,
                isSubagent: isSubagent ? true : nil,
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Session lifecycle",
                processID: pid
            )
        }

        if phase == .invocationStart || phase == .invocationEnd {
            let invocationNum = AdapterHelpers.intValue(json, keys: ["invocationNum", "invocation_num", "step_index", "stepIndex"])
            let modelName = AdapterHelpers.stringValue(json, keys: ["modelName", "model_name"])
            let turnSummary = invocationNum.map { "Turn #\($0)" } ?? "Chat turn"
            let resolvedInvID = invocationID ?? invocationNum.map { "step-\($0)" }
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .antigravity,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                toolName: "model_invocation",
                category: .other,
                activeTitle: "Generating response",
                completedTitle: "Agent interaction",
                summary: turnSummary,
                model: ReportedModel(modelName),
                turnID: turnID,
                invocationID: resolvedInvID,
                parentSessionID: parentSessionID,
                surface: surface,
                isSubagent: isSubagent ? true : nil,
                argumentsSummary: modelName,
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Model turn (metadata only)",
                processID: pid
            )
        }

        let toolName = AdapterHelpers.stringValue(toolCall, keys: ["name", "tool_name", "toolName"])
            ?? AdapterHelpers.stringValue(json, keys: ["tool_name", "toolName", "name"])
            ?? "UnknownTool"

        let input = AdapterHelpers.hookToolInput(json, agent: agent, toolName: toolName, toolCall: toolCall)

        let summaryInfo = ActivitySummaryBuilder.build(
            toolName: toolName,
            input: input,
            workingDirectory: cwd
        )

        let exitCode = AdapterHelpers.extractExitCode(from: json)
            ?? (phase == .toolComplete && toolName == "run_command" ? commandResultExitCode(json["result"]) : nil)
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
            agent: .antigravity,
            hookEvent: hookEvent,
            phase: finalPhase,
            sessionID: sessionID,
            toolCallID: callID,
            toolName: toolName,
            category: summaryInfo.category,
            activeTitle: summaryInfo.activeTitle,
            completedTitle: summaryInfo.completedTitle,
            summary: summaryInfo.summary,
            turnID: turnID,
            invocationID: invocationID,
            parentSessionID: parentSessionID,
            surface: surface,
            isSubagent: isSubagent ? true : nil,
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

    private func commandResultExitCode(_ result: Any?) -> Int? {
        guard let result = result as? String else { return nil }
        let lines = result.prefix(512).split(whereSeparator: \.isNewline)
        let header: Substring
        if lines.count >= 3, lines[0].hasPrefix("Created At: "), lines[1].hasPrefix("Completed At: ") {
            header = lines[2]
        } else {
            guard let first = lines.first else { return nil }
            header = first
        }
        // The harness prefixes command output with this status line.
        let prefix = "Command exited with code "
        guard header.hasPrefix(prefix), header.hasSuffix(".") else { return nil }
        return Int(header.dropFirst(prefix.count).dropLast())
    }

    private func mapPhase(_ hookEvent: String) -> HookPhase {
        switch hookEvent.lowercased() {
        case "sessionstart", "session_start":
            return .sessionStart
        case "sessionend", "session_end":
            return .sessionEnd
        case "preinvocation", "pre_invocation":
            return .invocationStart
        case "postinvocation", "post_invocation":
            return .invocationEnd
        case "pre_tool_execution", "pretooluse", "pre_tool_use":
            return .toolStart
        case "post_tool_execution", "posttooluse", "post_tool_use":
            return .toolComplete
        case "posttoolusefailure", "post_tool_use_failure", "tool_execution_error":
            return .toolFail
        case "stop":
            return .stop
        default:
            return .unknown
        }
    }
}
