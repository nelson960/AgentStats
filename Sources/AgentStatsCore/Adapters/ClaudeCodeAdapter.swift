import Foundation

public struct ClaudeCodeAdapter: AgentAdapter {
    public let agent: AgentKind = .claudeCode

    public init() {}

    public func normalizeHookPayload(
        _ json: [String: Any],
        hookEventHint: String?,
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        let hookEvent = AdapterHelpers.stringValue(json, keys: ["hook_event_name", "hookEventName"])
            ?? hookEventHint
            ?? ""
        let sessionID = AdapterHelpers.stringValue(json, keys: ["session_id", "sessionId"]) ?? "claude-default"
        let cwd = AdapterHelpers.stringValue(json, keys: ["cwd", "working_directory"])
        let callID = AdapterHelpers.stringValue(json, keys: ["tool_use_id", "toolUseId", "call_id"])
        let pid = AdapterHelpers.intValue(json, keys: ["pid"]).map { Int32($0) }

        let phase = mapPhase(hookEvent)
        guard phase != .unknown else { return nil }

        if phase == .sessionStart || phase == .sessionEnd || phase == .stop {
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Session lifecycle",
                processID: pid
            )
        }

        if phase == .invocationStart || phase == .invocationEnd {
            // Strictly metadata-only: never read `prompt` or conversation content
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                toolName: "model_invocation",
                category: .other,
                activeTitle: "Generating response",
                completedTitle: "Agent interaction",
                summary: "Chat turn",
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Model turn (metadata only)",
                processID: pid
            )
        }

        if hookEvent.lowercased() == "notification" {
            let notifType = (AdapterHelpers.stringValue(json, keys: ["notification_type", "notificationType"]) ?? "").lowercased()
            if notifType == "permission_prompt" {
                return HookEnvelope(
                    receivedAt: receivedAt,
                    agent: .claudeCode,
                    hookEvent: hookEvent,
                    phase: .waitingForPermission,
                    sessionID: sessionID,
                    toolName: "permission_prompt",
                    category: .other,
                    activeTitle: "Waiting for permission",
                    completedTitle: "Permission granted",
                    summary: "Approval requested",
                    workingDirectory: cwd,
                    source: .harnessHook,
                    sourceDetail: "Harness notification",
                    processID: pid
                )
            } else if notifType == "idle_prompt" {
                return HookEnvelope(
                    receivedAt: receivedAt,
                    agent: .claudeCode,
                    hookEvent: hookEvent,
                    phase: .stop,
                    sessionID: sessionID,
                    workingDirectory: cwd,
                    source: .harnessHook,
                    sourceDetail: "Harness idle notification",
                    processID: pid
                )
            }
            return nil
        }

        let toolName = AdapterHelpers.stringValue(json, keys: ["tool_name", "toolName"]) ?? "UnknownTool"
        let input = AdapterHelpers.dictValue(json, keys: ["tool_input", "toolInput", "input"])
        let summaryInfo = ActivitySummaryBuilder.build(
            toolName: toolName,
            input: input,
            workingDirectory: cwd
        )

        let exitCode = AdapterHelpers.extractExitCode(from: json)
        let errorMsg = AdapterHelpers.extractErrorMessage(from: json)
        let isInterrupt = AdapterHelpers.boolValue(json, keys: ["is_interrupt", "isInterrupt"])

        return HookEnvelope(
            receivedAt: receivedAt,
            agent: .claudeCode,
            hookEvent: hookEvent,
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
            isInterrupt: isInterrupt,
            source: .harnessHook,
            sourceDetail: summaryInfo.sourceDetail,
            processID: pid
        )
    }

    private func mapPhase(_ hookEvent: String) -> HookPhase {
        switch hookEvent.lowercased() {
        case "sessionstart", "session_start":
            return .sessionStart
        case "sessionend", "session_end":
            return .sessionEnd
        case "userpromptsubmit", "user_prompt_submit":
            return .invocationStart
        case "notification":
            return .waitingForPermission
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
