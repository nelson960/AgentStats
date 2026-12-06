import Foundation

public struct ClaudeCodeAdapter: AgentAdapter {
    public let agent: AgentKind = .claudeCode

    public init() {}

    public func normalizeHookPayload(
        _ json: [String: Any],
        hookEventHint: String?,
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        let hookEvent = hookEventHint ?? AdapterHelpers.stringValue(json, keys: ["hook_event_name", "hookEventName"])
            ?? ""
        let sessionID = AdapterHelpers.stringValue(json, keys: ["session_id", "sessionId"]) ?? "claude-default"
        let cwd = AdapterHelpers.stringValue(json, keys: ["cwd", "working_directory"])
        let callID = AdapterHelpers.stringValue(json, keys: ["tool_use_id", "toolUseId", "call_id"])
        let pid = AdapterHelpers.intValue(json, keys: ["pid"]).flatMap { Int32(exactly: $0) }

        let phase = mapPhase(hookEvent)
        guard phase != .unknown else { return nil }
        let model = ReportedModel(AdapterHelpers.stringValue(json, keys: ["to_model", "model"]))

        if phase == .modelUpdate {
            guard let model else { return nil }
            return HookEnvelope(receivedAt: receivedAt, agent: .claudeCode, hookEvent: hookEvent,
                phase: phase, sessionID: sessionID, model: model, workingDirectory: cwd)
        }

        if phase == .sessionStart || phase == .sessionEnd || phase == .stop {
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                model: phase == .sessionStart ? model : nil,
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
        let input = AdapterHelpers.hookToolInput(json, agent: agent, toolName: toolName)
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
            processID: pid,
            fileOperations: summaryInfo.fileOperations.isEmpty ? nil : summaryInfo.fileOperations,
            formattedCommand: summaryInfo.formattedCommand,
            reportedHostname: summaryInfo.reportedHostname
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
        case "postmodelswitch", "post_model_switch":
            return .modelUpdate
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
