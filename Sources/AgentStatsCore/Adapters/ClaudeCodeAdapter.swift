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
        let model = ReportedModel(
            AdapterHelpers.stringValue(json, keys: ["to_model", "model"]),
            effort: AdapterHelpers.stringValue(json, keys: ["effort", "perTurnEffort"])
        )
        let turnID = AdapterHelpers.stringValue(json, keys: ["prompt_id", "promptId", "turn_id", "turnId"])
        let invocationID = AdapterHelpers.stringValue(json, keys: ["request_ref", "requestRef", "request_id", "requestId", "message_id", "messageId"])
        let parentSessionID = AdapterHelpers.stringValue(json, keys: ["parent_session_id", "parentSessionId"])
        let isSidechain = AdapterHelpers.boolValue(json, keys: ["is_sidechain", "isSidechain"]) || parentSessionID != nil
        let surface: SessionSurface = isSidechain ? .subagent : SessionSurface.fromRawMetadata(
            AdapterHelpers.stringValue(json, keys: ["surface", "entrypoint", "client"]),
            isSubagent: isSidechain
        )
        let approvalMode = AdapterHelpers.stringValue(json, keys: ["permission_mode", "permissionMode"])
        let sandboxPolicy: String? = json["sandboxed"] != nil
            ? (AdapterHelpers.boolValue(json, keys: ["sandboxed"]) ? "sandboxed" : "unsandboxed")
            : AdapterHelpers.stringValue(json, keys: ["sandbox_policy", "sandboxPolicy"])

        if phase == .modelUpdate {
            guard let model else { return nil }
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                model: model,
                turnID: turnID,
                invocationID: invocationID,
                parentSessionID: parentSessionID,
                surface: surface,
                isSubagent: isSidechain ? true : nil,
                sandboxPolicy: sandboxPolicy,
                approvalMode: approvalMode,
                workingDirectory: cwd
            )
        }

        if phase == .sessionStart || phase == .sessionEnd || phase == .stop {
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                model: phase == .sessionStart ? model : nil,
                turnID: turnID,
                invocationID: invocationID,
                parentSessionID: parentSessionID,
                surface: surface,
                isSubagent: isSidechain ? true : nil,
                sandboxPolicy: sandboxPolicy,
                approvalMode: approvalMode,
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
                model: model,
                turnID: turnID,
                invocationID: invocationID,
                parentSessionID: parentSessionID,
                surface: surface,
                isSubagent: isSidechain ? true : nil,
                sandboxPolicy: sandboxPolicy,
                approvalMode: approvalMode,
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Model turn (metadata only)",
                processID: pid
            )
        }

        if phase == .waitingForPermission {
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
            let reqTool = AdapterHelpers.stringValue(json, keys: ["tool_name", "toolName"])
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: .waitingForPermission,
                sessionID: sessionID,
                toolCallID: callID,
                toolName: reqTool ?? "permission_request",
                category: .other,
                activeTitle: "Waiting for permission",
                completedTitle: "Permission granted",
                summary: reqTool.map { "Approval requested (\($0))" } ?? "Approval requested",
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Permission request",
                processID: pid
            )
        }

        let lowerHook = hookEvent.lowercased()
        if lowerHook == "subagentstart" || lowerHook == "subagent_start"
            || lowerHook == "subagentstop" || lowerHook == "subagent_stop"
        {
            let subID = AdapterHelpers.stringValue(json, keys: ["agent_id", "agentId"])
            let subType = AdapterHelpers.stringValue(json, keys: ["agent_type", "agentType", "subagent_type", "subagentType"])
            return HookEnvelope(
                receivedAt: receivedAt,
                agent: .claudeCode,
                hookEvent: hookEvent,
                phase: phase,
                sessionID: sessionID,
                toolCallID: callID ?? subID.map { "subagent-\($0)" },
                toolName: subType ?? "Subagent",
                category: .subagent,
                activeTitle: "Running subagent",
                completedTitle: "Subagent finished",
                summary: subType ?? subID ?? "Subagent worker",
                model: model,
                turnID: turnID,
                invocationID: invocationID,
                parentSessionID: parentSessionID ?? sessionID,
                surface: .subagent,
                isSubagent: true,
                sandboxPolicy: sandboxPolicy,
                approvalMode: approvalMode,
                workingDirectory: cwd,
                source: .harnessHook,
                sourceDetail: "Subagent lifecycle hook",
                processID: pid
            )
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
            model: model,
            turnID: turnID,
            invocationID: invocationID,
            parentSessionID: parentSessionID,
            surface: surface,
            isSubagent: isSidechain ? true : nil,
            sandboxPolicy: sandboxPolicy,
            approvalMode: approvalMode,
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
        case "notification", "permissionrequest", "permission_request":
            return .waitingForPermission
        case "pretooluse", "pre_tool_use", "subagentstart", "subagent_start":
            return .toolStart
        case "posttooluse", "post_tool_use", "subagentstop", "subagent_stop":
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
