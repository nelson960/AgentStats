import Foundation

public enum HarnessResponseAction: Equatable, Sendable {
    case passThrough
    case deny(reason: String, ruleID: String)
}

public struct HarnessEncodedResponse: Equatable, Sendable {
    public let stdout: String?
    public let stderr: String?
    public let exitCode: Int32

    public init(stdout: String? = nil, stderr: String? = nil, exitCode: Int32 = 0) {
        self.stdout = stdout
        self.stderr = stderr
        self.exitCode = exitCode
    }
}

public struct HarnessCoverageCapability: Identifiable, Equatable, Sendable {
    public var id: String { agent.rawValue }
    public let agent: AgentKind
    public let supportsPreToolBlocking: Bool
    public let supportsPostToolObservation: Bool
    public let hasSessionLogFallback: Bool
    public let hasOSProcessAndSocketObservation: Bool
    public let coverageSummary: String

    public init(
        agent: AgentKind,
        supportsPreToolBlocking: Bool,
        supportsPostToolObservation: Bool,
        hasSessionLogFallback: Bool,
        hasOSProcessAndSocketObservation: Bool,
        coverageSummary: String
    ) {
        self.agent = agent
        self.supportsPreToolBlocking = supportsPreToolBlocking
        self.supportsPostToolObservation = supportsPostToolObservation
        self.hasSessionLogFallback = hasSessionLogFallback
        self.hasOSProcessAndSocketObservation = hasOSProcessAndSocketObservation
        self.coverageSummary = coverageSummary
    }
}

/// Encodes per-harness pre-tool pass-through and denial responses without auto-approving tools.
public enum HarnessDecisionEncoder {
    public static func isPreToolHook(_ hookEvent: String?) -> Bool {
        guard let lower = hookEvent?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !lower.isEmpty else {
            return false
        }
        return lower == "pretooluse" || lower == "pre_tool_use" || lower == "pre_tool_execution" || lower == "before_tool_call"
    }

    public static func encode(
        action: HarnessResponseAction,
        agent: AgentKind,
        hookEvent: String?
    ) -> HarnessEncodedResponse {
        switch action {
        case .passThrough:
            if agent == .antigravity, isPreToolHook(hookEvent) {
                // Antigravity's allow delegates to its native policy and subsequent hooks.
                return HarnessEncodedResponse(stdout: "{\"decision\":\"allow\"}\n")
            }
            return HarnessEncodedResponse(stdout: "{}\n", exitCode: 0)

        case .deny(let reason, let ruleID):
            let cleanReason = SecretRedactor.redact(reason, maxLength: 180)
            let message = "AgentStats Guard blocked (\(ruleID)): \(cleanReason)"
            switch agent {
            case .claudeCode:
                let payload: [String: Any] = [
                    "hookSpecificOutput": [
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": message
                    ]
                ]
                return HarnessEncodedResponse(
                    stdout: encodeJSONString(payload) ?? "{\"decision\":\"block\",\"reason\":\(jsonStringLiteral(message))}\n",
                    exitCode: 0
                )

            case .codex:
                let payload: [String: Any] = [
                    "decision": "block",
                    "reason": message
                ]
                return HarnessEncodedResponse(
                    stdout: encodeJSONString(payload) ?? "{\"decision\":\"block\",\"reason\":\(jsonStringLiteral(message))}\n",
                    stderr: message + "\n",
                    exitCode: 2
                )

            case .antigravity, .other:
                let payload: [String: Any] = [
                    "decision": "deny",
                    "reason": message
                ]
                return HarnessEncodedResponse(
                    stdout: encodeJSONString(payload) ?? "{\"decision\":\"deny\",\"reason\":\(jsonStringLiteral(message))}\n",
                    exitCode: 0
                )
            }
        }
    }

    public static let coverageMatrix: [HarnessCoverageCapability] = [
        HarnessCoverageCapability(
            agent: .claudeCode,
            supportsPreToolBlocking: true,
            supportsPostToolObservation: true,
            hasSessionLogFallback: false,
            hasOSProcessAndSocketObservation: true,
            coverageSummary: "PreToolUse/PostToolUse hooks + process & socket inspection"
        ),
        HarnessCoverageCapability(
            agent: .codex,
            supportsPreToolBlocking: true,
            supportsPostToolObservation: true,
            hasSessionLogFallback: true,
            hasOSProcessAndSocketObservation: true,
            coverageSummary: "PreToolUse/PostToolUse hooks (version-dependent), session JSONL, process & socket inspection"
        ),
        HarnessCoverageCapability(
            agent: .antigravity,
            supportsPreToolBlocking: false,
            supportsPostToolObservation: true,
            hasSessionLogFallback: false,
            hasOSProcessAndSocketObservation: true,
            coverageSummary: "Tool starts and completions + process & socket inspection. Blocking unverified."
        )
    ]

    public static func supportsPreToolBlocking(for agent: AgentKind) -> Bool {
        coverageMatrix.first(where: { $0.agent == agent })?.supportsPreToolBlocking == true
    }

    private static func encodeJSONString(_ object: [String: Any]) -> String? {
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str + "\n"
    }

    private static func jsonStringLiteral(_ value: String) -> String {
        if let data = try? JSONSerialization.data(withJSONObject: [value]),
           let str = String(data: data, encoding: .utf8),
           str.count >= 2 {
            return String(str.dropFirst().dropLast())
        }
        return "\"Blocked by AgentStats Guard\""
    }
}
