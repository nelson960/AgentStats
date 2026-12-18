import Foundation

public protocol AgentAdapter: Sendable {
    var agent: AgentKind { get }
    func normalizeHookPayload(
        _ json: [String: Any],
        hookEventHint: String?,
        receivedAt: Date
    ) -> HookEnvelope?
}

public enum AdapterHelpers {
    public static func stringValue(_ dict: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let str = dict[key] as? String {
                let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    return trimmed
                }
            }
        }
        return nil
    }

    public static func intValue(_ dict: [String: Any], keys: [String]) -> Int? {
        for key in keys {
            if let num = dict[key] as? Int {
                return num
            }
            if let num = dict[key] as? Double {
                if let integer = Int(exactly: num.rounded(.towardZero)) { return integer }
            }
            if let str = dict[key] as? String, let num = Int(str.trimmingCharacters(in: .whitespacesAndNewlines)) {
                return num
            }
        }
        return nil
    }

    public static func boolValue(_ dict: [String: Any], keys: [String]) -> Bool {
        for key in keys {
            if let flag = dict[key] as? Bool {
                return flag
            }
        }
        return false
    }

    public static func dictValue(_ dict: [String: Any], keys: [String]) -> [String: Any] {
        for key in keys {
            if let nested = dict[key] as? [String: Any] {
                return nested
            }
            if let rawStr = dict[key] as? String {
                let trimmed = rawStr.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    if let data = trimmed.data(using: .utf8),
                       let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                        return parsed
                    }
                    return ["raw": trimmed, "patch": trimmed]
                }
            }
        }
        return [:]
    }

    static func hookToolInput(
        _ json: [String: Any], agent: AgentKind, toolName: String,
        toolCall: [String: Any]? = nil, forGuard: Bool = false
    ) -> [String: Any] {
        let includeNestedInput = forGuard || agent == .antigravity
        if includeNestedInput {
            let nested = dictValue(toolCall ?? dictValue(json, keys: ["tool_call", "toolCall"]), keys: ["args", "arguments", "input"])
            if !nested.isEmpty { return nested }
        }
        var keys = ["tool_input", "toolInput"]
        if includeNestedInput { keys.append("args") }
        if includeNestedInput || agent == .codex { keys.append("arguments") }
        keys.append("input")
        if agent == .codex { return CodexAdapter.decodeCodexArgs(from: json, keys: keys, toolName: toolName) }
        return dictValue(json, keys: keys)
    }

    static func commandValue(_ input: [String: Any]) -> String? {
        stringValue(input, keys: ["command", "CommandLine", "cmd", "script"])
    }

    static func canonicalCodexFallbackSessionID(fromFilename stem: String) -> String {
        if stem.hasPrefix("rollout-"), stem.count > 36 {
            let suffix = String(stem.suffix(36))
            if UUID(uuidString: suffix) != nil {
                return suffix
            }
        }
        return stem
    }

    static func normalizePath(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        if trimmed.hasPrefix("file://"), let url = URL(string: trimmed), url.isFileURL, !url.path.isEmpty {
            return url.path
        }
        return trimmed
    }

    public static func parseISO8601(_ value: String?) -> Date? {
        guard let value, !value.isEmpty else { return nil }
        return try? SpoolPaths.parseTimestamp(value)
    }

    public static func extractExitCode(from json: [String: Any]) -> Int? {
        if let code = intValue(json, keys: ["exit_code", "exitCode"]) {
            return code
        }
        if let response = json["tool_response"] as? [String: Any] {
            return intValue(response, keys: ["exit_code", "exitCode", "status"])
        }
        return nil
    }

    public static func extractErrorMessage(from json: [String: Any]) -> String? {
        if let err = stringValue(json, keys: ["error", "error_message", "reason", "message"]) {
            return SecretRedactor.redact(err, maxLength: 240)
        }
        if let errDict = json["error"] as? [String: Any],
           let msg = stringValue(errDict, keys: ["message", "error", "detail"]) {
            return SecretRedactor.redact(msg, maxLength: 240)
        }
        return nil
    }
}
