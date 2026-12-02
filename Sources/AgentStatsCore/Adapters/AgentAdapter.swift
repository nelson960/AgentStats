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
                return Int(num)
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

    public static func parseISO8601(_ value: String?) -> Date? {
        guard let value, !value.isEmpty else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: value) {
            return date
        }
        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        return standard.date(from: value)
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
