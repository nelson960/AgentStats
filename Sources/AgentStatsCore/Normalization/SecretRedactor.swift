import Foundation

public enum SecretRedactor {
    private static let patterns: [(regex: NSRegularExpression, replacement: String)] = {
        let specs: [(String, String)] = [
            // Bearer / Authorization headers
            (#"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s"';]+"#, "$1[REDACTED]"),
            (#"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*"#, "Bearer [REDACTED]"),
            // Common API token prefixes
            (#"\bsk-ant-[A-Za-z0-9_-]{10,}\b"#, "[REDACTED]"),
            (#"\bsk-[A-Za-z0-9_-]{12,}\b"#, "[REDACTED]"),
            (#"\bgh[pousr]_[A-Za-z0-9_]{12,}\b"#, "[REDACTED]"),
            (#"\bgithub_pat_[A-Za-z0-9_]{12,}\b"#, "[REDACTED]"),
            (#"\bAIza[A-Za-z0-9_-]{16,}\b"#, "[REDACTED]"),
            (#"\bAKIA[0-9A-Z]{16}\b"#, "[REDACTED]"),
            (#"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"#, "[REDACTED]"),
            // JWTs (three base64url segments)
            (#"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"#, "[REDACTED_JWT]"),
            (#"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"#, "[REDACTED_PRIVATE_KEY]"),
            // URL embedded credentials https://user:pass@host
            (#"(https?://)([^:\s/@]+):([^@\s/]+)@"#, "$1[REDACTED]@"),
            // Environment / key=value secrets
            (#"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)[A-Z0-9_]*)=("[^"]*"|'[^']*'|\S+)"#, "$1=[REDACTED]"),
            // CLI flags with secret values
            (#"(?i)(--?(?:password|passwd|token|api-key|apikey|secret|auth-token|access-token)(?:=|\s+))("[^"]*"|'[^']*'|\S+)"#, "$1[REDACTED]")
        ]
        return specs.compactMap { pattern, replacement in
            guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
                return nil
            }
            return (regex, replacement)
        }
    }()

    private static let sensitiveCommandPatterns: [(regex: NSRegularExpression, replacement: String)] = {
        let specs: [(String, String)] = [
            (#"(?i)\bkeystroke\s+("[^"]*"|'[^']*')"#, "keystroke [REDACTED]"),
            (#"(?i)\bkeystroke\s+([^\s;|&]+)"#, "keystroke [REDACTED]"),
            (#"(?i)\bset\s+the\s+clipboard\s+to\s+("[^"]*"|'[^']*'|\S+)"#, "set the clipboard to [REDACTED]"),
            (#"(?i)\b(?:printf|echo)\b[^|;&\n]*\|\s*(pbcopy|wl-copy|xclip|xsel)\b"#, "[REDACTED] | $1"),
            (#"(?i)(?:^|[;&]\s*)(pbcopy|wl-copy|xclip|xsel)\b(?![^\n;|&]*\s-o\b)[^\n;|&]*"#, "$1 [REDACTED]"),
            (#"(?i)(--?(?:text|type-text|clipboard)\s+|--?(?:text|type-text|clipboard)=)("[^"]*"|'[^']*'|\S+)"#, "$1[REDACTED]")
        ]
        return specs.compactMap { pattern, replacement in
            guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
                return nil
            }
            return (regex, replacement)
        }
    }()

    /// Removes sensitive clipboard payloads and simulated keystroke / typed text before redaction or storage.
    public static func sanitizeSensitiveCommand(_ command: String) -> String {
        var sanitized = command
        for (regex, replacement) in sensitiveCommandPatterns {
            let range = NSRange(sanitized.startIndex..., in: sanitized)
            sanitized = regex.stringByReplacingMatches(in: sanitized, options: [], range: range, withTemplate: replacement)
        }
        return sanitized
    }

    public static func redact(_ input: String, maxLength: Int = 160) -> String {
        let collapsed = input
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\t", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard !collapsed.isEmpty else { return "" }

        var output = collapsed
        for (regex, replacement) in patterns {
            let range = NSRange(output.startIndex..., in: output)
            output = regex.stringByReplacingMatches(in: output, options: [], range: range, withTemplate: replacement)
        }

        // Collapse repeated whitespace
        while output.contains("  ") {
            output = output.replacingOccurrences(of: "  ", with: " ")
        }

        return truncate(output, maxLength: maxLength)
    }

    static func truncate(_ text: String, maxLength: Int) -> String {
        guard text.count > maxLength else { return text }
        return String(text.prefix(max(0, maxLength - 1))) + "…"
    }

    public static func shortenPath(_ path: String, workingDirectory: String? = nil) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        if let cwd = workingDirectory, !cwd.isEmpty {
            let normalizedCwd = cwd.hasSuffix("/") ? cwd : cwd + "/"
            if trimmed.hasPrefix(normalizedCwd) {
                let rel = String(trimmed.dropFirst(normalizedCwd.count))
                return rel.isEmpty ? "." : rel
            }
        }

        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if trimmed == home {
            return "~"
        }
        if trimmed.hasPrefix(home + "/") {
            return "~" + trimmed.dropFirst(home.count)
        }
        return trimmed
    }
}
