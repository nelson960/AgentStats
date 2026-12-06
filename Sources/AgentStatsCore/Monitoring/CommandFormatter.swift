import Foundation

/// Pure deterministic shell command formatter (never executes commands).
/// Extracts executable, subcommand, script basename, targets, and concise labels
/// while keeping the full redacted command available in inspector details.
public enum CommandFormatter {
    private static let subcommandExecutables: Set<String> = [
        "git", "swift", "cargo", "docker", "kubectl", "npm", "pnpm", "yarn", "bun",
        "uv", "pip", "pip3", "gh", "brew", "defaults", "codesign", "hdiutil", "xcrun", "diskutil"
    ]

    public static func format(_ rawCommand: String, workingDirectory: String? = nil) -> FormattedShellCommand {
        let redactedFull = SecretRedactor.redact(rawCommand, maxLength: 360)
        let strippedOuter = stripBoilerplatePrefixes(from: redactedFull)
        let unwrapped = unwrapShellWrapper(strippedOuter.remainder)
        let strippedInner = stripBoilerplatePrefixes(from: unwrapped)
        let cleanedBody = strippedInner.remainder
        let combinedPrefix = strippedOuter.prefix ?? strippedInner.prefix

        let segments = splitShellSegments(cleanedBody)
        let stepCount = max(1, segments.count)
        let hasPipeOrHeredoc = cleanedBody.contains(" | ") || cleanedBody.contains("<<")
        let isComplexScript = stepCount > 1 || hasPipeOrHeredoc || cleanedBody.contains("$(")

        let firstSegment = segments.first ?? cleanedBody
        let tokens = tokenize(firstSegment)

        let rawExecToken = tokens.first ?? firstSegment
        let executable = normalizedExecutableName(rawExecToken)
        let args = Array(tokens.dropFirst())

        let subcommand: String? = {
            guard subcommandExecutables.contains(executable.lowercased()) else { return nil }
            for arg in args where !arg.hasPrefix("-") && !arg.contains("/") {
                return arg
            }
            return nil
        }()

        let scriptName: String? = {
            let allTokens = segments.flatMap { tokenize($0) }
            for token in allTokens {
                let clean = token.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                let lower = clean.lowercased()
                if lower.hasSuffix(".sh") || lower.hasSuffix(".py") || lower.hasSuffix(".rb") || lower.hasSuffix(".js") || lower.hasSuffix(".ts") {
                    let base = URL(fileURLWithPath: clean).lastPathComponent
                    if !base.isEmpty { return base }
                }
            }
            return nil
        }()

        var targets: [String] = []
        for arg in args {
            let clean = arg.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if clean.isEmpty || clean.hasPrefix("-") || clean == subcommand { continue }
            if clean.contains("/") || clean.contains(".") {
                let shortened = SecretRedactor.shortenPath(clean, workingDirectory: workingDirectory)
                if !targets.contains(shortened) {
                    targets.append(shortened)
                }
            }
            if targets.count >= 4 { break }
        }

        let displaySummary: String
        if let scriptName, firstSegment.count > 100 {
            let baseLabel = (executable == "bash" || executable == "sh" || executable == "zsh" || executable.hasPrefix("python") || executable == "ruby" || executable == "node")
                ? "\(executable) \(scriptName)"
                : scriptName
            displaySummary = stepCount > 1 ? "\(baseLabel) (+\(stepCount - 1) steps)" : baseLabel
        } else if isComplexScript && firstSegment.count > 100 {
            let head: String
            if let subcommand {
                head = "\(executable) \(subcommand)"
            } else {
                head = executable
            }
            let suffix = stepCount > 1 ? " (+\(stepCount - 1) steps)" : " script"
            displaySummary = SecretRedactor.redact("\(head)\(suffix)", maxLength: 140)
        } else {
            let shortenedFirst = shortenPathsInCommand(firstSegment, workingDirectory: workingDirectory)
            if stepCount > 1 {
                let truncatedFirst = SecretRedactor.redact(shortenedFirst, maxLength: 118)
                displaySummary = "\(truncatedFirst) (+\(stepCount - 1) steps)"
            } else {
                displaySummary = SecretRedactor.redact(shortenedFirst, maxLength: 140)
            }
        }

        return FormattedShellCommand(
            executable: executable.isEmpty ? "shell" : executable,
            subcommand: subcommand,
            scriptName: scriptName,
            displaySummary: displaySummary.isEmpty ? "shell" : displaySummary,
            strippedEnvPrefix: combinedPrefix,
            isComplexScript: isComplexScript,
            stepCount: stepCount,
            targets: targets,
            rawRedactedCommand: redactedFull
        )
    }

    /// Strips leading `env`, `export`, `set -e...`, and `KEY=VALUE` boilerplate prefixes.
    static func stripBoilerplatePrefixes(from command: String) -> (prefix: String?, remainder: String) {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return (nil, "") }

        var idx = trimmed.startIndex
        var consumedPrefix = false
        var lastPrefixEnd: String.Index?

        while idx < trimmed.endIndex {
            while idx < trimmed.endIndex && trimmed[idx].isWhitespace {
                idx = trimmed.index(after: idx)
            }
            guard idx < trimmed.endIndex else { break }

            let tokenStart = idx
            var inSingle = false
            var inDouble = false
            var hasEqualsBeforeQuote = false
            var sawQuoteOrSpace = false

            while idx < trimmed.endIndex {
                let ch = trimmed[idx]
                if ch == "'" && !inDouble {
                    inSingle.toggle()
                    sawQuoteOrSpace = true
                } else if ch == "\"" && !inSingle {
                    inDouble.toggle()
                    sawQuoteOrSpace = true
                } else if ch == "\\" && !inSingle {
                    let next = trimmed.index(after: idx)
                    if next < trimmed.endIndex {
                        idx = next
                    }
                } else if ch == "=" && !inSingle && !inDouble && !sawQuoteOrSpace {
                    hasEqualsBeforeQuote = true
                } else if ch.isWhitespace && !inSingle && !inDouble {
                    break
                }
                idx = trimmed.index(after: idx)
            }

            let rawToken = String(trimmed[tokenStart..<idx])
            let token = rawToken.trimmingCharacters(in: CharacterSet(charactersIn: ";"))

            if token == "env" || token == "export" {
                consumedPrefix = true
                lastPrefixEnd = idx
                continue
            }
            if token == "set" {
                consumedPrefix = true
                while idx < trimmed.endIndex {
                    while idx < trimmed.endIndex && trimmed[idx].isWhitespace {
                        idx = trimmed.index(after: idx)
                    }
                    guard idx < trimmed.endIndex else { break }
                    let flagStart = idx
                    while idx < trimmed.endIndex && !trimmed[idx].isWhitespace {
                        idx = trimmed.index(after: idx)
                    }
                    let nextTok = String(trimmed[flagStart..<idx]).trimmingCharacters(in: CharacterSet(charactersIn: ";"))
                    if nextTok == "-o" || nextTok.hasPrefix("-") ||
                        nextTok == "pipefail" || nextTok == "errexit" || nextTok == "nounset" {
                        lastPrefixEnd = idx
                        continue
                    }
                    idx = flagStart
                    break
                }
                continue
            }
            if hasEqualsBeforeQuote && isValidEnvVarAssignment(token) {
                consumedPrefix = true
                lastPrefixEnd = idx
                continue
            }
            if (token == "--" || token == "&&" || token == ";") && consumedPrefix {
                lastPrefixEnd = idx
                continue
            }

            let remainder = String(trimmed[tokenStart...]).trimmingCharacters(in: .whitespacesAndNewlines)
            let prefix = lastPrefixEnd.map { String(trimmed[..<$0]).trimmingCharacters(in: .whitespacesAndNewlines) }
            return (prefix?.isEmpty == true ? nil : prefix, remainder.isEmpty ? trimmed : remainder)
        }

        return (nil, trimmed)
    }

    static func unwrapShellWrapper(_ command: String) -> String {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        for prefix in ["/bin/zsh -lc ", "/bin/zsh -c ", "/bin/bash -lc ", "/bin/bash -c ", "/bin/sh -c ", "zsh -lc ", "zsh -c ", "bash -lc ", "bash -c ", "sh -c "] {
            if trimmed.hasPrefix(prefix) {
                let inner = String(trimmed.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if (inner.hasPrefix("'") && inner.hasSuffix("'") && inner.count >= 2) ||
                    (inner.hasPrefix("\"") && inner.hasSuffix("\"") && inner.count >= 2) {
                    return String(inner.dropFirst().dropLast())
                }
                return inner
            }
        }
        return trimmed
    }

    static func separateCommandSubstitutions(_ command: String) -> (String, [String]) {
        func closingParen(from start: String.Index, depth: Int) -> String.Index? {
            guard depth < 8 else { return nil }
            var cursor = start
            var quote: Character?
            while cursor < command.endIndex {
                let char = command[cursor]
                let next = command.index(after: cursor)
                if char == "\\", quote != "'", next < command.endIndex {
                    cursor = command.index(after: next)
                    continue
                }
                if char == "$", quote != "'", next < command.endIndex, command[next] == "(" {
                    guard let end = closingParen(from: command.index(after: next), depth: depth + 1) else { return nil }
                    cursor = command.index(after: end)
                    continue
                }
                if let current = quote {
                    if char == current { quote = nil }
                } else if char == "'" || char == "\"" || char == "`" {
                    quote = char
                } else if char == ")" {
                    return cursor
                } else if char == "(" {
                    guard let end = closingParen(from: next, depth: depth + 1) else { return nil }
                    cursor = command.index(after: end)
                    continue
                }
                cursor = next
            }
            return nil
        }

        var literal = ""
        var commands: [String] = []
        var quote: Character?
        var cursor = command.startIndex
        while cursor < command.endIndex {
            let char = command[cursor]
            let next = command.index(after: cursor)
            if char == "\\", quote != "'", next < command.endIndex {
                literal.append(contentsOf: command[cursor...next])
                cursor = command.index(after: next)
                continue
            }
            if quote != "'", char == "$", next < command.endIndex, command[next] == "(" {
                let start = command.index(after: next)
                guard let end = closingParen(from: start, depth: 0) else {
                    literal.append(contentsOf: command[cursor...])
                    break
                }
                if command[start] != "(" { commands.append(String(command[start..<end])) }
                literal.append("…")
                cursor = command.index(after: end)
                continue
            }
            if quote != "'", char == "`" {
                var end = next
                while end < command.endIndex, command[end] != "`" {
                    if command[end] == "\\" { end = command.index(after: end) }
                    if end < command.endIndex { end = command.index(after: end) }
                }
                guard end < command.endIndex else {
                    literal.append(contentsOf: command[cursor...])
                    break
                }
                commands.append(String(command[next..<end]))
                literal.append("…")
                cursor = command.index(after: end)
                continue
            }
            if let current = quote {
                if char == current { quote = nil }
            } else if char == "'" || char == "\"" {
                quote = char
            }
            literal.append(char)
            cursor = next
        }
        return (literal, commands)
    }

    static func splitShellSegments(_ command: String, separatingPipelines: Bool = false) -> [String] {
        var segments: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var i = command.startIndex

        while i < command.endIndex {
            let ch = command[i]
            if ch == "\\" && !inSingle {
                let next = command.index(after: i)
                if next < command.endIndex {
                    current.append(ch)
                    current.append(command[next])
                    i = command.index(after: next)
                    continue
                }
            }
            if ch == "'" && !inDouble {
                inSingle.toggle()
                current.append(ch)
            } else if ch == "\"" && !inSingle {
                inDouble.toggle()
                current.append(ch)
            } else if !inSingle && !inDouble {
                let nextIdx = command.index(after: i)
                if ch == ";" || ch.isNewline || (separatingPipelines && (ch == "|" || ch == "&") &&
                    (nextIdx == command.endIndex || command[nextIdx] != ch)) {
                    let trimmed = current.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty { segments.append(trimmed) }
                    current = ""
                    if separatingPipelines && ch == "|" { segments.append("|") }
                    i = nextIdx
                    continue
                } else if (ch == "&" || ch == "|"), nextIdx < command.endIndex, command[nextIdx] == ch {
                    let trimmed = current.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty { segments.append(trimmed) }
                    current = ""
                    i = command.index(after: nextIdx)
                    continue
                }
                current.append(ch)
            } else {
                current.append(ch)
            }
            i = command.index(after: i)
        }

        let trimmed = current.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { segments.append(trimmed) }
        return segments
    }

    static func tokenize(_ command: String, homeDirectory: URL? = nil) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var escaped = false
        var variableOffset: Int?

        func appendToken() {
            guard !current.isEmpty else { return }
            if let homeDirectory, let offset = variableOffset {
                let start = current.index(current.startIndex, offsetBy: offset)
                let suffix = current[start...]
                if let variable = ["${HOME}", "$HOME"].first(where: { suffix == $0 || suffix.hasPrefix($0 + "/") }) {
                    let end = current.index(start, offsetBy: variable.count)
                    current.replaceSubrange(start..<end, with: homeDirectory.path)
                }
            }
            tokens.append(current)
            current = ""
            variableOffset = nil
        }

        for ch in command {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && quote != "'" {
                escaped = true
                continue
            }
            if ch == "$", quote != "'", variableOffset == nil { variableOffset = current.count }
            if let q = quote {
                if ch == q {
                    quote = nil
                } else {
                    current.append(ch)
                }
                continue
            }
            if ch == "'" || ch == "\"" {
                quote = ch
                continue
            }
            if ch == ">" || ch == "<" {
                appendToken()
                if ch == ">", tokens.last == ">" { tokens[tokens.count - 1] = ">>" }
                else { tokens.append(String(ch)) }
            } else if ch.isWhitespace || ch == ";" || ch == "|" || ch == "&" {
                appendToken()
            } else {
                current.append(ch)
            }
        }
        appendToken()
        return tokens
    }

    private static func normalizedExecutableName(_ raw: String) -> String {
        let clean = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if clean.contains("/") {
            let base = URL(fileURLWithPath: clean).lastPathComponent
            if !base.isEmpty { return base }
        }
        return clean
    }

    private static func shortenPathsInCommand(_ segment: String, workingDirectory: String?) -> String {
        var output = segment
        if let cwd = workingDirectory, !cwd.isEmpty {
            let prefix = cwd.hasSuffix("/") ? cwd : cwd + "/"
            output = output.replacingOccurrences(of: prefix, with: "")
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        if !home.isEmpty {
            output = output.replacingOccurrences(of: home + "/", with: "~/")
        }
        return output
    }

    private static func isValidEnvVarAssignment(_ token: String) -> Bool {
        guard let eqIdx = token.firstIndex(of: "="), eqIdx > token.startIndex else {
            return false
        }
        let key = token[..<eqIdx]
        return key.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
    }
}
