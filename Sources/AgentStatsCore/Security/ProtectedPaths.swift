import Foundation
import Darwin

/// Canonical path resolution and glob matching designed to resist symlink escapes and `..` traversal.
public enum ProtectedPaths {
    public static func expandTilde(_ path: String, homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if trimmed == "~" {
            return homeDirectory.path
        }
        if trimmed.hasPrefix("~/") {
            let suffix = String(trimmed.dropFirst(2))
            return homeDirectory.appendingPathComponent(suffix).path
        }
        return trimmed
    }

    /// Resolves symlinks even when the leaf path or final components do not yet exist on disk.
    public static func canonicalize(
        _ rawPath: String,
        relativeTo workingDirectory: String? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        var expanded = expandTilde(rawPath, homeDirectory: homeDirectory)
        guard !expanded.isEmpty else { return "" }

        if !expanded.hasPrefix("/") {
            let base = workingDirectory.map { expandTilde($0, homeDirectory: homeDirectory) } ?? ""
            let directory = base.isEmpty ? FileManager.default.currentDirectoryPath : base
            expanded = directory + "/" + expanded
        }

        return resolveNearestExistingAncestor(expanded)
    }

    /// Returns true iff `candidatePath` equals `rootPath` or lives strictly inside `rootPath/`.
    public static func isPath(
        _ candidatePath: String,
        containedInRoot rootPath: String,
        relativeTo workingDirectory: String? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> Bool {
        let canonicalCandidate = canonicalize(
            candidatePath,
            relativeTo: workingDirectory,
            homeDirectory: homeDirectory
        )
        let canonicalRoot = canonicalize(
            rootPath,
            relativeTo: nil,
            homeDirectory: homeDirectory
        )
        guard !canonicalCandidate.isEmpty, !canonicalRoot.isEmpty else { return false }
        if canonicalRoot == "/" { return canonicalCandidate.hasPrefix("/") }
        return canonicalCandidate == canonicalRoot || canonicalCandidate.hasPrefix(canonicalRoot + "/")
    }

    public static func matchesAnyPattern(
        path rawPath: String,
        patterns: [String],
        relativeTo workingDirectory: String? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> Bool {
        let canonicalPath = canonicalize(rawPath, relativeTo: workingDirectory, homeDirectory: homeDirectory)
        guard !canonicalPath.isEmpty else { return false }
        return patterns.contains { pattern in
            matchesPattern(pattern, canonicalPath: canonicalPath, homeDirectory: homeDirectory)
        }
    }

    public static func matchesPattern(
        _ rawPattern: String,
        canonicalPath: String,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> Bool {
        let trimmed = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }

        // Directory subtree prefix patterns: "~/.ssh/**" or "/Library/LaunchAgents/**" or "**/foo/**"
        if trimmed.hasSuffix("/**") && !trimmed.hasPrefix("**/") {
            let prefixRaw = String(trimmed.dropLast(3))
            let canonicalPrefix = canonicalize(prefixRaw, homeDirectory: homeDirectory)
            return canonicalPath == canonicalPrefix || canonicalPath.hasPrefix(canonicalPrefix + "/")
        }

        if trimmed.hasPrefix("**/") {
            let subPattern = String(trimmed.dropFirst(3))
            if subPattern.hasSuffix("/**") {
                let inner = String(subPattern.dropLast(3))
                return canonicalPath.contains("/" + inner + "/") || canonicalPath.hasSuffix("/" + inner)
            }
            if subPattern.contains("/") {
                let regex = wildcardRegex(for: "*/" + subPattern)
                return matchesRegex(regex, value: canonicalPath)
            }
            let filename = URL(fileURLWithPath: canonicalPath).lastPathComponent
            let regex = wildcardRegex(for: subPattern)
            return matchesRegex(regex, value: filename)
        }

        if trimmed.hasPrefix("~/") || trimmed.hasPrefix("/") {
            let expanded = expandTilde(trimmed, homeDirectory: homeDirectory)
            let parentDir = canonicalize(
                URL(fileURLWithPath: expanded).deletingLastPathComponent().path,
                homeDirectory: homeDirectory
            )
            let tail = URL(fileURLWithPath: expanded).lastPathComponent
            let resolvedPattern = parentDir == "/" ? "/\(tail)" : "\(parentDir)/\(tail)"
            if !resolvedPattern.contains("*") && !resolvedPattern.contains("?") {
                return canonicalPath == canonicalize(expanded, homeDirectory: homeDirectory)
            }
            return matchesRegex(wildcardRegex(for: resolvedPattern), value: canonicalPath)
        }

        let filename = URL(fileURLWithPath: canonicalPath).lastPathComponent
        return matchesRegex(wildcardRegex(for: trimmed), value: filename)
    }

    private static func resolveNearestExistingAncestor(_ path: String) -> String {
        // POSIX resolves a symlink before applying a following ".." component.
        var current = path[...]
        var missingComponents: [Substring] = []
        while true {
            if let resolved = realpath(String(current), nil) {
                defer { free(resolved) }
                let physicalPath = String(cString: resolved)
                if missingComponents.isEmpty { return physicalPath }
                let suffix = missingComponents.reversed().joined(separator: "/")
                return URL(fileURLWithPath: physicalPath + "/" + suffix).standardizedFileURL.path
            }
            guard errno == ENOENT || errno == ENOTDIR,
                  current != "/", let separator = current.lastIndex(of: "/") else { break }
            let component = current[current.index(after: separator)...]
            if !component.isEmpty { missingComponents.append(component) }
            current = separator == current.startIndex ? "/"[...] : current[..<separator]
        }
        return URL(fileURLWithPath: path).standardizedFileURL.path
    }

    private static func wildcardRegex(for pattern: String) -> String {
        var regex = "^"
        var index = pattern.startIndex
        while index < pattern.endIndex {
            let ch = pattern[index]
            if ch == "*" {
                let next = pattern.index(after: index)
                if next < pattern.endIndex, pattern[next] == "*" {
                    regex += ".*"
                    index = pattern.index(after: next)
                    continue
                }
                regex += "[^/]*"
            } else if ch == "?" {
                regex += "[^/]"
            } else if "\\^$.|+()[]{}".contains(ch) {
                regex += "\\\(ch)"
            } else {
                regex.append(ch)
            }
            index = pattern.index(after: index)
        }
        regex += "$"
        return regex
    }

    private static func matchesRegex(_ pattern: String, value: String) -> Bool {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
            return false
        }
        let range = NSRange(value.startIndex..<value.endIndex, in: value)
        return regex.firstMatch(in: value, options: [], range: range) != nil
    }
}
