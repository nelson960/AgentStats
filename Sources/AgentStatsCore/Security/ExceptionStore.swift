import Foundation
import Darwin

public struct ScopedExceptionRecord: Codable, Equatable, Identifiable, Sendable {
    public let exceptionID: String
    public var id: String { exceptionID }
    public let agent: AgentKind?
    public let sessionID: String?
    public let operation: RuleOperation?
    public let resourcePath: String
    public let ruleID: String?
    public let createdAt: Date
    public let expiresAt: Date
    public let oneTimeUse: Bool

    public init(
        exceptionID: String = UUID().uuidString,
        agent: AgentKind? = nil,
        sessionID: String? = nil,
        operation: RuleOperation? = nil,
        resourcePath: String,
        ruleID: String? = nil,
        createdAt: Date = Date(),
        expiresAt: Date,
        oneTimeUse: Bool
    ) {
        self.exceptionID = exceptionID
        self.agent = agent
        self.sessionID = sessionID
        self.operation = operation
        self.resourcePath = operation == .mcp || operation == .network
            ? resourcePath : ProtectedPaths.canonicalize(resourcePath)
        self.ruleID = ruleID
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.oneTimeUse = oneTimeUse
    }
}

/// Cross-process atomic store for temporary scoped exceptions (`0o700` dir, `0o600` files).
/// Uses an advisory POSIX `flock` file lock so concurrent hook invocations cannot double-consume one-time exceptions.
public final class ExceptionStore: @unchecked Sendable {
    public let rootDirectory: URL
    public let exceptionsDirectory: URL
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }()
    private let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()

    public init(rootDirectory: URL = SecureStorage.defaultRootDirectory()) {
        self.rootDirectory = rootDirectory
        self.exceptionsDirectory = SecureStorage.exceptionsDirectory(root: rootDirectory)
    }

    @discardableResult
    public func add(_ record: ScopedExceptionRecord) throws -> ScopedExceptionRecord {
        guard Self.isValidIdentifier(record.exceptionID) else { throw CocoaError(.fileWriteInvalidFileName) }
        return try withCrossProcessLock {
            let fileURL = exceptionsDirectory.appendingPathComponent("\(record.exceptionID).json")
            let data = try encoder.encode(record)
            try SecureStorage.writeUserOnlyFile(data, to: fileURL)
            return record
        }
    }

    public func listActive(now: Date = Date()) -> [ScopedExceptionRecord] {
        (try? withCrossProcessLock {
            pruneAndLoadLocked(now: now).filter {
                $0.agent != nil && $0.operation != nil && $0.sessionID?.isEmpty == false && $0.ruleID?.isEmpty == false
            }
        }) ?? []
    }

    public func revoke(id: String) throws {
        try remove(id: id)
    }

    public func remove(id: String) throws {
        guard Self.isValidIdentifier(id) else {
            throw CocoaError(.fileNoSuchFile, userInfo: [NSLocalizedDescriptionKey: "Invalid exception identifier."])
        }
        try withCrossProcessLock {
            let fileURL = exceptionsDirectory.appendingPathComponent("\(id).json")
            guard FileManager.default.fileExists(atPath: fileURL.path) else { return }
            try FileManager.default.removeItem(at: fileURL)
        }
    }

    public func invalidateSession(sessionID: String, agent: AgentKind? = nil) throws {
        guard !sessionID.isEmpty else { return }
        try withCrossProcessLock {
            let active = pruneAndLoadLocked(now: Date())
            var firstError: Error?
            for record in active where record.sessionID == sessionID && (agent == nil || record.agent == agent) {
                let fileURL = exceptionsDirectory.appendingPathComponent("\(record.exceptionID).json")
                if FileManager.default.fileExists(atPath: fileURL.path) {
                    do {
                        try FileManager.default.removeItem(at: fileURL)
                    } catch {
                        firstError = firstError ?? error
                    }
                }
            }
            if let firstError { throw firstError }
        }
    }

    public func clearAll() {
        try? withCrossProcessLock {
            let fm = FileManager.default
            guard let files = try? fm.contentsOfDirectory(at: exceptionsDirectory, includingPropertiesForKeys: nil) else {
                return
            }
            for url in files where url.pathExtension == "json" {
                try? fm.removeItem(at: url)
            }
        }
    }

    /// Finds an active scoped exception matching the candidate request.
    /// If `oneTimeUse == true`, atomically removes the exception inside the cross-process lock before returning it.
    public func consumeMatchingException(
        agent: AgentKind,
        sessionID: String?,
        operation: RuleOperation,
        candidateResources: [String],
        matchedRuleIDs: Set<String> = [],
        workspacePath: String? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        now: Date = Date()
    ) -> ScopedExceptionMatch? {
        guard let ruleID = matchedRuleIDs.first, !candidateResources.isEmpty else { return nil }
        for resource in candidateResources where !resource.isEmpty {
            if let matches = consumeMatchingExceptionsAtomic(
                [(ruleID: ruleID, resource: resource, operation: operation)],
                agent: agent,
                sessionID: sessionID,
                workspacePath: workspacePath,
                homeDirectory: homeDirectory,
                now: now
            ), let first = matches.first {
                return first
            }
        }
        return nil
    }

    /// All-or-nothing atomic verification & consumption across multiple overlapping rule matches.
    /// Never consumes any one-time exception if another required rule lacks an active exception.
    public func consumeMatchingExceptionsAtomic(
        _ requirements: [(ruleID: String, resource: String, operation: RuleOperation)],
        agent: AgentKind,
        sessionID: String?,
        workspacePath: String? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        now: Date = Date()
    ) -> [ScopedExceptionMatch]? {
        guard !requirements.isEmpty, let sessionID, !sessionID.isEmpty, hasAnyExceptionFilesFast() else {
            return nil
        }
        return try? withCrossProcessLock {
            let active = pruneAndLoadLocked(now: now)
            guard !active.isEmpty else { return nil }

            var matchedRecords: [ScopedExceptionRecord] = []
            for req in requirements {
                let canonicalResource = req.operation == .mcp || req.operation == .network
                    ? req.resource
                    : ProtectedPaths.canonicalize(req.resource, relativeTo: workspacePath, homeDirectory: homeDirectory)
                guard let record = active.first(where: { rec in
                    rec.agent == agent &&
                    rec.operation == req.operation &&
                    rec.sessionID == sessionID &&
                    rec.ruleID == req.ruleID &&
                    rec.resourcePath == canonicalResource
                }) else {
                    return nil
                }
                if !matchedRecords.contains(where: { $0.exceptionID == record.exceptionID }) {
                    matchedRecords.append(record)
                }
            }

            var consumedResults: [ScopedExceptionMatch] = []
            for record in matchedRecords {
                if record.oneTimeUse {
                    let fileURL = exceptionsDirectory.appendingPathComponent("\(record.exceptionID).json")
                    try FileManager.default.removeItem(at: fileURL)
                }
                consumedResults.append(ScopedExceptionMatch(
                    exceptionID: record.exceptionID,
                    sessionID: record.sessionID,
                    operation: record.operation,
                    resourcePath: record.resourcePath,
                    ruleID: record.ruleID,
                    oneTimeUse: record.oneTimeUse
                ))
            }
            return consumedResults
        }
    }

    private func hasAnyExceptionFilesFast() -> Bool {
        guard let dir = opendir(exceptionsDirectory.path) else { return false }
        defer { closedir(dir) }
        while let entry = readdir(dir) {
            let name = withUnsafeBytes(of: entry.pointee.d_name) { ptr in
                String(cString: ptr.baseAddress!.assumingMemoryBound(to: CChar.self))
            }
            if name.hasSuffix(".json") { return true }
        }
        return false
    }

    private func pruneAndLoadLocked(now: Date) -> [ScopedExceptionRecord] {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(
            at: exceptionsDirectory,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }

        var active: [ScopedExceptionRecord] = []
        for url in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) where url.pathExtension == "json" {
            guard let data = try? SecureStorage.readUserFile(url, maximumBytes: 16_384),
                  let record = try? decoder.decode(ScopedExceptionRecord.self, from: data),
                  Self.isValidIdentifier(record.exceptionID),
                  url.lastPathComponent == "\(record.exceptionID).json" else {
                try? fm.removeItem(at: url)
                continue
            }
            if record.expiresAt <= now {
                try? fm.removeItem(at: url)
            } else {
                active.append(record)
            }
        }
        return active
    }

    private static func isValidIdentifier(_ id: String) -> Bool {
        !id.isEmpty && id.utf8.count <= 80 &&
            id.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95 }
    }

    private func withCrossProcessLock<T>(_ body: () throws -> T) throws -> T {
        try SecureStorage.withExclusiveFileLock(at: exceptionsDirectory.appendingPathComponent(".exceptions.lock"), body)
    }
}
