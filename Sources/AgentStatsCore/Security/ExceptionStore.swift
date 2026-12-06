import Foundation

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

    public func remove(id: String) {
        guard Self.isValidIdentifier(id) else { return }
        try? withCrossProcessLock {
            let fileURL = exceptionsDirectory.appendingPathComponent("\(id).json")
            try? FileManager.default.removeItem(at: fileURL)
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
        // An exception cannot be granted without holding the cross-process lock.
        try? withCrossProcessLock {
            let active = pruneAndLoadLocked(now: now)
            guard !active.isEmpty else { return nil }

            let canonicalCandidates = candidateResources
                .filter { !$0.isEmpty }
                .map { operation == .mcp || operation == .network
                    ? $0 : ProtectedPaths.canonicalize($0, relativeTo: workspacePath, homeDirectory: homeDirectory) }

            for record in active {
                guard record.agent == agent, record.operation == operation,
                      let expectedSession = record.sessionID, !expectedSession.isEmpty, expectedSession == sessionID,
                      let expectedRule = record.ruleID, matchedRuleIDs.contains(expectedRule),
                      canonicalCandidates.contains(record.resourcePath) else { continue }

                if record.oneTimeUse {
                    let fileURL = exceptionsDirectory.appendingPathComponent("\(record.exceptionID).json")
                    try FileManager.default.removeItem(at: fileURL)
                }

                return ScopedExceptionMatch(
                    exceptionID: record.exceptionID,
                    sessionID: record.sessionID,
                    operation: record.operation,
                    resourcePath: record.resourcePath,
                    ruleID: record.ruleID,
                    oneTimeUse: record.oneTimeUse
                )
            }

            return nil
        }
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
