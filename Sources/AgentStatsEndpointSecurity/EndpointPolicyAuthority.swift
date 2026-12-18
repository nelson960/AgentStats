import AgentStatsCore
import Darwin
import Foundation
import OSLog

/// The system extension owns the authoritative files. The GUI's Guard JSON is a hook projection.
final class EndpointPolicyAuthority: @unchecked Sendable {
    private let root = URL(fileURLWithPath: "/private/var/db/com.agentstats.app", isDirectory: true)
    private let lock = NSLock()
    private var policies: [uid_t: OSFileAuthorizationPolicy] = [:]
    private let logger = Logger(subsystem: SystemExtensionConstants.esBundleID, category: "policy")

    private func store(for uid: uid_t) throws -> GuardPolicyStore {
        guard geteuid() == 0, uid != 0 else { throw CocoaError(.fileWriteNoPermission) }
        try SecureStorage.ensureUserOnlyDirectory(root)
        let directory = root.appendingPathComponent(String(uid), isDirectory: true)
        try SecureStorage.ensureUserOnlyDirectory(directory)
        return GuardPolicyStore(rootDirectory: directory)
    }

    private func homeDirectory(for uid: uid_t) throws -> URL {
        var entry = passwd()
        var found: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 32_768)
        let result = getpwuid_r(uid, &entry, &buffer, buffer.count, &found)
        guard result == 0, found != nil, let path = entry.pw_dir else { throw CocoaError(.fileReadNoPermission) }
        let home = String(cString: path)
        guard home.hasPrefix("/"), home != "/" else { throw CocoaError(.fileReadInvalidFileName) }
        return URL(fileURLWithPath: home, isDirectory: true)
    }

    func restore() {
        guard FileManager.default.fileExists(atPath: root.path) else { return }
        do {
            try SecureStorage.ensureUserOnlyDirectory(root)
            let directories = try FileManager.default.contentsOfDirectory(atPath: root.path)
            var restored: [uid_t: OSFileAuthorizationPolicy] = [:]
            for name in directories.sorted() {
                guard let uid = uid_t(name), uid != 0 else { continue }
                do {
                    if let policy = try store(for: uid).loadExisting() {
                        restored[uid] = OSFileAuthorizationPolicy(policy: policy, homeDirectory: try homeDirectory(for: uid))
                    }
                } catch {
                    logger.error("Unable to restore protected policy for UID \(uid): \(error.localizedDescription, privacy: .public)")
                }
            }
            lock.withLock { policies = restored }
        } catch {
            logger.error("Protected policy directory unavailable: \(error.localizedDescription, privacy: .public)")
        }
    }

    func read(for uid: uid_t) throws -> GuardPolicySnapshot? {
        try store(for: uid).loadExisting()
    }

    func commit(_ update: ESProtectedPolicyUpdate, for uid: uid_t) throws -> GuardPolicySnapshot {
        let home = try homeDirectory(for: uid)
        // Serialize persistence and in-memory publication so an older commit cannot replace newer enforcement.
        return try lock.withLock {
            let saved = try store(for: uid).commitAuthoritative(update.policy, expectedVersion: update.expectedVersion)
            policies[uid] = OSFileAuthorizationPolicy(policy: saved, homeDirectory: home)
            return saved
        }
    }

    func snapshot() -> [uid_t: OSFileAuthorizationPolicy] {
        lock.withLock { policies }
    }
}
