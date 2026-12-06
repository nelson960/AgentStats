import Foundation
import Darwin

/// Kernel-managed process liveness lock (`app-live.lock`).
///
/// While `AgentStats.app` is running, it holds a shared BSD `flock` (`LOCK_SH`) on
/// `app-live.lock`. Because `flock` locks belong to the open file description, macOS
/// releases them automatically when the app exits—including on force-quit (`SIGKILL`) or crash.
///
/// `event-forwarder` probes with `flock(LOCK_EX | LOCK_NB)`: if `EWOULDBLOCK` is returned,
/// an `AgentStats` app instance is alive; if `LOCK_EX` succeeds (or the lock file does not exist),
/// no app instance is alive and `event-forwarder` stays strictly non-blocking.
public final class AppLivenessLease: @unchecked Sendable {
    public let lockFileURL: URL
    private let lock = NSLock()
    private var fileDescriptor: Int32

    private init(lockFileURL: URL, fileDescriptor: Int32) {
        self.lockFileURL = lockFileURL
        self.fileDescriptor = fileDescriptor
    }

    deinit {
        release()
    }

    /// Prevents shutdown from releasing the lease during a pending emergency policy write.
    func whileActive<T>(_ work: () throws -> T) throws -> T {
        try lock.withLock {
            guard fileDescriptor >= 0 else {
                throw CocoaError(.userCancelled, userInfo: [NSLocalizedDescriptionKey: "Agent Guard is shutting down."])
            }
            return try work()
        }
    }

    /// Acquires a shared liveness lock in `rootDirectory` (created `0o700` if needed).
    public static func acquire(rootDirectory: URL = SecureStorage.defaultRootDirectory()) throws -> AppLivenessLease {
        try acquire(at: SecureStorage.appLiveLockURL(root: rootDirectory), mode: LOCK_SH)
    }

    public static func acquireAppInstance(rootDirectory: URL = SecureStorage.defaultRootDirectory()) throws -> AppLivenessLease {
        try acquire(at: rootDirectory.appendingPathComponent("app-instance.lock"), mode: LOCK_EX)
    }

    private static func acquire(at lockURL: URL, mode: Int32) throws -> AppLivenessLease {
        try SecureStorage.ensureUserOnlyDirectory(lockURL.deletingLastPathComponent())
        let fd = open(lockURL.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(errno),
                userInfo: [NSFilePathErrorKey: lockURL.path]
            )
        }
        do {
            try SecureStorage.validateUserFile(fd, at: lockURL)
        } catch {
            close(fd)
            throw error
        }

        if flock(fd, mode | LOCK_NB) != 0 {
            let err = errno
            close(fd)
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(err),
                userInfo: [NSFilePathErrorKey: lockURL.path]
            )
        }

        return AppLivenessLease(lockFileURL: lockURL, fileDescriptor: fd)
    }

    /// Explicitly releases the liveness lock (also invoked automatically on `deinit` or process exit).
    public func release() {
        lock.withLock {
            guard fileDescriptor >= 0 else { return }
            _ = flock(fileDescriptor, LOCK_UN)
            close(fileDescriptor)
            fileDescriptor = -1
        }
    }
}

public enum AppLivenessLock {
    /// Returns `true` iff at least one live process currently holds a shared lock on `app-live.lock`.
    public static func isAppLive(in rootDirectory: URL = SecureStorage.defaultRootDirectory()) -> Bool {
        let lockURL = SecureStorage.appLiveLockURL(root: rootDirectory)
        let fd = open(lockURL.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            return false
        }
        defer { close(fd) }
        guard (try? SecureStorage.validateUserFile(fd, at: lockURL)) != nil else { return false }

        if flock(fd, LOCK_EX | LOCK_NB) == 0 {
            _ = flock(fd, LOCK_UN)
            return false
        }
        return errno == EWOULDBLOCK || errno == EAGAIN
    }
}
