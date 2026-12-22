import Foundation
import Darwin

/// User-only (`0700` directory / `0600` file) storage paths and atomic write helpers
/// for AgentStats spools, journals, guard policies, SQLite history, and scoped exceptions.
public enum SecureStorage {
    public static func defaultRootDirectory(fileManager: FileManager = .default) -> URL {
        let appSupport = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fileManager.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport.appendingPathComponent("AgentStats", isDirectory: true)
    }

    public static func spoolDirectory(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("spool", isDirectory: true)
    }

    public static func journalDirectory(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("journal", isDirectory: true)
    }

    public static func backupsDirectory(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("backups", isDirectory: true)
    }

    public static func exceptionsDirectory(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("exceptions", isDirectory: true)
    }

    public static func guardConfigURL(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("guard-config.json", isDirectory: false)
    }

    public static func guardProtectMarkerURL(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("guard-protect.enabled", isDirectory: false)
    }

    public static func appLiveLockURL(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("app-live.lock", isDirectory: false)
    }

    public static func historyDatabaseURL(root: URL = defaultRootDirectory()) -> URL {
        root.appendingPathComponent("history.sqlite", isDirectory: false)
    }

    /// Creates a directory (and missing parents under AgentStats root) with `0700` permissions.
    public static func ensureUserOnlyDirectory(_ url: URL, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let fd = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw fileError(url) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw fileError(url) }
        guard info.st_uid == geteuid() else { throw fileError(url, code: EPERM) }
        if info.st_mode & 0o777 != 0o700, fchmod(fd, 0o700) != 0 { throw fileError(url) }
    }

    public static func readUserFile(_ url: URL, maximumBytes: Int) throws -> Data {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw fileError(url) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        let info = try validateUserFile(fd, at: url)
        guard info.st_size <= maximumBytes else { throw fileError(url, code: EFBIG) }
        let data = try handle.read(upToCount: maximumBytes + 1) ?? Data()
        guard data.count <= maximumBytes else { throw fileError(url, code: EFBIG) }
        return data
    }

    static func withExclusiveFileLock<T>(
        at url: URL,
        timeoutNanoseconds: UInt64 = 100_000_000,
        _ body: () throws -> T
    ) throws -> T {
        try ensureUserOnlyDirectory(url.deletingLastPathComponent())
        let fd = open(url.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw fileError(url) }
        defer { close(fd) }
        try validateUserFile(fd, at: url)
        try acquireExclusiveLock(fd, at: url, timeoutNanoseconds: timeoutNanoseconds)
        return try body()
    }

    @discardableResult
    static func validateUserFile(_ fd: Int32, at url: URL) throws -> stat {
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw fileError(url) }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1 else {
            throw fileError(url, code: EPERM)
        }
        return info
    }

    private static func acquireExclusiveLock(
        _ fd: Int32,
        at url: URL,
        timeoutNanoseconds: UInt64 = 100_000_000
    ) throws {
        let deadline = DispatchTime.now().uptimeNanoseconds + timeoutNanoseconds
        while flock(fd, LOCK_EX | LOCK_NB) != 0 {
            let lockErrno = errno
            guard (lockErrno == EWOULDBLOCK || lockErrno == EINTR), DispatchTime.now().uptimeNanoseconds < deadline else {
                throw fileError(url, code: lockErrno)
            }
            usleep(1_000)
        }
    }

    public static func appendJSONLines(_ lines: [Data], to url: URL) throws {
        guard !lines.isEmpty else { return }
        try withJournalWriteLock(in: url.deletingLastPathComponent()) {
            try appendLocked(lines, to: url)
        }
    }

    static func withJournalWriteLock<T>(in directory: URL, _ body: () throws -> T) throws -> T {
        try withExclusiveFileLock(at: directory.appendingPathComponent(".write.lock"), body)
    }

    private static func appendLocked(_ lines: [Data], to url: URL) throws {
        let fd = open(url.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw fileError(url) }
        defer { close(fd) }
        try validateUserFile(fd, at: url)
        try acquireExclusiveLock(fd, at: url)
        var info = stat()
        // An oversized journal must remain readable without unbounded disk growth.
        guard fstat(fd, &info) == 0 else { throw fileError(url) }
        if info.st_mode & 0o777 != 0o600, fchmod(fd, 0o600) != 0 { throw fileError(url) }
        let totalBytes = lines.reduce(0) { $0 + $1.count + 1 }
        guard info.st_size <= 128 * 1024 * 1024 - totalBytes else { throw fileError(url, code: EFBIG) }
        var payload = Data(capacity: totalBytes)
        for line in lines {
            payload.append(line)
            payload.append(0x0A)
        }
        do {
            try writeAll(payload, fd: fd, url: url)
        } catch {
            guard ftruncate(fd, info.st_size) == 0 else { throw fileError(url) }
            throw error
        }
    }

    private static func fileError(_ url: URL, code: Int32 = errno) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: [NSFilePathErrorKey: url.path])
    }

    private static func writeAll(_ data: Data, fd: Int32, url: URL) throws {
        try data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let written = write(fd, base.advanced(by: offset), data.count - offset)
                if written < 0, errno == EINTR { continue }
                guard written > 0 else { throw fileError(url, code: written == 0 ? EIO : errno) }
                offset += written
            }
        }
    }

    /// Atomically writes a file and restricts permissions to owner read/write (`0600`).
    public static func writeUserOnlyFile(_ data: Data, to url: URL, fileManager: FileManager = .default) throws {
        let dir = url.deletingLastPathComponent()
        try ensureUserOnlyDirectory(dir, fileManager: fileManager)

        let tmpURL = dir.appendingPathComponent(".\(url.lastPathComponent).tmp.\(UUID().uuidString)")
        let fd = open(tmpURL.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSFilePathErrorKey: tmpURL.path])
        }

        defer { close(fd) }
        do {
            try writeAll(data, fd: fd, url: url)
        } catch {
            try? fileManager.removeItem(at: tmpURL)
            throw error
        }

        if rename(tmpURL.path, url.path) != 0 {
            let err = errno
            try? fileManager.removeItem(at: tmpURL)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [NSFilePathErrorKey: url.path])
        }
    }

    /// Restricts an existing file (such as SQLite `.sqlite`, `-wal`, `-shm`) to `0600`.
    public static func enforceUserOnlyFilePermissions(at url: URL) {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return }
        defer { close(fd) }
        var info = stat()
        if fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1, info.st_uid == geteuid(),
           info.st_mode & 0o777 != 0o600 {
            _ = fchmod(fd, 0o600)
        }
    }
}
