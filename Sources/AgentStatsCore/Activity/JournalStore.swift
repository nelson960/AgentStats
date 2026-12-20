import Foundation

/// User-only (`0700`/`0600`) versioned daily JSONL journal for non-hook events
/// (process observations, socket telemetry, security incidents, user controls)
/// and shared retention management alongside daily hook spools.
public final class JournalStore: @unchecked Sendable {
    public let directoryURL: URL
    private let encoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = SpoolPaths.encodeDate
        return enc
    }()

    public init(directoryURL: URL = SecureStorage.journalDirectory()) {
        self.directoryURL = directoryURL
    }

    public func journalFileURL(for date: Date = Date()) -> URL {
        SpoolPaths.spoolFileURL(for: date, in: directoryURL)
    }

    public func append(_ record: JournalRecord) throws {
        try appendBatch([record])
    }

    public func appendBatch(_ records: [JournalRecord]) throws {
        var grouped: [URL: [Data]] = [:]
        for record in records {
            let url = journalFileURL(for: record.timestamp)
            grouped[url, default: []].append(try encoder.encode(record))
        }
        for (fileURL, lines) in grouped {
            try SecureStorage.appendJSONLines(lines, to: fileURL)
        }
    }

    public static let defaultRetentionDays = HistoryStore.defaultDetailedRetentionDays
    public static let defaultMaxTotalBytes: UInt64 = 512 * 1024 * 1024

    public func prune(retentionDays: Int = defaultRetentionDays, maxTotalBytes: UInt64 = defaultMaxTotalBytes) {
        Self.pruneDirectory(directoryURL, retentionDays: retentionDays, maxTotalBytes: maxTotalBytes)
    }

    public func clearAll() throws {
        let fm = FileManager.default
        let files: [URL]
        do {
            files = try fm.contentsOfDirectory(at: directoryURL, includingPropertiesForKeys: nil)
        } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError {
            return
        }
        for url in files where url.pathExtension == "jsonl" {
            try fm.removeItem(at: url)
        }
    }

    public static func pruneDirectory(
        _ directory: URL,
        retentionDays: Int = defaultRetentionDays,
        maxAge: TimeInterval? = nil,
        maxTotalBytes: UInt64? = defaultMaxTotalBytes,
        canRemove: (URL) -> Bool = { _ in true }
    ) {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }

        let ageSeconds = maxAge ?? Double(max(1, retentionDays)) * 86_400
        let cutoff = Date().addingTimeInterval(-ageSeconds)
        var surviving: [(url: URL, modified: Date, size: UInt64)] = []

        for url in files where url.pathExtension == "jsonl" {
            let values = try? url.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey])
            guard let modified = values?.contentModificationDate else { continue }
            let size = UInt64(max(0, values?.fileSize ?? 0))
            if modified < cutoff && canRemove(url) {
                try? fm.removeItem(at: url)
            } else if maxTotalBytes != nil {
                surviving.append((url, modified, size))
            }
        }

        // Enforce bounded total size oldest-first if disk budget is exceeded
        guard let maxTotalBytes else { return }
        var totalSize = surviving.reduce(UInt64(0)) { $0 + $1.size }
        if totalSize > maxTotalBytes {
            for item in surviving.sorted(by: { $0.modified < $1.modified }) where totalSize > maxTotalBytes && canRemove(item.url) {
                do {
                    try fm.removeItem(at: item.url)
                    totalSize = totalSize >= item.size ? (totalSize - item.size) : 0
                } catch {
                    // Keep the remaining byte count accurate when removal fails.
                    continue
                }
            }
        }
    }
}
