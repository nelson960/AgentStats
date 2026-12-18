import Foundation

public enum EventNormalizer {
    private static let claudeAdapter = ClaudeCodeAdapter()
    private static let codexAdapter = CodexAdapter()
    private static let antigravityAdapter = AntigravityAdapter()

    public static func normalize(
        agent: AgentKind,
        hookEventHint: String?,
        jsonData: Data,
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        guard !jsonData.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            return nil
        }
        return normalize(agent: agent, hookEventHint: hookEventHint, json: json, receivedAt: receivedAt)
    }

    public static func normalize(
        agent: AgentKind,
        hookEventHint: String?,
        json: [String: Any],
        receivedAt: Date = Date()
    ) -> HookEnvelope? {
        switch agent {
        case .claudeCode:
            return claudeAdapter.normalizeHookPayload(json, hookEventHint: hookEventHint, receivedAt: receivedAt)
        case .codex:
            return codexAdapter.normalizeHookPayload(json, hookEventHint: hookEventHint, receivedAt: receivedAt)
        case .antigravity:
            return antigravityAdapter.normalizeHookPayload(json, hookEventHint: hookEventHint, receivedAt: receivedAt)
        case .other:
            return claudeAdapter.normalizeHookPayload(json, hookEventHint: hookEventHint, receivedAt: receivedAt)
        }
    }
}

public enum SpoolPaths {
    private static let timestampFormat = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    private static let wholeSecondFormat = Date.ISO8601FormatStyle()

    public static let encodeDate: JSONEncoder.DateEncodingStrategy = .custom { date, encoder in
        var value = encoder.singleValueContainer()
        try value.encode(timestampFormat.format(date))
    }

    public static let decodeDate: JSONDecoder.DateDecodingStrategy = .custom { decoder in
        let value = try decoder.singleValueContainer()
        let text = try value.decode(String.self)
        return try parseTimestamp(text)
    }

    static func parseTimestamp(_ text: String) throws -> Date {
        if let date = try? timestampFormat.parse(text) { return date }
        return try wholeSecondFormat.parse(text)
    }

    public static var defaultSpoolDirectory: URL {
        SecureStorage.spoolDirectory()
    }

    public static func spoolFileURL(for date: Date = Date(), in directory: URL = defaultSpoolDirectory) -> URL {
        directory.appendingPathComponent("\(dayKey(for: date)).jsonl", isDirectory: false)
    }

    static func dayKey(for date: Date) -> String {
        let calendar = Calendar(identifier: .gregorian)
        let parts = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", parts.year ?? 0, parts.month ?? 0, parts.day ?? 0)
    }

    /// Approved 48-hour post-ingestion hook spool retention and bounded spool directory ceiling.
    public static let defaultSpoolRetentionHours = 48
    public static let defaultMaxSpoolBytes: UInt64 = 128 * 1024 * 1024

    /// Removes daily spool files older than `maxAgeHours` (default 48h) and enforces a byte cap.
    public static func pruneOldSpoolFiles(
        in directory: URL = defaultSpoolDirectory,
        maxAgeHours: Int = defaultSpoolRetentionHours,
        maxTotalBytes: UInt64 = defaultMaxSpoolBytes
    ) {
        JournalStore.pruneDirectory(
            directory,
            maxAge: TimeInterval(max(1, maxAgeHours)) * 3600,
            maxTotalBytes: maxTotalBytes
        )
    }
}
