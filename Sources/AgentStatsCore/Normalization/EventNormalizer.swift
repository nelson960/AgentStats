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
    public static var defaultSpoolDirectory: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport.appendingPathComponent("AgentStats/spool", isDirectory: true)
    }

    public static func spoolFileURL(for date: Date = Date(), in directory: URL = defaultSpoolDirectory) -> URL {
        let df = DateFormatter()
        df.calendar = Calendar(identifier: .gregorian)
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        return directory.appendingPathComponent("\(df.string(from: date)).jsonl", isDirectory: false)
    }

    /// Removes daily spool files older than `retentionDays` to keep local storage bounded.
    public static func pruneOldSpoolFiles(in directory: URL = defaultSpoolDirectory, retentionDays: Int = 7) {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }
        let cutoff = Date().addingTimeInterval(-Double(retentionDays) * 86_400)
        for url in files where url.pathExtension == "jsonl" {
            if let values = try? url.resourceValues(forKeys: [.contentModificationDateKey]),
               let modified = values.contentModificationDate,
               modified < cutoff {
                try? fm.removeItem(at: url)
            }
        }
    }
}
