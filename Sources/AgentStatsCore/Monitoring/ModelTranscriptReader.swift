import Darwin
import Foundation

public enum ModelTranscriptReader {
    private static let maxTailBytes = 256 * 1024
    private static let resourceKeys: Set<URLResourceKey> = [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .contentModificationDateKey]

    public static func latest(in home: URL, for agent: AgentKind, now: Date = Date()) -> HookEnvelope? {
        guard agent == .claudeCode || agent == .antigravity else { return nil }
        let claude = agent == .claudeCode
        let root = home.appendingPathComponent(claude ? ".claude/projects" : ".gemini/antigravity/brain")
        let directories = children(of: root)
            .filter { properties($0)?.isDirectory == true }
            .sorted { modified($0) > modified($1) }
            .prefix(24)
        let transcripts = directories.flatMap { directory -> [URL] in
            if claude {
                return children(of: directory).filter { $0.pathExtension == "jsonl" }
            }
            let generated = directory.appendingPathComponent(".system_generated")
            let logs = generated.appendingPathComponent("logs")
            guard properties(generated)?.isDirectory == true, properties(logs)?.isDirectory == true else { return [] }
            return [logs.appendingPathComponent("transcript.jsonl")]
        }
        let cutoff = now.addingTimeInterval(-7 * 86_400)
        let candidates = transcripts.compactMap { url -> (URL, Date)? in
            guard let values = properties(url), values.isRegularFile == true,
                  let date = values.contentModificationDate, date >= cutoff else { return nil }
            return (url, date)
        }.sorted { $0.1 > $1.1 }
        return candidates.prefix(4).compactMap { read($0.0, agent: agent, modifiedAt: $0.1) }
            .filter { $0.receivedAt >= cutoff }.max { $0.receivedAt < $1.receivedAt }
    }

    private static func properties(_ url: URL) -> URLResourceValues? {
        guard let result = try? url.resourceValues(forKeys: resourceKeys), result.isSymbolicLink == false else { return nil }
        return result
    }

    private static func modified(_ url: URL) -> Date {
        properties(url)?.contentModificationDate ?? .distantPast
    }

    private static func children(of directory: URL) -> [URL] {
        guard properties(directory)?.isDirectory == true else { return [] }
        return (try? FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: Array(resourceKeys), options: [.skipsHiddenFiles]
        )) ?? []
    }

    private static func read(_ url: URL, agent: AgentKind, modifiedAt: Date) -> HookEnvelope? {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid() else { return nil }
        let offset = max(0, info.st_size - Int64(maxTailBytes))
        guard (try? file.seek(toOffset: UInt64(offset))) != nil,
              let data = try? file.read(upToCount: maxTailBytes) else { return nil }
        let lines = data.split(separator: 0x0A)
        let claude = agent == .claudeCode
        for line in lines.dropFirst(offset == 0 ? 0 : 1).reversed() {
            guard let row = (try? JSONSerialization.jsonObject(with: Data(line))) as? [String: Any],
                  row["type"] as? String == (claude ? "assistant" : "PLANNER_RESPONSE") else { continue }
            let payload = claude ? row["message"] as? [String: Any] ?? [:] : row
            guard let model = ReportedModel(payload["model"] as? String), model.name != "<synthetic>" else { continue }
            let session = claude ? (row["sessionId"] as? String ?? url.deletingPathExtension().lastPathComponent)
                : url.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().lastPathComponent
            let timestamp = AdapterHelpers.parseISO8601(row["timestamp"] as? String) ?? modifiedAt
            return HookEnvelope(receivedAt: timestamp, agent: agent, hookEvent: "transcript_model", phase: .modelUpdate,
                sessionID: session, model: model, source: .sessionLog)
        }
        return nil
    }
}
