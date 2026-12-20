import Darwin
import Foundation

public enum ModelTranscriptReader {
    private static let maxTailBytes = 256 * 1024
    private static let resourceKeys: Set<URLResourceKey> = [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .contentModificationDateKey]

    public static func latest(in home: URL, for agent: AgentKind, now: Date = Date()) -> HookEnvelope? {
        guard agent == .claudeCode || agent == .antigravity else { return nil }
        let claude = agent == .claudeCode
        let root = home.appendingPathComponent(claude ? ".claude/projects" : ".gemini/antigravity/brain")
        let allDirectories = children(of: root).filter { properties($0)?.isDirectory == true }
        // Antigravity can append to a transcript without changing its conversation directory's mtime.
        let directories = claude ? Array(allDirectories.sorted { modified($0) > modified($1) }.prefix(24)) : allDirectories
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

    /// Incrementally scans Claude Code (`projects/*/*.jsonl` + `subagents/*.jsonl`),
    /// Antigravity (`brain/*/.system_generated/logs/transcript.jsonl`), and optional historical Codex
    /// (`~/.codex/sessions/YYYY/MM/DD/*.jsonl`) transcripts in O(appended bytes),
    /// returning both observations and updated watermarks so callers commit watermarks atomically AFTER persistence.
    public static func scanTokenObservationsWithWatermarks(
        in home: URL,
        loadWatermark: (String) -> TokenFileWatermark?,
        now: Date = Date(),
        maxFileBytesPerScan: UInt64 = 2 * 1024 * 1024,
        retentionDays: Int = HistoryStore.defaultDetailedRetentionDays,
        includeCodexSessions: Bool = true,
        excludedCodexPaths: Set<String> = [],
        includedAgents: Set<AgentKind> = [.claudeCode, .codex, .antigravity],
        codexSessionFiles: [(url: URL, fallbackSession: String, modified: Date)]? = nil
    ) -> (observations: [ParsedTokenObservation], watermarks: [TokenFileWatermark]) {
        var observations: [ParsedTokenObservation] = []
        var updatedWatermarks: [TokenFileWatermark] = []
        let cutoff = now.addingTimeInterval(-Double(max(1, retentionDays)) * 86_400)

        if includedAgents.contains(.claudeCode) {
            let claudeRoot = home.appendingPathComponent(".claude/projects", isDirectory: true)
            var claudeFiles: [(url: URL, fallbackSession: String, modified: Date)] = []
            for projectDir in children(of: claudeRoot) where properties(projectDir)?.isDirectory == true {
                for item in children(of: projectDir) {
                    if item.pathExtension == "jsonl",
                       let vals = properties(item), vals.isRegularFile == true,
                       let mod = vals.contentModificationDate, mod >= cutoff {
                        claudeFiles.append((item, item.deletingPathExtension().lastPathComponent, mod))
                    } else if properties(item)?.isDirectory == true {
                        let subDir = item.appendingPathComponent("subagents", isDirectory: true)
                        for subFile in children(of: subDir) where subFile.pathExtension == "jsonl" {
                            if let vals = properties(subFile), vals.isRegularFile == true,
                               let mod = vals.contentModificationDate, mod >= cutoff {
                                claudeFiles.append((subFile, subFile.deletingPathExtension().lastPathComponent, mod))
                            }
                        }
                    }
                }
            }
            for entry in claudeFiles.sorted(by: { $0.modified > $1.modified }).prefix(128) {
                let res = readIncrementalJSONL(
                    url: entry.url,
                    loadWatermark: loadWatermark,
                    maxBytes: maxFileBytesPerScan
                ) { line, wm in
                    TokenNormalizer.parseClaudeJSONLLine(line, fallbackSessionID: entry.fallbackSession, watermark: &wm)
                }
                observations.append(contentsOf: res.observations)
                if let wm = res.watermark { updatedWatermarks.append(wm) }
            }
        }

        if includedAgents.contains(.antigravity) {
            let agRoot = home.appendingPathComponent(".gemini/antigravity/brain", isDirectory: true)
            let agLogs = children(of: agRoot).compactMap { directory -> (url: URL, id: String, modified: Date)? in
                guard properties(directory)?.isDirectory == true else { return nil }
                let logURL = directory.appendingPathComponent(".system_generated/logs/transcript.jsonl", isDirectory: false)
                guard let vals = properties(logURL), vals.isRegularFile == true,
                      let date = vals.contentModificationDate, date >= cutoff else { return nil }
                return (logURL, directory.lastPathComponent, date)
            }
            for entry in agLogs.sorted(by: { $0.modified > $1.modified }).prefix(64) {
                let logURL = entry.url
                let convID = entry.id
                let res = readIncrementalJSONL(
                    url: logURL,
                    loadWatermark: loadWatermark,
                    maxBytes: maxFileBytesPerScan
                ) { line, wm in
                    TokenNormalizer.parseAntigravityJSONLLine(line, conversationID: convID, watermark: &wm)
                }
                observations.append(contentsOf: res.observations)
                if let wm = res.watermark { updatedWatermarks.append(wm) }
            }
        }

        if includeCodexSessions && includedAgents.contains(.codex) {
            let codexRoot = home.appendingPathComponent(".codex/sessions", isDirectory: true)
            let codexFiles = (codexSessionFiles ?? recentCodexSessionFiles(in: codexRoot, cutoff: cutoff))
                .filter { !excludedCodexPaths.contains($0.url.resolvingSymlinksInPath().path) }
            let codexAdapter = CodexAdapter()
            for entry in codexFiles.prefix(96) {
                var ctx = CodexAdapter.SessionLogContext(sessionID: entry.fallbackSession)
                let res = readIncrementalJSONL(
                    url: entry.url,
                    loadWatermark: loadWatermark,
                    maxBytes: max(maxFileBytesPerScan, 8 * 1024 * 1024),
                    prepareContext: { wm in
                        if let saved = wm.codexContext {
                            ctx = CodexAdapter.SessionLogContext(sessionID: saved.sessionID, cwd: saved.cwd)
                            ctx.modelProvider = saved.modelProvider
                            ctx.isAuxiliary = saved.isAuxiliary
                            ctx.parentSessionID = saved.parentSessionID
                            ctx.forkedFromSessionID = saved.forkedFromSessionID
                            ctx.surface = saved.surface
                            ctx.turnID = saved.turnID
                            ctx.turnStartedAt = saved.turnStartedAt
                            ctx.turnModel = ReportedModel(saved.modelName, provider: saved.modelProvider, effort: saved.modelEffort, isAuxiliary: saved.isAuxiliary)
                        }
                    },
                    finalizeWatermark: { wm in
                        wm.codexContext = CodexWatermarkContext(
                            sessionID: ctx.sessionID,
                            cwd: ctx.cwd,
                            modelProvider: ctx.modelProvider,
                            isAuxiliary: ctx.isAuxiliary,
                            parentSessionID: ctx.parentSessionID,
                            forkedFromSessionID: ctx.forkedFromSessionID,
                            surface: ctx.surface,
                            turnID: ctx.turnID,
                            turnStartedAt: ctx.turnStartedAt,
                            modelName: ctx.turnModel?.name,
                            modelEffort: ctx.turnModel?.effort
                        )
                    }
                ) { line, wm in
                    if line.contains("\"token_count\""),
                       let data = line.data(using: .utf8),
                       let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                       (json["type"] as? String)?.lowercased() == "event_msg",
                       let payload = json["payload"] as? [String: Any],
                       (payload["type"] as? String)?.lowercased() == "token_count" {
                        let ts = AdapterHelpers.parseISO8601(json["timestamp"] as? String) ?? Date()
                        return TokenNormalizer.parseCodexTokenCount(payload: payload, timestamp: ts, context: ctx, watermark: &wm)
                    }
                    _ = codexAdapter.parseSessionLogLineWithOutcome(line, context: &ctx)
                    return nil
                }
                observations.append(contentsOf: res.observations)
                if let wm = res.watermark { updatedWatermarks.append(wm) }
            }
        }

        return (observations, updatedWatermarks)
    }

    static func recentCodexSessionFiles(in root: URL, cutoff: Date) -> [(url: URL, fallbackSession: String, modified: Date)] {
        guard properties(root)?.isDirectory == true else { return [] }
        var out: [(url: URL, fallbackSession: String, modified: Date)] = []
        for yearDir in children(of: root) where properties(yearDir)?.isDirectory == true {
            for monthDir in children(of: yearDir) where properties(monthDir)?.isDirectory == true {
                for dayDir in children(of: monthDir) where properties(dayDir)?.isDirectory == true {
                    for file in children(of: dayDir) where file.pathExtension == "jsonl" {
                        if let vals = properties(file), vals.isRegularFile == true,
                           let mod = vals.contentModificationDate, mod >= cutoff {
                            let stem = file.deletingPathExtension().lastPathComponent
                            out.append((file, AdapterHelpers.canonicalCodexFallbackSessionID(fromFilename: stem), mod))
                        }
                    }
                }
            }
        }
        return out.sorted { $0.modified > $1.modified }
    }

    public static func scanTokenObservations(
        in home: URL,
        loadWatermark: (String) -> TokenFileWatermark?,
        saveWatermark: (TokenFileWatermark) -> Void,
        now: Date = Date(),
        maxFileBytesPerScan: UInt64 = 1024 * 1024
    ) -> [ParsedTokenObservation] {
        let res = scanTokenObservationsWithWatermarks(in: home, loadWatermark: loadWatermark, now: now, maxFileBytesPerScan: maxFileBytesPerScan)
        for wm in res.watermarks { saveWatermark(wm) }
        return res.observations
    }

    private static func readIncrementalJSONL(
        url: URL,
        loadWatermark: (String) -> TokenFileWatermark?,
        maxBytes: UInt64,
        prepareContext: (TokenFileWatermark) -> Void = { _ in },
        finalizeWatermark: (inout TokenFileWatermark) -> Void = { _ in },
        parseLine: (String, inout TokenFileWatermark) -> ParsedTokenObservation?
    ) -> (observations: [ParsedTokenObservation], watermark: TokenFileWatermark?) {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return ([], nil) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid() else { return ([], nil) }

        let inode = UInt64(info.st_ino)
        let fileSize = UInt64(max(0, info.st_size))
        var wm = loadWatermark(url.path) ?? TokenFileWatermark(filePath: url.path, inode: inode, byteOffset: 0)
        if wm.inode != inode || fileSize < wm.byteOffset {
            wm.inode = inode
            wm.byteOffset = 0
            wm.activeTurnID = nil
            wm.activeTurnStartedAt = nil
            wm.lastCodexTotals = nil
            wm.codexContext = nil
        }
        guard fileSize > wm.byteOffset else { return ([], nil) }
        prepareContext(wm)

        let toRead = Int(min(fileSize - wm.byteOffset, maxBytes))
        guard (try? handle.seek(toOffset: wm.byteOffset)) != nil,
              let chunk = try? handle.read(upToCount: toRead),
              !chunk.isEmpty else { return ([], nil) }

        guard let lastNewline = chunk.lastIndex(of: 0x0A) else {
            // Skip an oversized single line (> maxBytes) only if a later newline exists before EOF,
            // so base64-heavy Codex entries do not permanently stall incremental scanning.
            if wm.byteOffset + UInt64(chunk.count) < fileSize {
                var advance = UInt64(chunk.count)
                while wm.byteOffset + advance < fileSize {
                    guard let more = try? handle.read(upToCount: 262_144), !more.isEmpty else { break }
                    if let nl = more.firstIndex(of: 0x0A) {
                        wm.byteOffset += advance + UInt64(nl) + 1
                        finalizeWatermark(&wm)
                        return ([], wm)
                    }
                    advance += UInt64(more.count)
                }
            }
            return ([], nil)
        }
        let completeSlice = chunk[...lastNewline]
        wm.byteOffset += UInt64(completeSlice.count)

        var results: [ParsedTokenObservation] = []
        for rawLine in completeSlice.split(separator: 0x0A) {
            autoreleasepool {
                guard let line = String(data: Data(rawLine), encoding: .utf8) else { return }
                if let obs = parseLine(line, &wm) { results.append(obs) }
            }
        }
        finalizeWatermark(&wm)
        return (results, wm)
    }

    /// Reads `~/.claude/sessions/*.json` PID files to determine which Claude Code sessions currently have
    /// an active host process (`kill(pid, 0)`), returning `nil` if the sessions directory is absent.
    public static func liveClaudeSessionIDs(in home: URL) -> Set<String>? {
        let dir = home.appendingPathComponent(".claude/sessions", isDirectory: true)
        guard properties(dir)?.isDirectory == true else { return nil }
        let files = children(of: dir).filter { $0.pathExtension == "json" }.prefix(64)
        var live: Set<String> = []
        for url in files {
            let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { continue }
            defer { close(fd) }
            var info = stat()
            guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_uid == geteuid(),
                  info.st_size > 0, info.st_size <= 16_384 else { continue }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
            guard let data = try? handle.read(upToCount: 16_384),
                  let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let sid = obj["sessionId"] as? String ?? obj["session_id"] as? String, !sid.isEmpty,
                  let pidInt = (obj["pid"] as? Int) ?? (obj["pid"] as? NSNumber)?.intValue,
                  let pid = Int32(exactly: pidInt), pid > 0 else { continue }
            if kill(pid, 0) == 0 || errno == EPERM {
                live.insert(sid)
            }
        }
        return live
    }

    /// Checks whether at least one readable local session/transcript log file exists per agent,
    /// without mutating or reading full file contents.
    public static func availableSessionLogAgents(in home: URL = FileManager.default.homeDirectoryForCurrentUser) -> Set<AgentKind> {
        var available: Set<AgentKind> = []

        let claudeRoot = home.appendingPathComponent(".claude/projects", isDirectory: true)
        claudeLoop: for projectDir in children(of: claudeRoot) where properties(projectDir)?.isDirectory == true {
            for item in children(of: projectDir) {
                if item.pathExtension == "jsonl", properties(item)?.isRegularFile == true {
                    available.insert(.claudeCode)
                    break claudeLoop
                }
                if properties(item)?.isDirectory == true {
                    let subDir = item.appendingPathComponent("subagents", isDirectory: true)
                    if children(of: subDir).contains(where: { $0.pathExtension == "jsonl" && properties($0)?.isRegularFile == true }) {
                        available.insert(.claudeCode)
                        break claudeLoop
                    }
                }
            }
        }

        let agRoot = home.appendingPathComponent(".gemini/antigravity/brain", isDirectory: true)
        for convDir in children(of: agRoot) where properties(convDir)?.isDirectory == true {
            let transcript = convDir
                .appendingPathComponent(".system_generated", isDirectory: true)
                .appendingPathComponent("logs", isDirectory: true)
                .appendingPathComponent("transcript.jsonl")
            if properties(transcript)?.isRegularFile == true {
                available.insert(.antigravity)
                break
            }
        }

        let codexRoot = home.appendingPathComponent(".codex/sessions", isDirectory: true)
        codexLoop: for yearDir in children(of: codexRoot) where properties(yearDir)?.isDirectory == true {
            for monthDir in children(of: yearDir) where properties(monthDir)?.isDirectory == true {
                for dayDir in children(of: monthDir) where properties(dayDir)?.isDirectory == true {
                    if children(of: dayDir).contains(where: { $0.pathExtension == "jsonl" && properties($0)?.isRegularFile == true }) {
                        available.insert(.codex)
                        break codexLoop
                    }
                }
            }
        }

        return available
    }
}
