import Darwin
import Foundation
import SQLite3

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Rebuildable, user-only (`0600`) SQLite WAL + FTS5 local history store.
/// Owns indexed activity events, linked resources, security incidents, and journal ingestion checkpoints.
public final class HistoryStore: @unchecked Sendable {
    public let databaseURL: URL
    private let lock = NSLock()
    private var db: OpaquePointer?
    private var clearedThroughMs: Int64?
    private static let retainedWALBytes = 16 * 1024 * 1024

    private let jsonEncoder = JSONEncoder()
    private let jsonDecoder = JSONDecoder()

    public init(databaseURL: URL = SecureStorage.historyDatabaseURL()) throws {
        self.databaseURL = databaseURL
        try openAndMigrate()
    }

    deinit {
        lock.lock()
        if let db {
            sqlite3_close_v2(db)
            self.db = nil
        }
        lock.unlock()
    }

    // MARK: - Open & Schema Migration

    private func openAndMigrate() throws {
        lock.lock()
        defer { lock.unlock() }

        let dir = databaseURL.deletingLastPathComponent()
        try SecureStorage.ensureUserOnlyDirectory(dir)

        var handle: OpaquePointer?
        let physicalDatabase = dir.resolvingSymlinksInPath().appendingPathComponent(databaseURL.lastPathComponent)
        for suffix in ["", "-wal", "-shm"] {
            let path = physicalDatabase.path + suffix
            var info = stat()
            if lstat(path, &info) == 0 {
                guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1 else {
                    throw CocoaError(.fileReadNoPermission, userInfo: [NSFilePathErrorKey: path])
                }
            } else if errno != ENOENT {
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSFilePathErrorKey: path])
            }
        }
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(physicalDatabase.path, &handle, flags, nil) == SQLITE_OK, let handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "Unable to open SQLite database"
            if let handle { sqlite3_close_v2(handle) }
            throw NSError(domain: "AgentStats.HistoryStore", code: 1, userInfo: [NSLocalizedDescriptionKey: msg])
        }
        self.db = handle
        enforcePermissionsLocked()

        try executeSQLLocked("""
            PRAGMA journal_mode = WAL;
            PRAGMA journal_size_limit = \(Self.retainedWALBytes);
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 3000;

            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                record_kind TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                completed_ms INTEGER,
                duration REAL,
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                working_dir TEXT,
                category TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                arguments_summary TEXT,
                status TEXT NOT NULL,
                source TEXT NOT NULL,
                severity INTEGER NOT NULL,
                is_blocked INTEGER NOT NULL,
                rule_id TEXT,
                incident_id TEXT,
                executable TEXT,
                domain TEXT,
                endpoint TEXT,
                destination_class TEXT,
                mcp_tool TEXT,
                exit_code INTEGER,
                error_message TEXT,
                process_id INTEGER,
                file_ops_json TEXT,
                model_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_events_ts_id ON events(timestamp_ms DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_agent_ts ON events(agent, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_tool_ts ON events(tool_name, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_cat_ts ON events(category, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_sev_ts ON events(severity, timestamp_ms DESC);

            CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
                event_id UNINDEXED,
                title,
                summary,
                arguments_summary,
                tool_name,
                working_dir,
                executable,
                domain,
                endpoint,
                mcp_tool,
                file_paths
            );

            CREATE TABLE IF NOT EXISTS activity_resources (
                event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
                timestamp_ms INTEGER NOT NULL,
                agent TEXT NOT NULL,
                resource_kind TEXT NOT NULL,
                resource_key TEXT NOT NULL,
                operation TEXT NOT NULL,
                is_outside_workspace INTEGER NOT NULL,
                destination_class TEXT,
                PRIMARY KEY (event_id, resource_kind, resource_key, operation)
            );

            CREATE INDEX IF NOT EXISTS idx_resources_lookup
                ON activity_resources(resource_kind, resource_key, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_resources_op
                ON activity_resources(operation, timestamp_ms DESC);

            CREATE TABLE IF NOT EXISTS security_incidents (
                incident_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                policy_version INTEGER NOT NULL,
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                severity INTEGER NOT NULL,
                category TEXT NOT NULL DEFAULT 'security',
                evidence_quality TEXT NOT NULL,
                outcome TEXT NOT NULL,
                action_state TEXT NOT NULL,
                operation_label TEXT NOT NULL DEFAULT '',
                source_label TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                resource_key TEXT,
                workspace_path TEXT,
                first_seen_ms INTEGER NOT NULL,
                last_seen_ms INTEGER NOT NULL,
                occurrence_count INTEGER NOT NULL,
                status TEXT NOT NULL,
                evidence_event_ids_json TEXT NOT NULL,
                exception_operation TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_incidents_seen
                ON security_incidents(last_seen_ms DESC, severity DESC);

            CREATE TABLE IF NOT EXISTS ingestion_checkpoints (
                file_path TEXT PRIMARY KEY,
                byte_offset INTEGER NOT NULL,
                inode INTEGER NOT NULL,
                updated_ms INTEGER NOT NULL
            );
        """)
        try ensureIncidentColumnsLocked(db: handle)
        if try !hasColumnLocked("model_json", in: "events", db: handle) {
            try executeSQLLocked("ALTER TABLE events ADD COLUMN model_json TEXT;")
        }
        try configureSearchLocked(db: handle)
        let cutoff = try prepareLocked("SELECT value FROM schema_meta WHERE key = 'cleared_through_ms';", db: handle)
        defer { sqlite3_finalize(cutoff) }
        if sqlite3_step(cutoff) == SQLITE_ROW {
            clearedThroughMs = sqlite3_column_int64(cutoff, 0)
        }
        enforcePermissionsLocked()
    }

    private func hasColumnLocked(_ name: String, in table: String, db: OpaquePointer) throws -> Bool {
        let stmt = try prepareLocked("SELECT 1 FROM pragma_table_info(?) WHERE name = ?;", db: db)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: table)
        bindText(stmt, index: 2, value: name)
        let result = sqlite3_step(stmt)
        guard result == SQLITE_ROW || result == SQLITE_DONE else { throw sqliteError(db, result: result) }
        return result == SQLITE_ROW
    }

    private func ensureIncidentColumnsLocked(db: OpaquePointer) throws {
        let fields = [
            ("category", "TEXT NOT NULL DEFAULT 'security'"),
            ("operation_label", "TEXT NOT NULL DEFAULT ''"),
            ("source_label", "TEXT NOT NULL DEFAULT ''"),
            ("workspace_path", "TEXT"),
            ("exception_operation", "TEXT")
        ]
        let stmt = try prepareLocked("PRAGMA table_info(security_incidents);", db: db)
        defer { sqlite3_finalize(stmt) }
        var present: Set<String> = []
        var result = sqlite3_step(stmt)
        while result == SQLITE_ROW {
            if let field = sqlite3_column_text(stmt, 1) { present.insert(String(cString: field)) }
            result = sqlite3_step(stmt)
        }
        guard result == SQLITE_DONE else { throw sqliteError(db, result: result) }
        for (name, type) in fields where !present.contains(name) {
            try executeSQLLocked("ALTER TABLE security_incidents ADD COLUMN \(name) \(type);")
        }
    }

    private static let searchColumns = """
        event_id, title, summary, arguments_summary, tool_name, working_dir, executable, domain, endpoint, mcp_tool, file_paths
    """

    private static func searchValues(from row: String) -> String {
        """
        \(row).rowid, \(row).id, \(row).title, \(row).summary, \(row).arguments_summary, \(row).tool_name,
        \(row).working_dir, \(row).executable, \(row).domain, \(row).endpoint, \(row).mcp_tool,
        (SELECT group_concat(json_extract(value, '$.path'), ' ') FROM json_each(\(row).file_ops_json))
        """
    }

    private func rebuildSearchLocked() throws {
        try executeSQLLocked("""
            DELETE FROM events_fts;
            INSERT INTO events_fts(rowid, \(Self.searchColumns))
                SELECT \(Self.searchValues(from: "e")) FROM events e;
        """)
    }

    private func configureSearchLocked(db: OpaquePointer) throws {
        let version = try prepareLocked("SELECT 1 FROM schema_meta WHERE key = 'fts_rowid';", db: db)
        defer { sqlite3_finalize(version) }
        let result = sqlite3_step(version)
        if result == SQLITE_ROW { return }
        guard result == SQLITE_DONE else { throw sqliteError(db, result: result) }
        try transactionLocked(db: db) {
            try rebuildSearchLocked()
            try executeSQLLocked("""
                CREATE TRIGGER IF NOT EXISTS events_search_insert AFTER INSERT ON events BEGIN
                    INSERT INTO events_fts(rowid, \(Self.searchColumns)) VALUES (\(Self.searchValues(from: "new")));
                END;
                CREATE TRIGGER IF NOT EXISTS events_search_update AFTER UPDATE OF title, summary, arguments_summary, file_ops_json ON events
                WHEN old.title IS NOT new.title OR old.summary IS NOT new.summary OR
                     old.arguments_summary IS NOT new.arguments_summary OR old.file_ops_json IS NOT new.file_ops_json BEGIN
                    DELETE FROM events_fts WHERE rowid = old.rowid;
                    INSERT INTO events_fts(rowid, \(Self.searchColumns)) VALUES (\(Self.searchValues(from: "new")));
                END;
                CREATE TRIGGER IF NOT EXISTS events_search_delete AFTER DELETE ON events BEGIN
                    DELETE FROM events_fts WHERE rowid = old.rowid;
                END;
                INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('fts_rowid', '1');
            """)
        }
    }

    private func enforcePermissionsLocked() {
        SecureStorage.enforceUserOnlyFilePermissions(at: databaseURL)
        SecureStorage.enforceUserOnlyFilePermissions(at: URL(fileURLWithPath: databaseURL.path + "-wal"))
        SecureStorage.enforceUserOnlyFilePermissions(at: URL(fileURLWithPath: databaseURL.path + "-shm"))
    }

    // MARK: - Writes & Idempotent Upsert

    public func upsertToolEvent(
        _ event: ToolEvent,
        isBlocked: Bool = false,
        severity: SecuritySeverity = .normal,
        ruleID: String? = nil,
        incidentID: String? = nil
    ) throws {
        let item = ActivityHistoryItem.fromToolEvent(
            event,
            isBlocked: isBlocked,
            severity: severity,
            ruleID: ruleID,
            incidentID: incidentID
        )
        try upsertBatch([item])
    }

    public func upsertBatch(_ items: [ActivityHistoryItem], incidents: [SecurityIncident] = []) throws {
        guard !items.isEmpty || !incidents.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            try transactionLocked(db: db) {
                for item in items where isAfterClearLocked(item.timestamp) {
                    try upsertSingleLocked(item, db: db)
                }
                for incident in incidents where isAfterClearLocked(incident.lastSeenAt) {
                    try upsertIncidentLocked(incident, db: db)
                }
            }
        }
    }

    func enrichCodexPatchFiles(_ details: [HookEnvelope]) throws -> [ActivityHistoryItem] {
        guard !details.isEmpty else { return [] }
        return try lock.withLock {
            guard let db else { throw databaseUnavailable }
            var enriched: [ActivityHistoryItem] = []
            let select = try prepareLocked("""
                SELECT \(Self.eventColumns) FROM events e WHERE e.idempotency_key = ?
                    AND e.tool_name = 'apply_patch' AND e.status = 'completed'
                    AND e.is_blocked = 0 AND (e.file_ops_json IS NULL OR e.file_ops_json = '[]');
                """, db: db)
            defer { sqlite3_finalize(select) }
            let update = try prepareLocked("UPDATE events SET file_ops_json = ?, summary = ? WHERE id = ?;", db: db)
            defer { sqlite3_finalize(update) }
            try transactionLocked(db: db) {
                for detail in details {
                    guard detail.phase == .toolFileDetails, detail.agent == .codex, detail.source == .sessionLog,
                          isAfterClearLocked(detail.receivedAt), let callID = detail.toolCallID,
                          let files = detail.fileOperations, !files.isEmpty else { continue }
                    let key = ActivityHistoryItem.toolKey(agent: .codex, sessionID: detail.sessionID, callID: callID)
                    bindText(select, index: 1, value: key)
                    let result = sqlite3_step(select)
                    let selected = result == SQLITE_ROW ? decodeRow(select) : nil
                    sqlite3_reset(select)
                    guard result == SQLITE_ROW || result == SQLITE_DONE else { throw sqliteError(db, result: result) }
                    guard var item = selected, isAfterClearLocked(item.timestamp) else { continue }
                    item.fileOperations = files
                    if item.summary.isEmpty || item.summary == item.toolName { item.summary = detail.summary }
                    bindText(update, index: 1, value: String(decoding: try jsonEncoder.encode(files), as: UTF8.self))
                    bindText(update, index: 2, value: item.summary)
                    bindText(update, index: 3, value: item.id)
                    try stepDoneLocked(update, db: db)
                    sqlite3_reset(update)
                    try insertResourcesLocked(item, eventID: item.id, timestampMs: Self.toMs(item.timestamp), db: db)
                    enriched.append(item)
                }
            }
            return enriched
        }
    }

    public var historyClearedThrough: Date? {
        lock.withLock {
            clearedThroughMs.map { Date(timeIntervalSince1970: Double($0) / 1000) }
        }
    }

    public func reclaimOversizedWAL() throws {
        var info = stat()
        guard lstat(databaseURL.path + "-wal", &info) == 0,
              info.st_size > Self.retainedWALBytes else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            sqlite3_busy_timeout(db, 0)
            defer { sqlite3_busy_timeout(db, 3000) }
            let result = sqlite3_wal_checkpoint_v2(db, nil, SQLITE_CHECKPOINT_TRUNCATE, nil, nil)
            // An active reader can pin WAL pages. Return promptly and check on the next maintenance tick.
            guard result == SQLITE_OK || result == SQLITE_BUSY else { throw sqliteError(db, result: result) }
        }
    }

    private func isAfterClearLocked(_ date: Date) -> Bool {
        clearedThroughMs.map { Self.toMs(date) > $0 } ?? true
    }

    private func upsertSingleLocked(_ item: ActivityHistoryItem, db: OpaquePointer, insertMissingOnly: Bool = false) throws {
        // Resolve canonical event ID if idempotency_key already exists (prevents duplicate rows on replay/start->finish)
        var effectiveID = item.id
        var existingTimestampMs: Int64?

        let lookupSQL = "SELECT id, timestamp_ms, status FROM events WHERE idempotency_key = ? LIMIT 1;"
        let lookupStmt = try prepareLocked(lookupSQL, db: db)
        defer { sqlite3_finalize(lookupStmt) }
        bindText(lookupStmt, index: 1, value: item.idempotencyKey)
        let lookupResult = sqlite3_step(lookupStmt)
        if lookupResult == SQLITE_ROW {
            if insertMissingOnly {
                let status = sqlite3_column_text(lookupStmt, 2).map { String(cString: $0) }
                if status != ToolStatus.running.rawValue || item.status == .running { return }
            }
            if let cStr = sqlite3_column_text(lookupStmt, 0) {
                effectiveID = String(cString: cStr)
            }
            existingTimestampMs = sqlite3_column_int64(lookupStmt, 1)
        } else if lookupResult != SQLITE_DONE {
            throw sqliteError(db, result: lookupResult)
        }
        sqlite3_reset(lookupStmt)

        let itemTimestamp = Self.toMs(item.timestamp)
        let completedMs = item.completedAt.map(Self.toMs)
        if existingTimestampMs == nil, item.idempotencyKey.hasPrefix("turn|"), let completedMs,
           let legacyID = try adoptLegacyTurnLocked(item, timestampMs: itemTimestamp, completedMs: completedMs, db: db) {
            effectiveID = legacyID
            existingTimestampMs = itemTimestamp
        }
        let tsMs = min(existingTimestampMs ?? itemTimestamp, itemTimestamp)
        let durationVal: Double? = {
            if let d = item.duration { return d }
            guard let completed = item.completedAt, existingTimestampMs != nil else { return nil }
            let elapsed = completed.timeIntervalSince1970 - Double(tsMs) / 1000.0
            return elapsed > 0 ? elapsed : nil
        }()
        let fileOpsJSON: String? = {
            guard !item.fileOperations.isEmpty,
                  let data = try? jsonEncoder.encode(item.fileOperations) else { return nil }
            return String(data: data, encoding: .utf8)
        }()

        let upsertSQL = """
            INSERT INTO events (
                id, idempotency_key, record_kind, timestamp_ms, completed_ms, duration,
                agent, session_id, working_dir, category, tool_name, title, summary,
                arguments_summary, status, source, severity, is_blocked, rule_id, incident_id,
                executable, domain, endpoint, destination_class, mcp_tool,
                exit_code, error_message, process_id, file_ops_json, model_json
            ) VALUES (
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?
            )
            ON CONFLICT(idempotency_key) DO UPDATE SET
                timestamp_ms = MIN(events.timestamp_ms, excluded.timestamp_ms),
                completed_ms = COALESCE(excluded.completed_ms, events.completed_ms),
                duration = COALESCE(excluded.duration, events.duration),
                title = excluded.title,
                summary = CASE
                    WHEN events.tool_name = 'apply_patch' AND events.file_ops_json IS NOT NULL
                         AND excluded.summary = excluded.tool_name AND excluded.file_ops_json IS NULL THEN events.summary
                    WHEN excluded.summary != '' THEN excluded.summary
                    ELSE events.summary
                END,
                arguments_summary = COALESCE(excluded.arguments_summary, events.arguments_summary),
                status = CASE WHEN events.is_blocked != 0 THEN events.status ELSE excluded.status END,
                severity = MAX(events.severity, excluded.severity),
                is_blocked = MAX(events.is_blocked, excluded.is_blocked),
                rule_id = COALESCE(excluded.rule_id, events.rule_id),
                incident_id = COALESCE(excluded.incident_id, events.incident_id),
                executable = COALESCE(excluded.executable, events.executable),
                domain = COALESCE(excluded.domain, events.domain),
                exit_code = COALESCE(excluded.exit_code, events.exit_code),
                error_message = COALESCE(excluded.error_message, events.error_message),
                file_ops_json = COALESCE(excluded.file_ops_json, events.file_ops_json),
                model_json = COALESCE(excluded.model_json, events.model_json)
            WHERE (excluded.status != 'running' OR events.status = 'running')
              AND (excluded.status != 'unknown' OR events.status IN ('running', 'unknown'));
        """

        let stmt = try prepareLocked(upsertSQL, db: db)
        defer { sqlite3_finalize(stmt) }
        let modelJSON = try item.model.map { String(decoding: try jsonEncoder.encode($0), as: UTF8.self) }
        bindAll(stmt, values: [
            .text(effectiveID),
            .text(item.idempotencyKey),
            .text(item.recordKind.rawValue),
            .int64(tsMs),
            .int64(completedMs),
            .double(durationVal),
            .text(item.agent.rawValue),
            .text(item.sessionID),
            .text(item.workingDirectory),
            .text(item.category.rawValue),
            .text(item.toolName),
            .text(item.title),
            .text(item.summary),
            .text(item.argumentsSummary),
            .text(item.status.rawValue),
            .text(item.source.rawValue),
            .int(Int32(item.severity.rawValue)),
            .int(item.isBlocked ? 1 : 0),
            .text(item.ruleID),
            .text(item.incidentID),
            .text(item.executable),
            .text(item.domain),
            .text(item.endpoint),
            .text(item.destinationClass?.rawValue),
            .text(item.mcpTool),
            .int64(item.exitCode.map(Int64.init)),
            .text(item.errorMessage),
            .int(item.processID),
            .text(fileOpsJSON),
            .text(modelJSON)
        ])
        try stepDoneLocked(stmt, db: db)
        guard sqlite3_changes(db) > 0 else { return }

        // Completion-only updates may lack the resource fields from the original request.
        guard existingTimestampMs == nil || !item.resources.isEmpty else { return }
        if existingTimestampMs != nil {
            let deletion = try prepareLocked("DELETE FROM activity_resources WHERE event_id = ?;", db: db)
            defer { sqlite3_finalize(deletion) }
            bindText(deletion, index: 1, value: effectiveID)
            try stepDoneLocked(deletion, db: db)
        }
        try insertResourcesLocked(item, eventID: effectiveID, timestampMs: tsMs, db: db)
    }

    private func adoptLegacyTurnLocked(_ item: ActivityHistoryItem, timestampMs: Int64, completedMs: Int64, db: OpaquePointer) throws -> String? {
        let lookup = try prepareLocked("""
            SELECT id FROM events WHERE agent = ? AND session_id = ? AND timestamp_ms = ? AND completed_ms = ?
                AND tool_name = 'model_invocation' AND idempotency_key = 'tool|' || id
            ORDER BY rowid LIMIT 1;
            """, db: db)
        defer { sqlite3_finalize(lookup) }
        bindAll(lookup, values: [.text(item.agent.rawValue), .text(item.sessionID), .int64(timestampMs), .int64(completedMs)])
        let result = sqlite3_step(lookup)
        if result == SQLITE_DONE { return nil }
        guard result == SQLITE_ROW, let value = sqlite3_column_text(lookup, 0) else { throw sqliteError(db, result: result) }
        let id = String(cString: value)
        sqlite3_reset(lookup)
        let update = try prepareLocked("UPDATE events SET idempotency_key = ? WHERE id = ?;", db: db)
        defer { sqlite3_finalize(update) }
        bindAll(update, values: [.text(item.idempotencyKey), .text(id)])
        try stepDoneLocked(update, db: db)
        return id
    }

    private func insertResourcesLocked(_ item: ActivityHistoryItem, eventID: String, timestampMs: Int64, db: OpaquePointer) throws {
        let resources = item.resources
        guard !resources.isEmpty else { return }
        let resSQL = """
            INSERT OR IGNORE INTO activity_resources (
                event_id, timestamp_ms, agent, resource_kind, resource_key, operation, is_outside_workspace, destination_class
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """
        let resStmt = try prepareLocked(resSQL, db: db)
        defer { sqlite3_finalize(resStmt) }
        for res in resources {
            bindAll(resStmt, values: [
                .text(eventID),
                .int64(timestampMs),
                .text(item.agent.rawValue),
                .text(res.resourceKind.rawValue),
                .text(res.resourceKey),
                .text(res.operation.rawValue),
                .int(res.isOutsideWorkspace ? 1 : 0),
                .text(res.destinationClass?.rawValue)
            ])
            try stepDoneLocked(resStmt, db: db)
            sqlite3_reset(resStmt)
        }
    }

    // MARK: - Checkpoints & Idempotent Journal Replay

    public func checkpoint(for filePath: String) -> (byteOffset: UInt64, inode: UInt64)? {
        let canonical = URL(fileURLWithPath: filePath).resolvingSymlinksInPath().path
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return nil }

        let sql = "SELECT byte_offset, inode FROM ingestion_checkpoints WHERE file_path = ? LIMIT 1;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return nil }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: canonical)
        guard sqlite3_step(stmt) == SQLITE_ROW else { return nil }
        let offset = UInt64(max(0, sqlite3_column_int64(stmt, 0)))
        let inode = UInt64(max(0, sqlite3_column_int64(stmt, 1)))
        return (offset, inode)
    }

    private func saveCheckpointLocked(filePath: String, byteOffset: UInt64, inode: UInt64, db: OpaquePointer) throws {
        let canonical = URL(fileURLWithPath: filePath).resolvingSymlinksInPath().path
        let sql = """
            INSERT INTO ingestion_checkpoints (file_path, byte_offset, inode, updated_ms)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(file_path) DO UPDATE SET
                byte_offset = excluded.byte_offset,
                inode = excluded.inode,
                updated_ms = excluded.updated_ms;
        """
        let stmt = try prepareLocked(sql, db: db)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: canonical)
        sqlite3_bind_int64(stmt, 2, Int64(clamping: byteOffset))
        sqlite3_bind_int64(stmt, 3, Int64(clamping: inode))
        sqlite3_bind_int64(stmt, 4, Self.toMs(Date()))
        try stepDoneLocked(stmt, db: db)
    }

    public func rebuildFromDirectories(
        spoolDirectory: URL,
        journalDirectory: URL,
        retentionDays: Int = 7
    ) async throws {
        let clearAtStart = historyClearedThrough
        let retentionCutoff = Date().addingTimeInterval(-Double(max(1, retentionDays)) * 86_400)
        let cutoff = max(clearAtStart ?? .distantPast, retentionCutoff)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = SpoolPaths.decodeDate
        let store = EventStore()
        var items: [String: ActivityHistoryItem] = [:]
        var incidents: [String: SecurityIncident] = [:]
        var checkpoints: [(URL, UInt64, UInt64)] = []

        func replay(_ directory: URL, accept: (Data) async -> Void) async throws {
            let fileManager = FileManager.default
            let files: [URL]
            do {
                files = try fileManager.contentsOfDirectory(
                    at: directory,
                    includingPropertiesForKeys: [.isRegularFileKey, .contentModificationDateKey],
                    options: [.skipsHiddenFiles]
                )
            } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError {
                return
            }
            for file in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) where file.pathExtension == "jsonl" {
                let values = try file.resourceValues(forKeys: [.isRegularFileKey, .contentModificationDateKey])
                guard values.isRegularFile == true, let modified = values.contentModificationDate, modified >= cutoff else { continue }
                let attrs = try fileManager.attributesOfItem(atPath: file.path)
                let inode = (attrs[.systemFileNumber] as? NSNumber)?.uint64Value ?? 0
                var completeBytes: UInt64 = 0
                for try await line in file.lines {
                    let data = Data(line.utf8)
                    completeBytes += UInt64(data.count) + 1
                    await accept(data)
                }
                checkpoints.append((file, completeBytes, inode))
            }
        }

        try await replay(spoolDirectory) { data in
            guard let envelope = try? decoder.decode(HookEnvelope.self, from: data),
                  envelope.receivedAt > cutoff else { return }
            for event in await store.ingestBatch([envelope], now: envelope.receivedAt) {
                let item = ActivityHistoryItem.fromToolEvent(event)
                items[item.idempotencyKey] = item
            }
        }
        try await replay(journalDirectory) { data in
            guard let record = try? decoder.decode(JournalRecord.self, from: data), record.timestamp > cutoff else { return }
            items[record.item.idempotencyKey] = record.item
            if let incident = record.incident, incident.occurrenceCount >= (incidents[incident.incidentID]?.occurrenceCount ?? 0) {
                incidents[incident.incidentID] = incident
            }
        }

        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            try transactionLocked(db: db) {
                for item in items.values where isAfterClearLocked(item.timestamp) {
                    try upsertSingleLocked(item, db: db, insertMissingOnly: true)
                }
                for incident in incidents.values where isAfterClearLocked(incident.lastSeenAt) {
                    try upsertIncidentLocked(incident, db: db, insertMissingOnly: true)
                }
                let currentCutoff = clearedThroughMs.map { Date(timeIntervalSince1970: Double($0) / 1000) }
                if currentCutoff == clearAtStart {
                    for (file, bytes, inode) in checkpoints {
                        try saveCheckpointLocked(filePath: file.path, byteOffset: bytes, inode: inode, db: db)
                    }
                }
                try rebuildSearchLocked()
            }
        }
    }

    // MARK: - Querying, Keyset Pagination & Resource Analytics

    private static let eventColumns = """
        e.id, e.idempotency_key, e.record_kind, e.timestamp_ms, e.completed_ms, e.duration,
        e.agent, e.session_id, e.working_dir, e.category, e.tool_name, e.title, e.summary,
        e.arguments_summary, e.status, e.source, e.severity, e.is_blocked, e.rule_id, e.incident_id,
        e.executable, e.domain, e.endpoint, e.destination_class, e.mcp_tool,
        e.exit_code, e.error_message, e.process_id, e.file_ops_json, e.model_json
        """

    public func query(_ q: ActivityHistoryQuery) -> ActivityQueryPage {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return ActivityQueryPage(items: [], totalMatchingCount: 0, nextCursor: nil) }

        var clauses: [String] = []
        var bindValues: [SQLBindValue] = []

        if !q.eventIDs.isEmpty {
            let placeholders = q.eventIDs.map { _ in "?" }.joined(separator: ",")
            clauses.append("e.id IN (\(placeholders))")
            bindValues.append(contentsOf: q.eventIDs.map(SQLBindValue.text))
        }

        if let idempotencyKey = q.idempotencyKey {
            clauses.append("e.idempotency_key = ?")
            bindValues.append(.text(idempotencyKey))
        }

        if !q.agents.isEmpty {
            let placeholders = q.agents.map { _ in "?" }.joined(separator: ",")
            clauses.append("e.agent IN (\(placeholders))")
            for a in q.agents.sorted(by: { $0.rawValue < $1.rawValue }) {
                bindValues.append(.text(a.rawValue))
            }
        }

        if let sessionID = q.sessionID, !sessionID.isEmpty {
            clauses.append("e.session_id = ?")
            bindValues.append(.text(sessionID))
        }

        if let workingDir = q.workingDirectory, !workingDir.isEmpty {
            clauses.append("e.working_dir = ?")
            bindValues.append(.text(workingDir))
        }

        if !q.categories.isEmpty {
            let placeholders = q.categories.map { _ in "?" }.joined(separator: ",")
            clauses.append("e.category IN (\(placeholders))")
            for c in q.categories.sorted(by: { $0.rawValue < $1.rawValue }) {
                bindValues.append(.text(c.rawValue))
            }
        }

        if !q.recordKinds.isEmpty {
            let placeholders = q.recordKinds.map { _ in "?" }.joined(separator: ",")
            clauses.append("e.record_kind IN (\(placeholders))")
            for k in q.recordKinds.sorted(by: { $0.rawValue < $1.rawValue }) {
                bindValues.append(.text(k.rawValue))
            }
        }

        if let tool = q.exactToolName, !tool.isEmpty {
            clauses.append("e.tool_name = ?")
            bindValues.append(.text(tool))
        }

        if let from = q.dateFrom {
            clauses.append("e.timestamp_ms >= ?")
            bindValues.append(.int64(Self.toMs(from)))
        }

        if let to = q.dateTo {
            clauses.append("e.timestamp_ms <= ?")
            bindValues.append(.int64(Self.toMs(to)))
        }

        if !q.statuses.isEmpty {
            let placeholders = q.statuses.map { _ in "?" }.joined(separator: ",")
            clauses.append("e.status IN (\(placeholders))")
            for s in q.statuses.sorted(by: { $0.rawValue < $1.rawValue }) {
                bindValues.append(.text(s.rawValue))
            }
        }

        if q.blockedOnly {
            clauses.append("e.is_blocked = 1")
        }

        if !q.sources.isEmpty {
            let placeholders = q.sources.map { _ in "?" }.joined(separator: ",")
            clauses.append("e.source IN (\(placeholders))")
            for src in q.sources.sorted(by: { $0.rawValue < $1.rawValue }) {
                bindValues.append(.text(src.rawValue))
            }
        }

        if let minSev = q.minimumSeverity {
            clauses.append("e.severity >= ?")
            bindValues.append(.int(Int32(minSev.rawValue)))
        }

        if let destClass = q.destinationClass {
            clauses.append("(e.destination_class = ? OR EXISTS (SELECT 1 FROM activity_resources r WHERE r.event_id = e.id AND r.destination_class = ?))")
            bindValues.append(.text(destClass.rawValue))
            bindValues.append(.text(destClass.rawValue))
        }

        if let fileOp = q.fileOperation {
            clauses.append("EXISTS (SELECT 1 FROM activity_resources r WHERE r.event_id = e.id AND r.resource_kind = 'file' AND r.operation = ?)")
            bindValues.append(.text(fileOp.rawValue))
        }

        if let rKind = q.resourceKind, let rKey = q.resourceKey, !rKey.isEmpty {
            clauses.append("EXISTS (SELECT 1 FROM activity_resources r WHERE r.event_id = e.id AND r.resource_kind = ? AND r.resource_key = ?)")
            bindValues.append(.text(rKind.rawValue))
            bindValues.append(.text(rKey))
        } else if let rKind = q.resourceKind {
            clauses.append("EXISTS (SELECT 1 FROM activity_resources r WHERE r.event_id = e.id AND r.resource_kind = ?)")
            bindValues.append(.text(rKind.rawValue))
        }

        let trimmedSearch = q.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedSearch.isEmpty {
            if let ftsQuery = buildFTSMatchExpression(trimmedSearch) {
                clauses.append("e.id IN (SELECT event_id FROM events_fts WHERE events_fts MATCH ?)")
                bindValues.append(.text(ftsQuery))
            } else {
                clauses.append("(e.title LIKE ? OR e.summary LIKE ? OR e.tool_name LIKE ?)")
                let like = "%\(trimmedSearch)%"
                bindValues.append(.text(like))
                bindValues.append(.text(like))
                bindValues.append(.text(like))
            }
        }

        let baseWhere = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")

        // Count matching rows before applying cursor
        var totalMatching = 0
        let countSQL = "SELECT COUNT(*) FROM events e \(baseWhere);"
        var countStmt: OpaquePointer?
        if sqlite3_prepare_v2(db, countSQL, -1, &countStmt, nil) == SQLITE_OK, let countStmt {
            defer { sqlite3_finalize(countStmt) }
            bindAll(countStmt, values: bindValues)
            if sqlite3_step(countStmt) == SQLITE_ROW {
                totalMatching = Int(sqlite3_column_int64(countStmt, 0))
            }
        }

        var pageClauses = clauses
        var pageBindValues = bindValues
        if let cursor = q.cursor {
            if q.sortNewestFirst {
                pageClauses.append("(e.timestamp_ms < ? OR (e.timestamp_ms = ? AND e.id < ?))")
            } else {
                pageClauses.append("(e.timestamp_ms > ? OR (e.timestamp_ms = ? AND e.id > ?))")
            }
            pageBindValues.append(.int64(cursor.timestampMs))
            pageBindValues.append(.int64(cursor.timestampMs))
            pageBindValues.append(.text(cursor.id))
        }

        let pageWhere = pageClauses.isEmpty ? "" : "WHERE " + pageClauses.joined(separator: " AND ")
        let orderClause = q.sortNewestFirst
            ? "ORDER BY e.timestamp_ms DESC, e.id DESC"
            : "ORDER BY e.timestamp_ms ASC, e.id ASC"

        let selectSQL = """
            SELECT \(Self.eventColumns)
            FROM events e
            \(pageWhere)
            \(orderClause)
            LIMIT ?;
        """

        pageBindValues.append(.int(Int32(q.limit + 1)))

        var items: [ActivityHistoryItem] = []
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, selectSQL, -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, values: pageBindValues)
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let item = decodeRow(stmt) {
                    items.append(item)
                }
            }
        }

        var nextCursor: ActivityKeysetCursor?
        if items.count > q.limit {
            items = Array(items.prefix(q.limit))
            if let last = items.last {
                nextCursor = ActivityKeysetCursor(timestampMs: Self.toMs(last.timestamp), id: last.id)
            }
        }

        return ActivityQueryPage(items: items, totalMatchingCount: totalMatching, nextCursor: nextCursor)
    }

    public func resourceFrequencies(
        kind: ResourceKind,
        agent: AgentKind? = nil,
        since: Date? = nil,
        limit: Int = 30
    ) -> [ResourceFrequencyEntry] {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return [] }

        var clauses = ["r.resource_kind = ?"]
        var binds: [SQLBindValue] = [.text(kind.rawValue)]

        if let agent {
            clauses.append("r.agent = ?")
            binds.append(.text(agent.rawValue))
        }
        if let since {
            clauses.append("r.timestamp_ms >= ?")
            binds.append(.int64(Self.toMs(since)))
        }

        let sql = """
            SELECT
                r.resource_key,
                COUNT(*) AS total_cnt,
                SUM(CASE WHEN e.status = 'completed' THEN 1 ELSE 0 END) AS completed_cnt,
                SUM(CASE WHEN e.status = 'failed' THEN 1 ELSE 0 END) AS failed_cnt,
                SUM(CASE WHEN e.is_blocked = 1 THEN 1 ELSE 0 END) AS blocked_cnt,
                SUM(CASE WHEN e.status = 'running' THEN 1 ELSE 0 END) AS running_cnt,
                MAX(r.timestamp_ms) AS max_ts
            FROM activity_resources r
            JOIN events e ON e.id = r.event_id
            WHERE \(clauses.joined(separator: " AND "))
            GROUP BY r.resource_key
            ORDER BY total_cnt DESC, max_ts DESC
            LIMIT ?;
        """
        binds.append(.int(Int32(max(1, limit))))

        var results: [ResourceFrequencyEntry] = []
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, values: binds)
            while sqlite3_step(stmt) == SQLITE_ROW {
                guard let keyCStr = sqlite3_column_text(stmt, 0) else { continue }
                let entry = ResourceFrequencyEntry(
                    resourceKind: kind,
                    key: String(cString: keyCStr),
                    totalCount: Int(sqlite3_column_int64(stmt, 1)),
                    completedCount: Int(sqlite3_column_int64(stmt, 2)),
                    failedCount: Int(sqlite3_column_int64(stmt, 3)),
                    blockedCount: Int(sqlite3_column_int64(stmt, 4)),
                    runningCount: Int(sqlite3_column_int64(stmt, 5)),
                    lastSeenAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 6)) / 1000.0)
                )
                results.append(entry)
            }
        }
        return results
    }

    public func facets() -> HistoryFacets {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return HistoryFacets() }

        func fetchStrings(_ sql: String) -> [String] {
            var out: [String] = []
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt {
                defer { sqlite3_finalize(stmt) }
                while sqlite3_step(stmt) == SQLITE_ROW {
                    if let c = sqlite3_column_text(stmt, 0) {
                        let s = String(cString: c)
                        if !s.isEmpty { out.append(s) }
                    }
                }
            }
            return out
        }

        let sessions = fetchStrings("SELECT DISTINCT session_id FROM events ORDER BY session_id ASC LIMIT 200;")
        let projects = fetchStrings("SELECT DISTINCT working_dir FROM events WHERE working_dir IS NOT NULL AND working_dir != '' ORDER BY working_dir ASC LIMIT 200;")
        let tools = fetchStrings("SELECT DISTINCT tool_name FROM events WHERE tool_name != '' ORDER BY tool_name ASC LIMIT 200;")

        var counts: [ActivityRecordKind: Int] = [:]
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT record_kind, COUNT(*) FROM events GROUP BY record_kind;", -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let c = sqlite3_column_text(stmt, 0),
                   let kind = ActivityRecordKind(rawValue: String(cString: c)) {
                    counts[kind] = Int(sqlite3_column_int64(stmt, 1))
                }
            }
        }

        return HistoryFacets(sessions: sessions, projects: projects, tools: tools, countByKind: counts)
    }

    // MARK: - Security Incidents

    public func upsertIncident(_ incident: SecurityIncident) throws {
        try upsertBatch([], incidents: [incident])
    }

    private func upsertIncidentLocked(_ incident: SecurityIncident, db: OpaquePointer, insertMissingOnly: Bool = false) throws {

        let idsJSON: String = {
            let strings = incident.evidenceEventIDs.map(\.uuidString)
            guard let data = try? jsonEncoder.encode(strings),
                  let str = String(data: data, encoding: .utf8) else { return "[]" }
            return str
        }()

        let sql = """
            INSERT INTO security_incidents (
                incident_id, rule_id, policy_version, agent, session_id, severity, category,
                evidence_quality, outcome, action_state, operation_label, source_label,
                title, summary, resource_key, workspace_path, first_seen_ms, last_seen_ms,
                occurrence_count, status, evidence_event_ids_json, exception_operation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                severity = MAX(security_incidents.severity, excluded.severity),
                outcome = excluded.outcome,
                action_state = excluded.action_state,
                summary = excluded.summary,
                last_seen_ms = MAX(security_incidents.last_seen_ms, excluded.last_seen_ms),
                occurrence_count = MAX(security_incidents.occurrence_count, excluded.occurrence_count),
                status = CASE
                    WHEN security_incidents.status = 'dismissed' THEN 'dismissed'
                    WHEN excluded.occurrence_count <= security_incidents.occurrence_count THEN security_incidents.status
                    ELSE excluded.status
                END,
                evidence_event_ids_json = excluded.evidence_event_ids_json
            WHERE excluded.occurrence_count >= security_incidents.occurrence_count
              AND excluded.last_seen_ms >= security_incidents.last_seen_ms;
        """

        let conflict = insertMissingOnly ? " ON CONFLICT(incident_id) DO NOTHING;" : ""
        let statement = insertMissingOnly ? (sql.components(separatedBy: "ON CONFLICT").first ?? sql) + conflict : sql
        let stmt = try prepareLocked(statement, db: db)
        defer { sqlite3_finalize(stmt) }
        bindAll(stmt, values: [
            .text(incident.incidentID),
            .text(incident.ruleID),
            .int64(Int64(incident.policyVersion)),
            .text(incident.agent.rawValue),
            .text(incident.sessionID ?? ""),
            .int(Int32(incident.severity.rank)),
            .text(incident.category.rawValue),
            .text(incident.evidenceQuality.rawValue),
            .text(incident.outcome.rawValue),
            .text(incident.actionState.rawValue),
            .text(incident.operationLabel),
            .text(incident.sourceLabel),
            .text(incident.title),
            .text(incident.summary),
            .text(incident.resourceKey),
            .text(incident.workspacePath),
            .int64(Self.toMs(incident.firstSeenAt)),
            .int64(Self.toMs(incident.lastSeenAt)),
            .int64(Int64(incident.occurrenceCount)),
            .text(incident.status.rawValue),
            .text(idsJSON),
            .text(incident.exceptionOperation?.rawValue)
        ])
        try stepDoneLocked(stmt, db: db)
    }

    public func queryIncidents(
        status: IncidentStatus? = nil,
        agent: AgentKind? = nil,
        incidentID: String? = nil,
        linkedTo event: ActivityHistoryItem? = nil,
        limit: Int = 200
    ) -> [SecurityIncident] {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return [] }

        var clauses: [String] = []
        var bindValues: [SQLBindValue] = []
        if let status {
            clauses.append("status = ?")
            bindValues.append(.text(status.rawValue))
        }
        if let agent {
            clauses.append("agent = ?")
            bindValues.append(.text(agent.rawValue))
        }
        if let incidentID {
            clauses.append("incident_id = ?")
            bindValues.append(.text(incidentID))
        }
        if let event {
            var links: [String] = []
            if let incidentID = event.incidentID {
                links.append("incident_id = ?")
                bindValues.append(.text(incidentID))
            }
            if let evidenceID = UUID(uuidString: event.id) {
                links.append("EXISTS (SELECT 1 FROM json_each(evidence_event_ids_json) WHERE value = ?)")
                bindValues.append(.text(evidenceID.uuidString))
            }
            guard !links.isEmpty else { return [] }
            clauses.append("(\(links.joined(separator: " OR ")))")
        }
        let whereClause = clauses.isEmpty ? "" : "WHERE \(clauses.joined(separator: " AND "))"
        let sql = """
            SELECT incident_id, rule_id, policy_version, agent, session_id, severity, category,
                   evidence_quality, outcome, action_state, operation_label, source_label,
                   title, summary, resource_key, workspace_path, first_seen_ms, last_seen_ms,
                   occurrence_count, status, evidence_event_ids_json, exception_operation
            FROM security_incidents
            \(whereClause)
            ORDER BY last_seen_ms DESC, severity DESC
            LIMIT ?;
        """
        bindValues.append(.int(Int32(max(1, min(limit, 1000)))))

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return [] }
        defer { sqlite3_finalize(stmt) }
        bindAll(stmt, values: bindValues)

        var results: [SecurityIncident] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let inc = decodeIncidentRow(stmt) {
                results.append(inc)
            }
        }
        return results
    }

    public func updateIncidentStatus(incidentID: String, status: IncidentStatus) throws {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let stmt = try prepareLocked("UPDATE security_incidents SET status = ? WHERE incident_id = ?;", db: db)
            defer { sqlite3_finalize(stmt) }
            bindText(stmt, index: 1, value: status.rawValue)
            bindText(stmt, index: 2, value: incidentID)
            try stepDoneLocked(stmt, db: db)
        }
    }

    public func unresolvedIncidentCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return 0 }

        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM security_incidents WHERE status = 'unresolved';", -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            if sqlite3_step(stmt) == SQLITE_ROW {
                return Int(sqlite3_column_int64(stmt, 0))
            }
        }
        return 0
    }

    private func decodeIncidentRow(_ stmt: OpaquePointer) -> SecurityIncident? {
        func str(_ col: Int32) -> String? {
            guard sqlite3_column_type(stmt, col) != SQLITE_NULL,
                  let c = sqlite3_column_text(stmt, col) else { return nil }
            return String(cString: c)
        }

        guard let incidentID = str(0),
              let ruleID = str(1),
              let agentRaw = str(3), let agent = AgentKind(rawValue: agentRaw),
              let catRaw = str(6),
              let eqRaw = str(7), let eq = EvidenceQuality(rawValue: eqRaw),
              let outRaw = str(8), let outcome = IncidentOutcome(rawValue: outRaw),
              let actRaw = str(9), let actionState = IncidentActionState(rawValue: actRaw),
              let title = str(12),
              let summary = str(13),
              let statusRaw = str(19), let status = IncidentStatus(rawValue: statusRaw) else {
            return nil
        }

        let severityRank = Int(sqlite3_column_int(stmt, 5))
        let severity: RuleSeverity = switch severityRank {
        case 3: .critical
        case 2: .warning
        default: .notice
        }

        let evidenceIDs: [UUID] = {
            guard let json = str(20),
                  let data = json.data(using: .utf8),
                  let raw = try? jsonDecoder.decode([String].self, from: data) else {
                return []
            }
            return raw.compactMap(UUID.init(uuidString:))
        }()

        let sessionRaw = str(4)
        let sessionID = (sessionRaw?.isEmpty == false) ? sessionRaw : nil

        return SecurityIncident(
            incidentID: incidentID,
            ruleID: ruleID,
            policyVersion: Int(sqlite3_column_int(stmt, 2)),
            agent: agent,
            sessionID: sessionID,
            severity: severity,
            category: RuleCategory(rawValue: catRaw) ?? .security,
            evidenceQuality: eq,
            outcome: outcome,
            actionState: actionState,
            operationLabel: str(10) ?? "",
            sourceLabel: str(11) ?? "",
            title: title,
            summary: summary,
            resourceKey: str(14),
            exceptionOperation: str(21).flatMap(RuleOperation.init(rawValue:)),
            workspacePath: str(15),
            firstSeenAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 16)) / 1000.0),
            lastSeenAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 17)) / 1000.0),
            occurrenceCount: Int(sqlite3_column_int(stmt, 18)),
            status: status,
            evidenceEventIDs: evidenceIDs
        )
    }

    // MARK: - Retention & Consistent Clear

    public func prune(retentionDays: Int = 7, maxDatabaseBytes: UInt64 = 128 * 1024 * 1024) {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return }

        let cutoffMs = Self.toMs(Date().addingTimeInterval(-Double(max(1, retentionDays)) * 86_400))
        _ = try? executeSQLLocked("BEGIN IMMEDIATE TRANSACTION;")
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "DELETE FROM events WHERE timestamp_ms < ?;", -1, &stmt, nil) == SQLITE_OK, let stmt {
            sqlite3_bind_int64(stmt, 1, cutoffMs)
            sqlite3_step(stmt)
            sqlite3_finalize(stmt)
        }
        if sqlite3_prepare_v2(db, "DELETE FROM security_incidents WHERE last_seen_ms < ?;", -1, &stmt, nil) == SQLITE_OK, let stmt {
            sqlite3_bind_int64(stmt, 1, cutoffMs)
            sqlite3_step(stmt)
            sqlite3_finalize(stmt)
        }
        _ = try? executeSQLLocked("COMMIT;")

        // Enforce database size ceiling by trimming oldest events if needed
        let sizeBytes = (try? FileManager.default.attributesOfItem(atPath: databaseURL.path)[.size] as? NSNumber)?.uint64Value ?? 0
        if sizeBytes > maxDatabaseBytes {
            _ = try? executeSQLLocked("""
                DELETE FROM events WHERE id IN (
                    SELECT id FROM events ORDER BY timestamp_ms ASC LIMIT 1000
                );
                PRAGMA wal_checkpoint(TRUNCATE);
            """)
        }
    }

    public func clearAllHistory(spoolDirectory: URL, journalDirectory: URL, through date: Date = Date()) throws {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let cutoff = max(clearedThroughMs ?? Int64.min, Self.toMs(date))
            try transactionLocked(db: db) {
                try executeSQLLocked("""
                    DELETE FROM events;
                    DELETE FROM events_fts;
                    DELETE FROM security_incidents;
                    DELETE FROM ingestion_checkpoints;
                    INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('cleared_through_ms', '\(cutoff)');
                """)
            }
            clearedThroughMs = cutoff

            for dir in Set([spoolDirectory, journalDirectory]) where FileManager.default.fileExists(atPath: dir.path) {
                try SecureStorage.withJournalWriteLock(in: dir) {
                    let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey])
                    for file in files where file.pathExtension == "jsonl" {
                        let modified = try file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
                        if let modified, modified <= date {
                            try FileManager.default.removeItem(at: file)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Helpers

    private enum SQLBindValue {
        case text(String?)
        case int(Int32?)
        case int64(Int64?)
        case double(Double?)
    }

    private func bindAll(_ stmt: OpaquePointer, values: [SQLBindValue]) {
        for (offset, value) in values.enumerated() {
            let index = Int32(offset + 1)
            switch value {
            case .text(let text?): bindText(stmt, index: index, value: text)
            case .int(let number?): sqlite3_bind_int(stmt, index, number)
            case .int64(let number?): sqlite3_bind_int64(stmt, index, number)
            case .double(let number?): sqlite3_bind_double(stmt, index, number)
            default: sqlite3_bind_null(stmt, index)
            }
        }
    }

    private func bindText(_ stmt: OpaquePointer, index: Int32, value: String) {
        sqlite3_bind_text(stmt, index, value, -1, sqliteTransient)
    }

    private var databaseUnavailable: NSError {
        NSError(domain: "AgentStats.HistoryStore", code: Int(SQLITE_MISUSE),
                userInfo: [NSLocalizedDescriptionKey: "History database is unavailable"])
    }

    private func sqliteError(_ db: OpaquePointer, result: Int32) -> NSError {
        NSError(domain: "AgentStats.HistoryStore", code: Int(result),
                userInfo: [NSLocalizedDescriptionKey: String(cString: sqlite3_errmsg(db))])
    }

    private func prepareLocked(_ sql: String, db: OpaquePointer) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        let result = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        guard result == SQLITE_OK, let stmt else { throw sqliteError(db, result: result) }
        return stmt
    }

    private func stepDoneLocked(_ stmt: OpaquePointer, db: OpaquePointer) throws {
        let result = sqlite3_step(stmt)
        guard result == SQLITE_DONE else { throw sqliteError(db, result: result) }
    }

    private func transactionLocked(db: OpaquePointer, _ body: () throws -> Void) throws {
        try executeSQLLocked("BEGIN IMMEDIATE;")
        do {
            try body()
            try executeSQLLocked("COMMIT;")
        } catch {
            if sqlite3_get_autocommit(db) == 0 {
                try executeSQLLocked("ROLLBACK;")
            }
            throw error
        }
    }

    private func executeSQLLocked(_ sql: String) throws {
        guard let db else { return }
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? "SQLite error (\(rc))"
            if let errMsg { sqlite3_free(errMsg) }
            throw NSError(domain: "AgentStats.HistoryStore", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: msg])
        }
    }

    private func decodeRow(_ stmt: OpaquePointer) -> ActivityHistoryItem? {
        func str(_ col: Int32) -> String? {
            guard sqlite3_column_type(stmt, col) != SQLITE_NULL,
                  let c = sqlite3_column_text(stmt, col) else { return nil }
            return String(cString: c)
        }

        guard let id = str(0),
              let idempotencyKey = str(1),
              let kindRaw = str(2), let kind = ActivityRecordKind(rawValue: kindRaw),
              let agentRaw = str(6), let agent = AgentKind(rawValue: agentRaw),
              let sessionID = str(7),
              let catRaw = str(9), let category = ToolCategory(rawValue: catRaw),
              let toolName = str(10),
              let title = str(11),
              let summary = str(12),
              let statusRaw = str(14), let status = ToolStatus(rawValue: statusRaw),
              let srcRaw = str(15), let source = EventSource(rawValue: srcRaw) else {
            return nil
        }

        let ts = Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 3)) / 1000.0)
        let completedAt: Date? = sqlite3_column_type(stmt, 4) == SQLITE_NULL
            ? nil
            : Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 4)) / 1000.0)
        let duration: Double? = sqlite3_column_type(stmt, 5) == SQLITE_NULL ? nil : sqlite3_column_double(stmt, 5)
        let severity = SecuritySeverity(rawValue: Int(sqlite3_column_int(stmt, 16))) ?? .normal
        let isBlocked = sqlite3_column_int(stmt, 17) != 0
        let destClass = str(23).flatMap { DestinationClass(rawValue: $0) }
        let exitCode: Int? = sqlite3_column_type(stmt, 25) == SQLITE_NULL ? nil : Int(sqlite3_column_int64(stmt, 25))
        let processID: Int32? = sqlite3_column_type(stmt, 27) == SQLITE_NULL ? nil : sqlite3_column_int(stmt, 27)

        let fileOps: [FileOperationRecord] = {
            guard let json = str(28),
                  let data = json.data(using: .utf8),
                  let decoded = try? jsonDecoder.decode([FileOperationRecord].self, from: data) else {
                return []
            }
            return decoded
        }()

        return ActivityHistoryItem(
            id: id,
            idempotencyKey: idempotencyKey,
            recordKind: kind,
            timestamp: ts,
            completedAt: completedAt,
            duration: duration,
            agent: agent,
            sessionID: sessionID,
            workingDirectory: str(8),
            category: category,
            toolName: toolName,
            title: title,
            summary: summary,
            model: str(29).flatMap { try? jsonDecoder.decode(ReportedModel.self, from: Data($0.utf8)) },
            argumentsSummary: str(13),
            status: status,
            source: source,
            severity: severity,
            isBlocked: isBlocked,
            ruleID: str(18),
            incidentID: str(19),
            fileOperations: fileOps,
            executable: str(20),
            domain: str(21),
            endpoint: str(22),
            destinationClass: destClass,
            mcpTool: str(24),
            exitCode: exitCode,
            errorMessage: str(26),
            processID: processID
        )
    }

    private func buildFTSMatchExpression(_ input: String) -> String? {
        let words = input
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
        guard !words.isEmpty else { return nil }
        return words.map { "\"\($0)\"*" }.joined(separator: " AND ")
    }

    private static func toMs(_ date: Date) -> Int64 {
        Int64(exactly: (date.timeIntervalSince1970 * 1000.0).rounded()) ?? 0
    }
}
