import Darwin
import Foundation
import OSLog
import SQLite3

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

/// Authoritative, user-only (`0600`) SQLite WAL + FTS5 local history store.
/// Owns indexed activity events, linked resources, security incidents, ingestion checkpoints, and verified backups.
public final class HistoryStore: @unchecked Sendable {
    public let databaseURL: URL
    public let backupDirectoryURL: URL
    private let lock = NSLock()
    private var db: OpaquePointer?
    private var clearedThroughMs: Int64?
    private static let retainedWALBytes = 8 * 1024 * 1024
    public static let defaultDetailedRetentionDays = 30
    public static let defaultIncidentRetentionDays = 90
    public static let defaultMaxDatabaseBytes: UInt64 = 512 * 1024 * 1024
    public static let defaultMaxBackupCount = 2
    public static let currentSchemaVersion: Int32 = 3

    private let jsonEncoder = JSONEncoder()
    private let jsonDecoder = JSONDecoder()

    public init(
        databaseURL: URL = SecureStorage.historyDatabaseURL(),
        backupDirectoryURL: URL? = nil
    ) throws {
        self.databaseURL = databaseURL
        self.backupDirectoryURL = backupDirectoryURL
            ?? SecureStorage.backupsDirectory(root: databaseURL.deletingLastPathComponent())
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
        """)

        let hadExistingEvents = try hasTableLocked("events", db: handle)
        let currentVersion = try userVersionLocked(db: handle)
        if !hadExistingEvents {
            try executeSQLLocked("PRAGMA auto_vacuum = INCREMENTAL;")
        } else if currentVersion < Self.currentSchemaVersion {
            try createMigrationBackupLocked(source: handle, databaseURL: physicalDatabase)
        } else {
            cleanupExpiredMigrationBackup(near: physicalDatabase)
        }

        try executeSQLLocked("""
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
                model_json TEXT,
                turn_id TEXT,
                invocation_id TEXT,
                parent_session_id TEXT,
                surface TEXT,
                file_paths TEXT,
                verification_state TEXT,
                agent_confidence TEXT,
                session_confidence TEXT,
                parent_tool_call_id TEXT,
                supporting_count INTEGER NOT NULL DEFAULT 0,
                observed_bytes INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_events_ts_id ON events(timestamp_ms DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_events_agent_ts ON events(agent, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_tool_ts ON events(tool_name, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_cat_ts ON events(category, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_sev_ts ON events(severity, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_kind_ts ON events(record_kind, timestamp_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_events_session_calls ON events(agent, session_id)
                WHERE record_kind = 'tool_call' AND tool_name != 'model_invocation';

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

            CREATE TABLE IF NOT EXISTS sessions (
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                root_session_id TEXT NOT NULL,
                parent_session_id TEXT,
                is_subagent INTEGER NOT NULL DEFAULT 0,
                forked_from_session_id TEXT,
                resumed_from_session_id TEXT,
                surface TEXT NOT NULL DEFAULT 'unknown',
                workspace_path TEXT,
                git_branch TEXT,
                sandbox_policy TEXT,
                approval_mode TEXT,
                lifecycle_state TEXT NOT NULL DEFAULT 'idle',
                started_ms INTEGER NOT NULL,
                ended_ms INTEGER,
                last_activity_ms INTEGER NOT NULL,
                source_statuses_json TEXT NOT NULL DEFAULT '{}',
                direct_tokens_json TEXT,
                descendant_tokens_json TEXT,
                tree_total_tokens_json TEXT,
                direct_call_count INTEGER NOT NULL DEFAULT 0,
                descendant_call_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (agent, session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_last ON sessions(last_activity_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_sessions_root ON sessions(agent, root_session_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_parent ON sessions(agent, parent_session_id);

            CREATE TABLE IF NOT EXISTS user_turns (
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                turn_id TEXT NOT NULL,
                started_ms INTEGER NOT NULL,
                completed_ms INTEGER,
                invocation_ids_json TEXT NOT NULL DEFAULT '[]',
                tool_call_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (agent, session_id, turn_id)
            );

            CREATE INDEX IF NOT EXISTS idx_user_turns_started ON user_turns(started_ms DESC);

            CREATE TABLE IF NOT EXISTS model_invocations (
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                invocation_id TEXT NOT NULL,
                turn_id TEXT,
                model_name TEXT,
                provider TEXT,
                reasoning_effort TEXT,
                surface TEXT NOT NULL DEFAULT 'unknown',
                started_ms INTEGER NOT NULL,
                completed_ms INTEGER,
                duration_ms REAL,
                tokens_json TEXT,
                attribution_scope_json TEXT NOT NULL DEFAULT '"unattributed"',
                tool_call_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (agent, session_id, invocation_id)
            );

            CREATE INDEX IF NOT EXISTS idx_invocations_started ON model_invocations(started_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_invocations_session ON model_invocations(agent, session_id, started_ms DESC);

            CREATE TABLE IF NOT EXISTS checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                session_id TEXT NOT NULL,
                created_ms INTEGER NOT NULL,
                workspace_path TEXT,
                manifest_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'created'
            );

            CREATE INDEX IF NOT EXISTS idx_checkpoints_created ON checkpoints(created_ms DESC);

            CREATE TABLE IF NOT EXISTS integrations_inventory (
                item_key TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                kind TEXT NOT NULL,
                name TEXT NOT NULL,
                path TEXT,
                sha256 TEXT,
                updated_ms INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'verified'
            );

            CREATE TABLE IF NOT EXISTS ingestion_checkpoints (
                file_path TEXT PRIMARY KEY,
                byte_offset INTEGER NOT NULL,
                inode INTEGER NOT NULL,
                updated_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS token_watermarks (
                file_path TEXT PRIMARY KEY,
                inode INTEGER NOT NULL,
                byte_offset INTEGER NOT NULL,
                watermark_json TEXT NOT NULL,
                updated_ms INTEGER NOT NULL
            );
        """)
        try ensureIncidentColumnsLocked(db: handle)
        for (column, sqlType) in [
            ("model_json", "TEXT"),
            ("turn_id", "TEXT"),
            ("invocation_id", "TEXT"),
            ("parent_session_id", "TEXT"),
            ("surface", "TEXT"),
            ("file_paths", "TEXT"),
            ("verification_state", "TEXT"),
            ("agent_confidence", "TEXT"),
            ("session_confidence", "TEXT"),
            ("parent_tool_call_id", "TEXT"),
            ("supporting_count", "INTEGER NOT NULL DEFAULT 0"),
            ("observed_bytes", "INTEGER")
        ] {
            if try !hasColumnLocked(column, in: "events", db: handle) {
                try executeSQLLocked("ALTER TABLE events ADD COLUMN \(column) \(sqlType);")
            }
        }
        try migrateAndConfigureSearchLocked(db: handle, currentVersion: currentVersion, hadExistingEvents: hadExistingEvents)
        try consolidateLegacyCodexRolloutSessionsIfNeededLocked(db: handle)
        let cutoff = try prepareLocked("SELECT value FROM schema_meta WHERE key = 'cleared_through_ms';", db: handle)
        defer { sqlite3_finalize(cutoff) }
        if sqlite3_step(cutoff) == SQLITE_ROW {
            clearedThroughMs = sqlite3_column_int64(cutoff, 0)
        }
        enforcePermissionsLocked()
    }

    private func hasTableLocked(_ name: String, db: OpaquePointer) throws -> Bool {
        let stmt = try prepareLocked("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1;", db: db)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: name)
        let result = sqlite3_step(stmt)
        guard result == SQLITE_ROW || result == SQLITE_DONE else { throw sqliteError(db, result: result) }
        return result == SQLITE_ROW
    }

    private func userVersionLocked(db: OpaquePointer) throws -> Int32 {
        let stmt = try prepareLocked("PRAGMA user_version;", db: db)
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return 0 }
        return sqlite3_column_int(stmt, 0)
    }

    private func autoVacuumModeLocked(db: OpaquePointer) throws -> Int32 {
        let stmt = try prepareLocked("PRAGMA auto_vacuum;", db: db)
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return 0 }
        return sqlite3_column_int(stmt, 0)
    }

    private func backupURL(near databaseURL: URL) -> URL {
        databaseURL.deletingLastPathComponent().appendingPathComponent("history.v2.bak")
    }

    private func createMigrationBackupLocked(source: OpaquePointer, databaseURL: URL) throws {
        let bakURL = backupURL(near: databaseURL)
        guard !FileManager.default.fileExists(atPath: bakURL.path) else {
            return
        }
        try backupSQLiteFileLocked(source: source, destinationURL: bakURL, verifyIntegrity: false)
    }

    private func backupSQLiteFileLocked(source: OpaquePointer, destinationURL: URL, verifyIntegrity: Bool) throws {
        let fm = FileManager.default
        let destDir = destinationURL.deletingLastPathComponent()
        try SecureStorage.ensureUserOnlyDirectory(destDir, fileManager: fm)
        let stagingURL = destinationURL.appendingPathExtension("tmp")
        try? fm.removeItem(at: stagingURL)

        var destHandle: OpaquePointer?
        guard sqlite3_open_v2(stagingURL.path, &destHandle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK,
              let dest = destHandle else {
            if let destHandle { sqlite3_close_v2(destHandle) }
            throw sqliteError(source, result: SQLITE_CANTOPEN)
        }
        var isClosed = false
        do {
            try {
                guard let backup = sqlite3_backup_init(dest, "main", source, "main") else {
                    throw sqliteError(dest, result: SQLITE_ERROR)
                }
                defer { sqlite3_backup_finish(backup) }
                let rc = sqlite3_backup_step(backup, -1)
                guard rc == SQLITE_DONE else { throw sqliteError(dest, result: rc) }
            }()
            if verifyIntegrity {
                var stmt: OpaquePointer?
                guard sqlite3_prepare_v2(dest, "PRAGMA integrity_check;", -1, &stmt, nil) == SQLITE_OK, let stmt else {
                    throw sqliteError(dest, result: SQLITE_CORRUPT)
                }
                defer { sqlite3_finalize(stmt) }
                let rowOK = sqlite3_step(stmt) == SQLITE_ROW
                let msg = sqlite3_column_text(stmt, 0).map { String(cString: $0) }
                guard rowOK, msg == "ok" else {
                    throw NSError(
                        domain: "AgentStats.HistoryStore",
                        code: Int(SQLITE_CORRUPT),
                        userInfo: [NSLocalizedDescriptionKey: "Backup integrity check failed: \(msg ?? "unknown")"]
                    )
                }
            }
            sqlite3_close_v2(dest)
            isClosed = true
            try? fm.removeItem(atPath: stagingURL.path + "-wal")
            try? fm.removeItem(atPath: stagingURL.path + "-shm")
            SecureStorage.enforceUserOnlyFilePermissions(at: stagingURL)
            if fm.fileExists(atPath: destinationURL.path) {
                try fm.removeItem(at: destinationURL)
            }
            try fm.moveItem(at: stagingURL, to: destinationURL)
            SecureStorage.enforceUserOnlyFilePermissions(at: destinationURL)
        } catch {
            if !isClosed { sqlite3_close_v2(dest) }
            try? fm.removeItem(at: stagingURL)
            try? fm.removeItem(atPath: stagingURL.path + "-wal")
            try? fm.removeItem(atPath: stagingURL.path + "-shm")
            throw error
        }
    }

    @discardableResult
    public func createVerifiedBackup(
        in directory: URL? = nil,
        maxBackups: Int = defaultMaxBackupCount,
        retentionDays: Int = defaultDetailedRetentionDays
    ) throws -> URL {
        let dir = directory ?? backupDirectoryURL
        return try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let formatter = DateFormatter()
            formatter.calendar = Calendar(identifier: .gregorian)
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "yyyyMMdd-HHmmss"
            let now = Date()
            let dest = dir.appendingPathComponent("history-\(formatter.string(from: now)).sqlite", isDirectory: false)
            try backupSQLiteFileLocked(source: db, destinationURL: dest, verifyIntegrity: true)
            let nowMs = Self.toMs(now)
            let metaStmt = try prepareLocked("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('last_backup_ms', ?);", db: db)
            defer { sqlite3_finalize(metaStmt) }
            bindText(metaStmt, index: 1, value: "\(nowMs)")
            try? stepDoneLocked(metaStmt, db: db)
            Self.pruneBackups(in: dir, maxBackups: maxBackups, retentionDays: retentionDays)
            return dest
        }
    }

    public func lastBackupTimestamp(in directory: URL? = nil) -> Date? {
        let dir = directory ?? backupDirectoryURL
        if let dbDate = lock.withLock({ () -> Date? in
            guard let db else { return nil }
            guard let stmt = try? prepareLocked("SELECT value FROM schema_meta WHERE key = 'last_backup_ms' LIMIT 1;", db: db) else { return nil }
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_step(stmt) == SQLITE_ROW, let txt = sqlite3_column_text(stmt, 0), let ms = Int64(String(cString: txt)) else {
                return nil
            }
            return Date(timeIntervalSince1970: Double(ms) / 1000.0)
        }) {
            return dbDate
        }
        guard let files = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return nil }
        return files.filter { $0.pathExtension == "sqlite" }
            .compactMap { try? $0.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate }
            .max()
    }

    public static func pruneBackups(
        in directory: URL,
        maxBackups: Int = defaultMaxBackupCount,
        retentionDays: Int = defaultDetailedRetentionDays
    ) {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return }

        let cutoff = Date().addingTimeInterval(-Double(max(1, retentionDays)) * 86_400)
        var surviving: [(url: URL, modified: Date)] = []
        for url in files {
            if url.lastPathComponent.contains(".tmp") {
                try? fm.removeItem(at: url)
                continue
            }
            guard url.pathExtension == "sqlite" else { continue }
            let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            if modified < cutoff {
                try? fm.removeItem(at: url)
            } else {
                surviving.append((url, modified))
            }
        }
        let sorted = surviving.sorted { lhs, rhs in
            if lhs.modified != rhs.modified { return lhs.modified > rhs.modified }
            return lhs.url.lastPathComponent > rhs.url.lastPathComponent
        }
        let limit = max(0, maxBackups)
        if sorted.count > limit {
            for obsolete in sorted.dropFirst(limit) {
                try? fm.removeItem(at: obsolete.url)
            }
        }
    }

    public func verifyIntegrity() throws -> Bool {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let stmt = try prepareLocked("PRAGMA quick_check;", db: db)
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_step(stmt) == SQLITE_ROW else { return false }
            return sqlite3_column_text(stmt, 0).map { String(cString: $0) } == "ok"
        }
    }

    public func rebuildSearchIndex() throws {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            try transactionLocked(db: db) {
                try rebuildSearchLocked()
            }
        }
    }

    private func cleanupExpiredMigrationBackup(near databaseURL: URL) {
        let bakURL = backupURL(near: databaseURL)
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: bakURL.path),
              let modified = attrs[.modificationDate] as? Date,
              Date().timeIntervalSince(modified) >= 7 * 86_400 else {
            return
        }
        try? FileManager.default.removeItem(at: bakURL)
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
        title, summary, arguments_summary, tool_name, working_dir, executable, domain, endpoint, mcp_tool, file_paths
    """

    private static let newSearchValues = """
        new.rowid, new.title, new.summary, new.arguments_summary, new.tool_name,
        new.working_dir, new.executable, new.domain, new.endpoint, new.mcp_tool, new.file_paths
    """

    private static let oldSearchValues = """
        old.rowid, old.title, old.summary, old.arguments_summary, old.tool_name,
        old.working_dir, old.executable, old.domain, old.endpoint, old.mcp_tool, old.file_paths
    """

    private func rebuildSearchLocked() throws {
        try executeSQLLocked("INSERT INTO events_fts(events_fts) VALUES('rebuild');")
    }

    private func migrateAndConfigureSearchLocked(db: OpaquePointer, currentVersion: Int32, hadExistingEvents: Bool) throws {
        let externalReady = try prepareLocked("SELECT 1 FROM schema_meta WHERE key = 'fts_external_v3';", db: db)
        defer { sqlite3_finalize(externalReady) }
        let readyStep = sqlite3_step(externalReady)
        if readyStep == SQLITE_ROW && currentVersion >= Self.currentSchemaVersion { return }
        guard readyStep == SQLITE_ROW || readyStep == SQLITE_DONE else { throw sqliteError(db, result: readyStep) }

        if try autoVacuumModeLocked(db: db) != 2 {
            try executeSQLLocked("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
        }

        try transactionLocked(db: db) {
            if hadExistingEvents {
                try executeSQLLocked("""
                    UPDATE events
                    SET file_paths = (
                        SELECT group_concat(json_extract(value, '$.path'), ' ')
                        FROM json_each(file_ops_json)
                    )
                    WHERE file_ops_json IS NOT NULL AND file_paths IS NULL;

                    INSERT OR IGNORE INTO sessions (
                        agent, session_id, root_session_id, parent_session_id, is_subagent, surface,
                        workspace_path, lifecycle_state, started_ms, ended_ms, last_activity_ms, direct_call_count
                    )
                    SELECT
                        agent,
                        session_id,
                        COALESCE(MAX(parent_session_id), session_id),
                        MAX(parent_session_id),
                        CASE WHEN MAX(parent_session_id) IS NOT NULL THEN 1 ELSE 0 END,
                        COALESCE(MAX(surface), 'unknown'),
                        MAX(working_dir),
                        'historical',
                        MIN(timestamp_ms),
                        MAX(completed_ms),
                        MAX(COALESCE(completed_ms, timestamp_ms)),
                        COUNT(*)
                    FROM events
                    GROUP BY agent, session_id;
                """)
            }

            try executeSQLLocked("""
                DROP TRIGGER IF EXISTS events_search_insert;
                DROP TRIGGER IF EXISTS events_search_update;
                DROP TRIGGER IF EXISTS events_search_delete;
                DROP TABLE IF EXISTS events_fts;

                CREATE VIRTUAL TABLE events_fts USING fts5(
                    title,
                    summary,
                    arguments_summary,
                    tool_name,
                    working_dir,
                    executable,
                    domain,
                    endpoint,
                    mcp_tool,
                    file_paths,
                    content='events',
                    content_rowid='rowid'
                );

                CREATE TRIGGER events_search_insert AFTER INSERT ON events BEGIN
                    INSERT INTO events_fts(rowid, \(Self.searchColumns))
                    VALUES (\(Self.newSearchValues));
                END;

                CREATE TRIGGER events_search_update AFTER UPDATE OF title, summary, arguments_summary, file_paths ON events
                WHEN old.title IS NOT new.title OR old.summary IS NOT new.summary OR
                     old.arguments_summary IS NOT new.arguments_summary OR old.file_paths IS NOT new.file_paths BEGIN
                    INSERT INTO events_fts(events_fts, rowid, \(Self.searchColumns))
                    VALUES ('delete', \(Self.oldSearchValues));
                    INSERT INTO events_fts(rowid, \(Self.searchColumns))
                    VALUES (\(Self.newSearchValues));
                END;

                CREATE TRIGGER events_search_delete AFTER DELETE ON events BEGIN
                    INSERT INTO events_fts(events_fts, rowid, \(Self.searchColumns))
                    VALUES ('delete', \(Self.oldSearchValues));
                END;

                INSERT INTO events_fts(events_fts) VALUES('rebuild');
                INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('fts_external_v3', '1');
            """)
        }
        try executeSQLLocked("PRAGMA user_version = \(Self.currentSchemaVersion);")
    }

    private func consolidateLegacyCodexRolloutSessionsIfNeededLocked(db: OpaquePointer) throws {
        let doneStmt = try prepareLocked("SELECT 1 FROM schema_meta WHERE key = 'codex_rollout_sid_v1';", db: db)
        defer { sqlite3_finalize(doneStmt) }
        if sqlite3_step(doneStmt) == SQLITE_ROW { return }

        let findStmt = try prepareLocked("""
            SELECT DISTINCT session_id FROM sessions WHERE agent = 'codex' AND session_id LIKE 'rollout-%'
            UNION
            SELECT DISTINCT session_id FROM model_invocations WHERE agent = 'codex' AND session_id LIKE 'rollout-%'
            UNION
            SELECT DISTINCT session_id FROM events WHERE agent = 'codex' AND session_id LIKE 'rollout-%';
            """, db: db)
        defer { sqlite3_finalize(findStmt) }

        var pairs: [(legacy: String, canonical: String)] = []
        while sqlite3_step(findStmt) == SQLITE_ROW {
            guard let cStr = sqlite3_column_text(findStmt, 0) else { continue }
            let legacy = String(cString: cStr)
            let canonical = AdapterHelpers.canonicalCodexFallbackSessionID(fromFilename: legacy)
            if canonical != legacy {
                pairs.append((legacy, canonical))
            }
        }

        try transactionLocked(db: db) {
            if !pairs.isEmpty {
                for (legacy, canonical) in pairs {
                    for table in ["events", "user_turns", "model_invocations", "security_incidents", "checkpoints"] {
                        let upd = try prepareLocked(
                            "UPDATE OR IGNORE \(table) SET session_id = ? WHERE agent = 'codex' AND session_id = ?;",
                            db: db
                        )
                        bindAll(upd, values: [.text(canonical), .text(legacy)])
                        try stepDoneLocked(upd, db: db)
                        sqlite3_finalize(upd)

                        if table == "events" || table == "user_turns" || table == "model_invocations" {
                            let del = try prepareLocked(
                                "DELETE FROM \(table) WHERE agent = 'codex' AND session_id = ?;",
                                db: db
                            )
                            bindAll(del, values: [.text(legacy)])
                            try stepDoneLocked(del, db: db)
                            sqlite3_finalize(del)
                        }
                    }

                    let fixRoot = try prepareLocked(
                        "UPDATE sessions SET root_session_id = ? WHERE agent = 'codex' AND root_session_id = ?;",
                        db: db
                    )
                    bindAll(fixRoot, values: [.text(canonical), .text(legacy)])
                    try stepDoneLocked(fixRoot, db: db)
                    sqlite3_finalize(fixRoot)

                    let fixParent = try prepareLocked(
                        "UPDATE sessions SET parent_session_id = ? WHERE agent = 'codex' AND parent_session_id = ?;",
                        db: db
                    )
                    bindAll(fixParent, values: [.text(canonical), .text(legacy)])
                    try stepDoneLocked(fixParent, db: db)
                    sqlite3_finalize(fixParent)

                    let checkCanon = try prepareLocked(
                        "SELECT started_ms, ended_ms, last_activity_ms, workspace_path, descendant_tokens_json FROM sessions WHERE agent = 'codex' AND session_id = ?;",
                        db: db
                    )
                    bindAll(checkCanon, values: [.text(canonical)])
                    let hasCanon = sqlite3_step(checkCanon) == SQLITE_ROW
                    let canonStarted = hasCanon ? sqlite3_column_int64(checkCanon, 0) : Int64.max
                    let canonEnded: Int64? = hasCanon && sqlite3_column_type(checkCanon, 1) != SQLITE_NULL ? sqlite3_column_int64(checkCanon, 1) : nil
                    let canonLast = hasCanon ? sqlite3_column_int64(checkCanon, 2) : Int64.min
                    let canonDesc: TokenUsageRecord? = {
                        guard hasCanon, sqlite3_column_type(checkCanon, 4) != SQLITE_NULL,
                              let c = sqlite3_column_text(checkCanon, 4) else { return nil }
                        return try? jsonDecoder.decode(TokenUsageRecord.self, from: Data(String(cString: c).utf8))
                    }()
                    sqlite3_finalize(checkCanon)

                    if !hasCanon {
                        let rename = try prepareLocked(
                            "UPDATE sessions SET session_id = ?, root_session_id = CASE WHEN root_session_id = ? THEN ? ELSE root_session_id END WHERE agent = 'codex' AND session_id = ?;",
                            db: db
                        )
                        bindAll(rename, values: [.text(canonical), .text(legacy), .text(canonical), .text(legacy)])
                        try stepDoneLocked(rename, db: db)
                        sqlite3_finalize(rename)
                    } else {
                        let readLeg = try prepareLocked(
                            "SELECT started_ms, ended_ms, last_activity_ms, workspace_path FROM sessions WHERE agent = 'codex' AND session_id = ?;",
                            db: db
                        )
                        bindAll(readLeg, values: [.text(legacy)])
                        if sqlite3_step(readLeg) == SQLITE_ROW {
                            let legStarted = sqlite3_column_int64(readLeg, 0)
                            let legEnded: Int64? = sqlite3_column_type(readLeg, 1) != SQLITE_NULL ? sqlite3_column_int64(readLeg, 1) : nil
                            let legLast = sqlite3_column_int64(readLeg, 2)
                            let legWorkspace = sqlite3_column_type(readLeg, 3) != SQLITE_NULL ? sqlite3_column_text(readLeg, 3).map { String(cString: $0) } : nil
                            sqlite3_finalize(readLeg)

                            let merge = try prepareLocked("""
                                UPDATE sessions
                                SET started_ms = ?,
                                    ended_ms = ?,
                                    last_activity_ms = ?,
                                    workspace_path = COALESCE(workspace_path, ?)
                                WHERE agent = 'codex' AND session_id = ?;
                                """, db: db)
                            bindAll(merge, values: [
                                .int64(min(canonStarted, legStarted)),
                                .int64(canonEnded ?? legEnded),
                                .int64(max(canonLast, legLast)),
                                .text(legWorkspace),
                                .text(canonical)
                            ])
                            try stepDoneLocked(merge, db: db)
                            sqlite3_finalize(merge)

                            let delSession = try prepareLocked(
                                "DELETE FROM sessions WHERE agent = 'codex' AND session_id = ?;",
                                db: db
                            )
                            bindAll(delSession, values: [.text(legacy)])
                            try stepDoneLocked(delSession, db: db)
                            sqlite3_finalize(delSession)
                        } else {
                            sqlite3_finalize(readLeg)
                        }
                    }

                    // Recompute authoritative direct call count and token totals for the merged session row.
                    let countStmt = try prepareLocked(
                        "SELECT COUNT(*) FROM events WHERE agent = 'codex' AND session_id = ?;",
                        db: db
                    )
                    bindAll(countStmt, values: [.text(canonical)])
                    let eventCount: Int64 = sqlite3_step(countStmt) == SQLITE_ROW ? sqlite3_column_int64(countStmt, 0) : 0
                    sqlite3_finalize(countStmt)

                    let tokStmt = try prepareLocked(
                        "SELECT tokens_json FROM model_invocations WHERE agent = 'codex' AND session_id = ? AND tokens_json IS NOT NULL;",
                        db: db
                    )
                    bindAll(tokStmt, values: [.text(canonical)])
                    var directRecords: [TokenUsageRecord] = []
                    while sqlite3_step(tokStmt) == SQLITE_ROW {
                        guard let tokStr = sqlite3_column_text(tokStmt, 0),
                              let rec = try? jsonDecoder.decode(TokenUsageRecord.self, from: Data(String(cString: tokStr).utf8)),
                              rec.completeness != .unavailable else { continue }
                        directRecords.append(rec)
                    }
                    sqlite3_finalize(tokStmt)

                    let combinedDirect = directRecords.isEmpty ? nil : TokenUsageRecord.combine(directRecords)
                    let combinedTree: TokenUsageRecord? = {
                        switch (combinedDirect, canonDesc) {
                        case let (d?, desc?): return TokenUsageRecord.combine([d, desc])
                        case let (d?, nil): return d
                        case let (nil, desc?): return desc
                        case (nil, nil): return nil
                        }
                    }()
                    let directJSON = combinedDirect.flatMap { try? jsonEncoder.encode($0) }.flatMap { String(data: $0, encoding: .utf8) }
                    let treeJSON = combinedTree.flatMap { try? jsonEncoder.encode($0) }.flatMap { String(data: $0, encoding: .utf8) }

                    let updateTotals = try prepareLocked("""
                        UPDATE sessions
                        SET direct_call_count = MAX(direct_call_count, ?),
                            direct_tokens_json = COALESCE(?, direct_tokens_json),
                            tree_total_tokens_json = COALESCE(?, tree_total_tokens_json)
                        WHERE agent = 'codex' AND session_id = ?;
                        """, db: db)
                    bindAll(updateTotals, values: [.int64(eventCount), .text(directJSON), .text(treeJSON), .text(canonical)])
                    try stepDoneLocked(updateTotals, db: db)
                    sqlite3_finalize(updateTotals)
                }
            }
            try executeSQLLocked("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('codex_rollout_sid_v1', '1');")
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

    public func upsertBatch(
        _ items: [ActivityHistoryItem],
        incidents: [SecurityIncident] = [],
        insertMissingOnly: Bool = false
    ) throws {
        guard !items.isEmpty || !incidents.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            try transactionLocked(db: db) {
                for item in items where isAfterClearLocked(item.timestamp) {
                    try upsertSingleLocked(item, db: db, insertMissingOnly: insertMissingOnly)
                }
                for incident in incidents where isAfterClearLocked(incident.lastSeenAt) {
                    _ = try upsertIncidentLocked(incident, db: db, insertMissingOnly: insertMissingOnly)
                }
            }
        }
    }

    /// Upserts security incidents into `security_incidents` and writes timeline anchor items into `events`
    /// only when an incident is newly observed or escalates in severity/outcome/action state.
    public func upsertIncidentsAndAnchors(
        _ incidents: [SecurityIncident],
        source: EventSource,
        historyItems: [ActivityHistoryItem] = [],
        observationCursors: [OSObservationStream: OSObservationCursor] = [:]
    ) throws -> Bool {
        guard !incidents.isEmpty || !historyItems.isEmpty || !observationCursors.isEmpty else { return false }
        return try lock.withLock {
            guard let db else { throw databaseUnavailable }
            var changed = false
            try transactionLocked(db: db) {
                for item in historyItems where isAfterClearLocked(item.timestamp) {
                    try upsertSingleLocked(item, db: db)
                    changed = true
                }
                for inc in incidents where isAfterClearLocked(inc.lastSeenAt) {
                    let shouldWriteAnchor = try upsertIncidentLocked(inc, db: db)
                    changed = true
                    if shouldWriteAnchor {
                        let isBlocked = inc.actionState == .blockedByRule || inc.actionState == .blockedByEmergencyStop
                        let anchor = ActivityHistoryItem(
                            id: "inc-\(inc.incidentID)",
                            idempotencyKey: "incident|\(inc.incidentID)",
                            recordKind: .securityIncident,
                            timestamp: inc.lastSeenAt,
                            agent: inc.agent,
                            sessionID: inc.sessionID ?? "guard",
                            workingDirectory: inc.workspacePath,
                            category: .other,
                            toolName: inc.ruleID,
                            title: inc.title,
                            summary: inc.summary,
                            status: isBlocked ? .cancelled : .completed,
                            source: source,
                            severity: inc.severity == .critical ? .critical : (inc.severity == .warning ? .warning : .notice),
                            isBlocked: isBlocked,
                            ruleID: inc.ruleID,
                            incidentID: inc.incidentID
                        )
                        try upsertSingleLocked(anchor, db: db)
                    }
                }
                for (stream, cursor) in observationCursors {
                    if let previous = try loadObservationCursorLocked(for: stream, db: db),
                       previous.instanceID == cursor.instanceID, previous.sequence >= cursor.sequence { continue }
                    let stmt = try prepareLocked("""
                        INSERT INTO schema_meta(key, value) VALUES (?, ?)
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value WHERE schema_meta.value != excluded.value;
                        """, db: db)
                    defer { sqlite3_finalize(stmt) }
                    bindAll(stmt, values: [.text("os_\(stream.rawValue)_cursor"), .text("\(cursor.instanceID.uuidString):\(cursor.sequence)")])
                    try stepDoneLocked(stmt, db: db)
                }
            }
            return changed
        }
    }

    public func loadObservationCursor(for stream: OSObservationStream) throws -> OSObservationCursor? {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            return try loadObservationCursorLocked(for: stream, db: db)
        }
    }

    private func loadObservationCursorLocked(for stream: OSObservationStream, db: OpaquePointer) throws -> OSObservationCursor? {
        let stmt = try prepareLocked("SELECT value FROM schema_meta WHERE key = ?;", db: db)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: "os_\(stream.rawValue)_cursor")
        let result = sqlite3_step(stmt)
        if result == SQLITE_DONE { return nil }
        guard result == SQLITE_ROW, let value = sqlite3_column_text(stmt, 0) else { throw sqliteError(db, result: result) }
        let parts = String(cString: value).split(separator: ":", maxSplits: 1)
        guard parts.count == 2, let instance = UUID(uuidString: String(parts[0])), let sequence = UInt64(parts[1]) else { throw CocoaError(.fileReadCorruptFile) }
        return OSObservationCursor(instanceID: instance, sequence: sequence)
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
            let update = try prepareLocked("UPDATE events SET file_ops_json = ?, summary = ?, file_paths = ? WHERE id = ?;", db: db)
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
                    bindText(update, index: 3, value: item.filePathsSearchText)
                    bindText(update, index: 4, value: item.id)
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
            if result == SQLITE_BUSY {
                _ = sqlite3_wal_checkpoint_v2(db, nil, SQLITE_CHECKPOINT_PASSIVE, nil, nil)
                return
            }
            guard result == SQLITE_OK else { throw sqliteError(db, result: result) }
        }
    }

    private func isAfterClearLocked(_ date: Date) -> Bool {
        clearedThroughMs.map { Self.toMs(date) > $0 } ?? true
    }

    private func upsertSingleLocked(_ item: ActivityHistoryItem, db: OpaquePointer, insertMissingOnly: Bool = false) throws {
        // The replay key identifies an observation; a producer's row ID can be reused or upgraded.
        var effectiveID = item.id
        var effectiveKey = item.idempotencyKey
        var existingTimestampMs: Int64?
        let itemTimestamp = Self.toMs(item.timestamp)
        let timestampSuffix = "|ts|\(itemTimestamp)"
        let osAliasKey: String? = {
            guard effectiveKey.hasPrefix("es-file|") || effectiveKey.hasPrefix("es-sec|") else { return nil }
            return effectiveKey.hasSuffix(timestampSuffix)
                ? String(effectiveKey.dropLast(timestampSuffix.count))
                : effectiveKey + timestampSuffix
        }()

        let lookupSQL = """
            SELECT id, timestamp_ms, status, idempotency_key, agent, session_id, tool_name, record_kind
            FROM events
            WHERE idempotency_key = ? OR (idempotency_key = ? AND timestamp_ms = ?) OR id = ?
            ORDER BY CASE WHEN idempotency_key = ? THEN 0 WHEN idempotency_key = ? THEN 1 ELSE 2 END
            LIMIT 1;
            """
        let lookupStmt = try prepareLocked(lookupSQL, db: db)
        defer { sqlite3_finalize(lookupStmt) }
        bindAll(lookupStmt, values: [
            .text(effectiveKey), .text(osAliasKey), .int64(itemTimestamp), .text(item.id),
            .text(effectiveKey), .text(osAliasKey)
        ])
        let lookupResult = sqlite3_step(lookupStmt)
        if lookupResult == SQLITE_ROW {
            func column(_ index: Int32) -> String? {
                sqlite3_column_text(lookupStmt, index).map { String(cString: $0) }
            }
            guard let storedID = column(0), let storedKey = column(3) else {
                throw sqliteError(db, result: SQLITE_CORRUPT)
            }
            let storedTimestamp = sqlite3_column_int64(lookupStmt, 1)
            let storedStatus = column(2)
            let uuidKey = "tool|\(storedID)"
            let sameTool = item.recordKind == .toolCall && column(7) == item.recordKind.rawValue &&
                column(4) == item.agent.rawValue && column(5) == item.sessionID && column(6) == item.toolName
            let isToolKeyUpgrade = sameTool && storedTimestamp == itemTimestamp &&
                (storedKey == uuidKey || effectiveKey == uuidKey)
            let isOSKeyUpgrade = storedKey == osAliasKey && storedTimestamp == itemTimestamp

            if storedKey == effectiveKey || isToolKeyUpgrade || isOSKeyUpgrade {
                effectiveID = storedID
                existingTimestampMs = storedTimestamp
                // Never move a resolved tool call or turn back to its fallback UUID key.
                if sameTool, effectiveKey == uuidKey { effectiveKey = storedKey }
                if isOSKeyUpgrade, storedKey.hasSuffix(timestampSuffix) { effectiveKey = storedKey }
                sqlite3_reset(lookupStmt)
                if storedKey != effectiveKey {
                    let update = try prepareLocked("UPDATE events SET idempotency_key = ? WHERE id = ?;", db: db)
                    defer { sqlite3_finalize(update) }
                    bindAll(update, values: [.text(effectiveKey), .text(storedID)])
                    try stepDoneLocked(update, db: db)
                }
                if insertMissingOnly && (storedStatus != ToolStatus.running.rawValue || item.status == .running) {
                    return
                }
            } else {
                // Two distinct observations with the same producer ID must both survive.
                effectiveID = UUID().uuidString
            }
        } else if lookupResult != SQLITE_DONE {
            throw sqliteError(db, result: lookupResult)
        }
        sqlite3_reset(lookupStmt)

        let completedMs = item.completedAt.map(Self.toMs)
        if existingTimestampMs == nil, effectiveKey.hasPrefix("turn|"), let completedMs,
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
                exit_code, error_message, process_id, file_ops_json, model_json,
                turn_id, invocation_id, parent_session_id, surface, file_paths,
                verification_state, agent_confidence, session_confidence, parent_tool_call_id,
                supporting_count, observed_bytes
            ) VALUES (
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?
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
                model_json = COALESCE(excluded.model_json, events.model_json),
                turn_id = COALESCE(excluded.turn_id, events.turn_id),
                invocation_id = COALESCE(excluded.invocation_id, events.invocation_id),
                parent_session_id = COALESCE(excluded.parent_session_id, events.parent_session_id),
                surface = COALESCE(excluded.surface, events.surface),
                file_paths = COALESCE(excluded.file_paths, events.file_paths),
                verification_state = CASE
                    WHEN events.verification_state = 'corroborated' OR excluded.verification_state = 'corroborated' THEN 'corroborated'
                    WHEN events.verification_state = 'os_observed' OR excluded.verification_state = 'os_observed' THEN 'os_observed'
                    ELSE COALESCE(excluded.verification_state, events.verification_state)
                END,
                agent_confidence = COALESCE(excluded.agent_confidence, events.agent_confidence),
                session_confidence = COALESCE(excluded.session_confidence, events.session_confidence),
                parent_tool_call_id = COALESCE(excluded.parent_tool_call_id, events.parent_tool_call_id),
                supporting_count = MAX(events.supporting_count, excluded.supporting_count),
                observed_bytes = COALESCE(excluded.observed_bytes, events.observed_bytes)
            WHERE (excluded.status != 'running' OR events.status = 'running')
              AND (excluded.status != 'unknown' OR events.status IN ('running', 'unknown'));
        """

        let stmt = try prepareLocked(upsertSQL, db: db)
        defer { sqlite3_finalize(stmt) }
        let modelJSON = try item.model.map { String(decoding: try jsonEncoder.encode($0), as: UTF8.self) }
        let filePaths = item.filePathsSearchText
        func nonEmpty(_ s: String?) -> String? {
            guard let s, !s.isEmpty else { return nil }
            return s
        }
        bindAll(stmt, values: [
            .text(effectiveID),
            .text(effectiveKey),
            .text(item.recordKind.rawValue),
            .int64(tsMs),
            .int64(completedMs),
            .double(durationVal),
            .text(item.agent.rawValue),
            .text(item.sessionID),
            .text(nonEmpty(item.workingDirectory)),
            .text(item.category.rawValue),
            .text(item.toolName),
            .text(item.title),
            .text(item.summary),
            .text(nonEmpty(item.argumentsSummary)),
            .text(item.status.rawValue),
            .text(item.source.rawValue),
            .int(Int32(item.severity.rawValue)),
            .int(item.isBlocked ? 1 : 0),
            .text(nonEmpty(item.ruleID)),
            .text(nonEmpty(item.incidentID)),
            .text(nonEmpty(item.executable)),
            .text(nonEmpty(item.domain)),
            .text(nonEmpty(item.endpoint)),
            .text(item.destinationClass?.rawValue),
            .text(nonEmpty(item.mcpTool)),
            .int64(item.exitCode.map(Int64.init)),
            .text(nonEmpty(item.errorMessage)),
            .int(item.processID),
            .text(fileOpsJSON),
            .text(modelJSON),
            .text(nonEmpty(item.turnID)),
            .text(nonEmpty(item.invocationID)),
            .text(nonEmpty(item.parentSessionID)),
            .text(item.surface?.rawValue),
            .text(nonEmpty(filePaths)),
            .text(item.verificationState?.rawValue),
            .text(item.agentConfidence?.rawValue),
            .text(item.sessionConfidence?.rawValue),
            .text(nonEmpty(item.parentToolCallID)),
            .int(Int32(item.supportingObservationCount)),
            .int64(item.observedByteCount.map { Int64(min($0, UInt64(Int64.max))) })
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
        // Skip high-churn routine in-workspace OS file observations from resource frequency indexing;
        // preserve all tool calls, external/outside-workspace writes, sensitive reads, executions, and network resources.
        if item.recordKind == .processObservation && item.category == .file &&
            !item.isBlocked && item.severity == .normal &&
            item.fileOperations.allSatisfy({ !$0.isOutsideWorkspace })
        {
            return
        }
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

    public func saveCheckpoint(filePath: String, byteOffset: UInt64, inode: UInt64) throws {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            try saveCheckpointLocked(filePath: filePath, byteOffset: byteOffset, inode: inode, db: db)
        }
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
        retentionDays: Int = defaultDetailedRetentionDays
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
                    _ = try upsertIncidentLocked(incident, db: db, insertMissingOnly: true)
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

    /// One-time migration recovery from legacy JSONL journals into authoritative `history.sqlite`.
    /// Retires and deletes legacy `.jsonl` journal files only after durable SQLite commit succeeds.
    public func recoverAndRetireJournalsIfNeeded(
        journalDirectory: URL,
        retentionDays: Int = defaultDetailedRetentionDays
    ) async throws -> Int {
        let fm = FileManager.default
        let files: [URL]
        do {
            files = try fm.contentsOfDirectory(
                at: journalDirectory,
                includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .contentModificationDateKey],
                options: [.skipsHiddenFiles]
            )
            .filter { $0.pathExtension == "jsonl" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        } catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError {
            try? markJournalsRetired()
            return 0
        }
        guard !files.isEmpty else {
            try? markJournalsRetired()
            return 0
        }

        let retentionCutoff = Date().addingTimeInterval(-Double(max(1, retentionDays)) * 86_400)
        let cutoff = max(historyClearedThrough ?? .distantPast, retentionCutoff)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = SpoolPaths.decodeDate

        var itemsByKey: [String: ActivityHistoryItem] = [:]
        var incidentsByID: [String: SecurityIncident] = [:]

        for file in files {
            let vals = try? file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .contentModificationDateKey])
            guard vals?.isRegularFile == true, vals?.isSymbolicLink == false else { continue }
            guard let modified = vals?.contentModificationDate, modified >= cutoff else { continue }
            for try await line in file.lines {
                guard let data = line.data(using: .utf8),
                      let record = try? decoder.decode(JournalRecord.self, from: data),
                      record.timestamp > cutoff else { continue }
                itemsByKey[record.item.idempotencyKey] = record.item
                if let incident = record.incident,
                   incident.occurrenceCount >= (incidentsByID[incident.incidentID]?.occurrenceCount ?? 0) {
                    incidentsByID[incident.incidentID] = incident
                }
            }
        }

        let recoveredItems = Array(itemsByKey.values)
        let recoveredIncidents = Array(incidentsByID.values)
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            try transactionLocked(db: db) {
                for item in recoveredItems where isAfterClearLocked(item.timestamp) {
                    try upsertSingleLocked(item, db: db, insertMissingOnly: true)
                }
                for incident in recoveredIncidents where isAfterClearLocked(incident.lastSeenAt) {
                    _ = try upsertIncidentLocked(incident, db: db, insertMissingOnly: true)
                }
                try executeSQLLocked("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('journal_retired_v1', '1');")
            }
        }
        for file in files {
            try? fm.removeItem(at: file)
        }
        return recoveredItems.count + recoveredIncidents.count
    }

    private func markJournalsRetired() throws {
        try lock.withLock {
            guard db != nil else { throw databaseUnavailable }
            try executeSQLLocked("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('journal_retired_v1', '1');")
        }
    }

    // MARK: - Querying, Keyset Pagination & Resource Analytics

    public func markCorroborated(idempotencyKeys: [String]) throws {
        guard !idempotencyKeys.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let update = try prepareLocked("""
                UPDATE events
                SET verification_state = 'corroborated',
                    supporting_count = COALESCE(supporting_count, 0) + 1
                WHERE idempotency_key = ?;
                """, db: db)
            defer { sqlite3_finalize(update) }
            try transactionLocked(db: db) {
                for key in idempotencyKeys {
                    bindText(update, index: 1, value: key)
                    try stepDoneLocked(update, db: db)
                    sqlite3_reset(update)
                }
            }
        }
    }

    private static let eventColumns = """
        e.id, e.idempotency_key, e.record_kind, e.timestamp_ms, e.completed_ms, e.duration,
        e.agent, e.session_id, e.working_dir, e.category, e.tool_name, e.title, e.summary,
        e.arguments_summary, e.status, e.source, e.severity, e.is_blocked, e.rule_id, e.incident_id,
        e.executable, e.domain, e.endpoint, e.destination_class, e.mcp_tool,
        e.exit_code, e.error_message, e.process_id, e.file_ops_json, e.model_json,
        e.turn_id, e.invocation_id, e.parent_session_id, e.surface,
        e.verification_state, e.agent_confidence, e.session_confidence, e.parent_tool_call_id,
        e.supporting_count, e.observed_bytes
        """

    public func query(_ q: ActivityHistoryQuery) -> ActivityQueryPage {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return ActivityQueryPage(items: [], totalMatchingCount: 0, nextCursor: nil) }

        var clauses: [String] = []
        var bindValues: [SQLBindValue] = []

        var evidenceClauses: [String] = []
        if !q.eventIDs.isEmpty {
            let ids = q.eventIDs.sorted()
            let placeholders = ids.map { _ in "?" }.joined(separator: ",")
            evidenceClauses.append("e.id IN (\(placeholders))")
            bindValues.append(contentsOf: ids.map(SQLBindValue.text))
        }
        if let incidentID = q.linkedIncidentID {
            evidenceClauses.append("(e.incident_id = ? AND e.record_kind != 'security_incident')")
            bindValues.append(.text(incidentID))
        }
        if !evidenceClauses.isEmpty {
            clauses.append("(" + evidenceClauses.joined(separator: " OR ") + ")")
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
        if let visibility = activityVisibilityFilter(excludingAgents: q.excludingAgents) {
            clauses.append(visibility.clause)
            bindValues.append(contentsOf: visibility.binds)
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

        if let verification = q.verificationState {
            clauses.append("e.verification_state = ?")
            bindValues.append(.text(verification.rawValue))
        }

        if let parentCallID = q.parentToolCallID, !parentCallID.isEmpty {
            clauses.append("e.parent_tool_call_id = ?")
            bindValues.append(.text(parentCallID))
        }

        let trimmedSearch = q.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedSearch.isEmpty {
            if let ftsQuery = buildFTSMatchExpression(trimmedSearch) {
                clauses.append("e.rowid IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)")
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

        // Count matching rows before applying cursor (skipped when caller only needs the page items)
        var totalMatching = 0
        if q.includeTotalCount {
            let countSQL = "SELECT COUNT(*) FROM events e \(baseWhere);"
            var countStmt: OpaquePointer?
            if sqlite3_prepare_v2(db, countSQL, -1, &countStmt, nil) == SQLITE_OK, let countStmt {
                defer { sqlite3_finalize(countStmt) }
                bindAll(countStmt, values: bindValues)
                if sqlite3_step(countStmt) == SQLITE_ROW {
                    totalMatching = Int(sqlite3_column_int64(countStmt, 0))
                }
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
        if !q.includeTotalCount {
            totalMatching = items.count
        }

        return ActivityQueryPage(items: items, totalMatchingCount: totalMatching, nextCursor: nextCursor)
    }

    public func exportMatching(_ baseQuery: ActivityHistoryQuery) -> [ActivityHistoryItem] {
        var collected: [ActivityHistoryItem] = []
        var cursor: ActivityKeysetCursor? = nil
        repeat {
            var pageQuery = baseQuery
            pageQuery.cursor = cursor
            pageQuery.limit = 1000
            pageQuery.includeTotalCount = false
            let page = query(pageQuery)
            collected.append(contentsOf: page.items)
            cursor = page.nextCursor
        } while cursor != nil
        return collected
    }

    public func verifySearchIntegrity() -> Bool {
        lock.withLock {
            guard db != nil else { return false }
            do {
                try executeSQLLocked("INSERT INTO events_fts(events_fts) VALUES('integrity-check');")
                return true
            } catch {
                return false
            }
        }
    }

    public func resourceFrequencies(
        kind: ResourceKind,
        agent: AgentKind? = nil,
        excludingAgents: Set<AgentKind> = [],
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
        if let visibility = activityVisibilityFilter(excludingAgents: excludingAgents) {
            clauses.append(visibility.clause)
            binds.append(contentsOf: visibility.binds)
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

    private func activityVisibilityFilter(excludingAgents: Set<AgentKind>) -> (clause: String, binds: [SQLBindValue])? {
        guard !excludingAgents.isEmpty else { return nil }
        let placeholders = Array(repeating: "?", count: excludingAgents.count).joined(separator: ",")
        return ("(e.agent NOT IN (\(placeholders)) OR (e.is_blocked = 1 AND e.record_kind IN ('process_observation', 'socket_observation')))",
                excludingAgents.map { .text($0.rawValue) })
    }

    public func facets(excludingAgents: Set<AgentKind> = []) -> HistoryFacets {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return HistoryFacets() }

        let visibility = activityVisibilityFilter(excludingAgents: excludingAgents)
        let condition = visibility?.clause ?? "1 = 1"
        let binds = visibility?.binds ?? []
        func fetchStrings(_ sql: String) -> [String] {
            var out: [String] = []
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt {
                defer { sqlite3_finalize(stmt) }
                bindAll(stmt, values: binds)
                while sqlite3_step(stmt) == SQLITE_ROW {
                    if let c = sqlite3_column_text(stmt, 0) {
                        let s = String(cString: c)
                        if !s.isEmpty { out.append(s) }
                    }
                }
            }
            return out
        }

        let sessions = fetchStrings("SELECT DISTINCT session_id FROM events e WHERE \(condition) ORDER BY session_id ASC LIMIT 200;")
        let projects = fetchStrings("SELECT DISTINCT working_dir FROM events e WHERE \(condition) AND working_dir IS NOT NULL AND working_dir != '' ORDER BY working_dir ASC LIMIT 200;")
        let tools = fetchStrings("SELECT DISTINCT tool_name FROM events e WHERE \(condition) AND tool_name != '' ORDER BY tool_name ASC LIMIT 200;")

        var counts: [ActivityRecordKind: Int] = [:]
        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT record_kind, COUNT(*) FROM events e WHERE \(condition) GROUP BY record_kind;", -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, values: binds)
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let c = sqlite3_column_text(stmt, 0),
                   let kind = ActivityRecordKind(rawValue: String(cString: c)) {
                    counts[kind] = Int(sqlite3_column_int64(stmt, 1))
                }
            }
        }

        return HistoryFacets(sessions: sessions, projects: projects, tools: tools, countByKind: counts)
    }

    public struct TodayToolCallHydration: Sendable {
        public let categoryCountsByAgent: [AgentKind: [ToolSummaryBucket: Int]]
        public let recentItems: [ActivityHistoryItem]
        public let lastActivityAtByAgent: [AgentKind: Date]
        public let lastEventSourceByAgent: [AgentKind: EventSource]
        public let lastHookEventAtByAgent: [AgentKind: Date]

        public init(
            categoryCountsByAgent: [AgentKind: [ToolSummaryBucket: Int]] = [:],
            recentItems: [ActivityHistoryItem] = [],
            lastActivityAtByAgent: [AgentKind: Date] = [:],
            lastEventSourceByAgent: [AgentKind: EventSource] = [:],
            lastHookEventAtByAgent: [AgentKind: Date] = [:]
        ) {
            self.categoryCountsByAgent = categoryCountsByAgent
            self.recentItems = recentItems
            self.lastActivityAtByAgent = lastActivityAtByAgent
            self.lastEventSourceByAgent = lastEventSourceByAgent
            self.lastHookEventAtByAgent = lastHookEventAtByAgent
        }
    }

    public func queryTodayToolCallCounts(since startOfDay: Date) throws -> [AgentKind: [ToolSummaryBucket: Int]] {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            return try queryTodayToolCallCountsLocked(sinceMs: Self.toMs(startOfDay), db: db)
        }
    }

    private func queryTodayToolCallCountsLocked(sinceMs: Int64, db: OpaquePointer) throws -> [AgentKind: [ToolSummaryBucket: Int]] {
        let stmt = try prepareLocked("""
            SELECT agent, category, COUNT(*) FROM events
            WHERE record_kind = 'tool_call' AND tool_name != 'model_invocation' AND timestamp_ms >= ?
            GROUP BY agent, category;
            """, db: db)
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int64(stmt, 1, sinceMs)
        var counts: [AgentKind: [ToolSummaryBucket: Int]] = [:]
        var result = sqlite3_step(stmt)
        while result == SQLITE_ROW {
            if let agentRaw = sqlite3_column_text(stmt, 0),
               let categoryRaw = sqlite3_column_text(stmt, 1),
               let agent = AgentKind(rawValue: String(cString: agentRaw)),
               let category = ToolCategory(rawValue: String(cString: categoryRaw)) {
                counts[agent, default: [:]][category.summaryBucket, default: 0] += Int(sqlite3_column_int64(stmt, 2))
            }
            result = sqlite3_step(stmt)
        }
        guard result == SQLITE_DONE else { throw sqliteError(db, result: result) }
        return counts
    }

    /// Queries today's persisted `tool_call` counts, recent items, and latest per-agent timestamps
    /// so `EventStore` restores accurate daily tool metrics when `JSONLTailer` resumes from a checkpoint.
    public func queryTodayToolCallHydration(
        since startOfDay: Date,
        recentLimit: Int = 1000
    ) -> TodayToolCallHydration {
        lock.withLock {
            guard let db else { return TodayToolCallHydration() }
            let sinceMs = Self.toMs(startOfDay)

            let countsByAgent = (try? queryTodayToolCallCountsLocked(sinceMs: sinceMs, db: db)) ?? [:]

            var lastActivityAtByAgent: [AgentKind: Date] = [:]
            var lastEventSourceByAgent: [AgentKind: EventSource] = [:]
            var lastHookEventAtByAgent: [AgentKind: Date] = [:]
            let latestSQL = """
                SELECT agent, source, MAX(COALESCE(completed_ms, timestamp_ms))
                FROM events
                WHERE record_kind = 'tool_call' AND timestamp_ms >= ?
                GROUP BY agent, source;
                """
            var latestStmt: OpaquePointer?
            if sqlite3_prepare_v2(db, latestSQL, -1, &latestStmt, nil) == SQLITE_OK, let latestStmt {
                defer { sqlite3_finalize(latestStmt) }
                sqlite3_bind_int64(latestStmt, 1, sinceMs)
                while sqlite3_step(latestStmt) == SQLITE_ROW {
                    guard let agentCStr = sqlite3_column_text(latestStmt, 0),
                          let srcCStr = sqlite3_column_text(latestStmt, 1),
                          let agent = AgentKind(rawValue: String(cString: agentCStr)),
                          let source = EventSource(rawValue: String(cString: srcCStr)) else {
                        continue
                    }
                    let ts = Date(timeIntervalSince1970: Double(sqlite3_column_int64(latestStmt, 2)) / 1000.0)
                    if ts >= (lastActivityAtByAgent[agent] ?? .distantPast) {
                        lastActivityAtByAgent[agent] = ts
                        lastEventSourceByAgent[agent] = source
                    }
                    if source == .harnessHook, ts >= (lastHookEventAtByAgent[agent] ?? .distantPast) {
                        lastHookEventAtByAgent[agent] = ts
                    }
                }
            }

            var recentItems: [ActivityHistoryItem] = []
            let cappedLimit = max(1, recentLimit)
            let recentSQL = """
                SELECT \(Self.eventColumns)
                FROM events e
                WHERE e.record_kind = 'tool_call' AND e.timestamp_ms >= ?
                ORDER BY e.timestamp_ms DESC
                LIMIT ?;
                """
            var recentStmt: OpaquePointer?
            if sqlite3_prepare_v2(db, recentSQL, -1, &recentStmt, nil) == SQLITE_OK, let recentStmt {
                defer { sqlite3_finalize(recentStmt) }
                sqlite3_bind_int64(recentStmt, 1, sinceMs)
                sqlite3_bind_int(recentStmt, 2, Int32(cappedLimit))
                while sqlite3_step(recentStmt) == SQLITE_ROW {
                    if let item = decodeRow(recentStmt) {
                        recentItems.append(item)
                    }
                }
            }

            return TodayToolCallHydration(
                categoryCountsByAgent: countsByAgent,
                recentItems: recentItems,
                lastActivityAtByAgent: lastActivityAtByAgent,
                lastEventSourceByAgent: lastEventSourceByAgent,
                lastHookEventAtByAgent: lastHookEventAtByAgent
            )
        }
    }

    // MARK: - Security Incidents

    public func upsertIncident(_ incident: SecurityIncident) throws {
        try upsertBatch([], incidents: [incident])
    }

    private func upsertIncidentLocked(_ incident: SecurityIncident, db: OpaquePointer, insertMissingOnly: Bool = false) throws -> Bool {
        var existingMeta: (severityRank: Int32, actionState: String, outcome: String, status: String)?
        let inspectStmt = try prepareLocked("""
            SELECT severity, action_state, outcome, status
            FROM security_incidents WHERE incident_id = ? LIMIT 1;
            """, db: db)
        defer { sqlite3_finalize(inspectStmt) }
        bindText(inspectStmt, index: 1, value: incident.incidentID)
        if sqlite3_step(inspectStmt) == SQLITE_ROW {
            existingMeta = (
                severityRank: sqlite3_column_int(inspectStmt, 0),
                actionState: sqlite3_column_text(inspectStmt, 1).map { String(cString: $0) } ?? "",
                outcome: sqlite3_column_text(inspectStmt, 2).map { String(cString: $0) } ?? "",
                status: sqlite3_column_text(inspectStmt, 3).map { String(cString: $0) } ?? ""
            )
        }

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
        guard sqlite3_changes(db) > 0 else { return false }
        guard let existing = existingMeta else { return true }
        return Int32(incident.severity.rank) > existing.severityRank
            || incident.actionState.rawValue != existing.actionState
            || incident.outcome.rawValue != existing.outcome
            || incident.status.rawValue != existing.status
    }

    public func queryIncidents(
        status: IncidentStatus? = nil,
        agent: AgentKind? = nil,
        incidentID: String? = nil,
        linkedTo event: ActivityHistoryItem? = nil,
        excludingAgents: Set<AgentKind> = [],
        since: Date? = nil,
        limit: Int? = 200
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
        if let visibility = incidentVisibilityFilter(excludingAgents: excludingAgents) {
            clauses.append(visibility.clause)
            bindValues.append(contentsOf: visibility.binds)
        }
        if let since {
            clauses.append("last_seen_ms >= ?")
            bindValues.append(.int64(Self.toMs(since)))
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
            \(limit == nil ? "" : "LIMIT ?");
        """
        if let limit { bindValues.append(.int(Int32(max(1, min(limit, 1000))))) }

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

    public func acknowledgeAllIncidents(excludingAgents: Set<AgentKind> = []) throws {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            var sql = "UPDATE security_incidents SET status = 'acknowledged' WHERE status = 'unresolved'"
            let visibility = incidentVisibilityFilter(excludingAgents: excludingAgents)
            if let visibility { sql += " AND \(visibility.clause)" }
            let stmt = try prepareLocked(sql, db: db)
            defer { sqlite3_finalize(stmt) }
            bindAll(stmt, values: visibility?.binds ?? [])
            try stepDoneLocked(stmt, db: db)
        }
    }

    private func incidentVisibilityFilter(excludingAgents: Set<AgentKind>) -> (clause: String, binds: [SQLBindValue])? {
        guard !excludingAgents.isEmpty else { return nil }
        let placeholders = Array(repeating: "?", count: excludingAgents.count).joined(separator: ",")
        return ("(agent NOT IN (\(placeholders)) OR (source_label IN ('Endpoint Security', 'Network Filter') AND outcome = 'denied'))",
                excludingAgents.map { .text($0.rawValue) })
    }

    public func unresolvedIncidentCount(excludingAgents: Set<AgentKind> = []) -> Int {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return 0 }

        var stmt: OpaquePointer?
        if sqlite3_prepare_v2(db, "SELECT agent, COUNT(*), SUM(CASE WHEN source_label IN ('Endpoint Security', 'Network Filter') AND outcome = 'denied' THEN 1 ELSE 0 END) FROM security_incidents WHERE status = 'unresolved' GROUP BY agent;", -1, &stmt, nil) == SQLITE_OK, let stmt {
            defer { sqlite3_finalize(stmt) }
            var count = 0
            while sqlite3_step(stmt) == SQLITE_ROW {
                if let raw = sqlite3_column_text(stmt, 0),
                   let agent = AgentKind(rawValue: String(cString: raw)) {
                    count += Int(sqlite3_column_int64(stmt, excludingAgents.contains(agent) ? 2 : 1))
                }
            }
            return count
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

    // MARK: - Sessions, Turns, Invocations & Token Watermarks (v0.3.0)

    public func loadTokenWatermark(for filePath: String) -> TokenFileWatermark? {
        let canonical = URL(fileURLWithPath: filePath).resolvingSymlinksInPath().path
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return nil }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT watermark_json FROM token_watermarks WHERE file_path = ? LIMIT 1;", -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return nil
        }
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: canonical)
        guard sqlite3_step(stmt) == SQLITE_ROW, let c = sqlite3_column_text(stmt, 0) else { return nil }
        return try? jsonDecoder.decode(TokenFileWatermark.self, from: Data(String(cString: c).utf8))
    }

    public func saveTokenWatermark(_ watermark: TokenFileWatermark) throws {
        try saveTokenWatermarks([watermark])
    }

    public func saveTokenWatermarks(_ watermarks: [TokenFileWatermark]) throws {
        guard !watermarks.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let stmt = try prepareLocked("""
                INSERT INTO token_watermarks (file_path, inode, byte_offset, watermark_json, updated_ms)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    inode = excluded.inode,
                    byte_offset = excluded.byte_offset,
                    watermark_json = excluded.watermark_json,
                    updated_ms = excluded.updated_ms;
                """, db: db)
            defer { sqlite3_finalize(stmt) }
            try transactionLocked(db: db) {
                let nowMs = Self.toMs(Date())
                for watermark in watermarks {
                    let canonical = URL(fileURLWithPath: watermark.filePath).resolvingSymlinksInPath().path
                    let normalized = TokenFileWatermark(
                        filePath: canonical,
                        inode: watermark.inode,
                        byteOffset: watermark.byteOffset,
                        lastCodexTotals: watermark.lastCodexTotals,
                        activeTurnID: watermark.activeTurnID,
                        activeTurnStartedAt: watermark.activeTurnStartedAt,
                        forkBaselineHandled: watermark.forkBaselineHandled
                    )
                    let json = String(decoding: try jsonEncoder.encode(normalized), as: UTF8.self)
                    bindText(stmt, index: 1, value: canonical)
                    sqlite3_bind_int64(stmt, 2, Int64(clamping: normalized.inode))
                    sqlite3_bind_int64(stmt, 3, Int64(clamping: normalized.byteOffset))
                    bindText(stmt, index: 4, value: json)
                    sqlite3_bind_int64(stmt, 5, nowMs)
                    try stepDoneLocked(stmt, db: db)
                    sqlite3_reset(stmt)
                }
            }
        }
    }

    public func upsertUserTurns(_ turns: [UserTurnRecord]) throws {
        guard !turns.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let stmt = try prepareLocked("""
                INSERT INTO user_turns (agent, session_id, turn_id, started_ms, completed_ms, invocation_ids_json, tool_call_count)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent, session_id, turn_id) DO UPDATE SET
                    started_ms = MIN(user_turns.started_ms, excluded.started_ms),
                    completed_ms = COALESCE(excluded.completed_ms, user_turns.completed_ms),
                    invocation_ids_json = excluded.invocation_ids_json,
                    tool_call_count = MAX(user_turns.tool_call_count, excluded.tool_call_count);
                """, db: db)
            defer { sqlite3_finalize(stmt) }
            try transactionLocked(db: db) {
                for turn in turns where isAfterClearLocked(turn.startedAt) {
                    let invJSON = String(decoding: try jsonEncoder.encode(turn.invocationIDs), as: UTF8.self)
                    bindAll(stmt, values: [
                        .text(turn.agent.rawValue),
                        .text(turn.sessionID),
                        .text(turn.turnID),
                        .int64(Self.toMs(turn.startedAt)),
                        .int64(turn.completedAt.map(Self.toMs)),
                        .text(invJSON),
                        .int64(Int64(turn.toolCallCount))
                    ])
                    try stepDoneLocked(stmt, db: db)
                    sqlite3_reset(stmt)
                }
            }
        }
    }

    public func upsertModelInvocations(_ invocations: [ModelInvocationRecord]) throws {
        guard !invocations.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let stmt = try prepareLocked("""
                INSERT INTO model_invocations (
                    agent, session_id, invocation_id, turn_id, model_name, provider, reasoning_effort,
                    surface, started_ms, completed_ms, duration_ms, tokens_json, attribution_scope_json, tool_call_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent, session_id, invocation_id) DO UPDATE SET
                    turn_id = COALESCE(excluded.turn_id, model_invocations.turn_id),
                    model_name = COALESCE(excluded.model_name, model_invocations.model_name),
                    provider = COALESCE(excluded.provider, model_invocations.provider),
                    reasoning_effort = COALESCE(excluded.reasoning_effort, model_invocations.reasoning_effort),
                    surface = CASE WHEN excluded.surface != 'unknown' THEN excluded.surface ELSE model_invocations.surface END,
                    started_ms = MIN(model_invocations.started_ms, excluded.started_ms),
                    completed_ms = COALESCE(excluded.completed_ms, model_invocations.completed_ms),
                    duration_ms = COALESCE(excluded.duration_ms, model_invocations.duration_ms),
                    tokens_json = COALESCE(excluded.tokens_json, model_invocations.tokens_json),
                    attribution_scope_json = excluded.attribution_scope_json,
                    tool_call_count = MAX(model_invocations.tool_call_count, excluded.tool_call_count);
                """, db: db)
            defer { sqlite3_finalize(stmt) }
            try transactionLocked(db: db) {
                for inv in invocations where isAfterClearLocked(inv.startedAt) {
                    let tokJSON = String(decoding: try jsonEncoder.encode(inv.tokens), as: UTF8.self)
                    let scopeJSON = String(decoding: try jsonEncoder.encode(inv.attributionScope), as: UTF8.self)
                    let durMs = (inv.thinkingDurationMs ?? inv.apiDurationMs).map(Double.init)
                    let callCount: Int = {
                        switch inv.attributionScope {
                        case .singleTool: return max(1, inv.toolCallIDs.count)
                        case .turnBatch(let n): return max(n, inv.toolCallIDs.count)
                        case .conversationTurn, .unattributed: return inv.toolCallIDs.count
                        }
                    }()
                    bindAll(stmt, values: [
                        .text(inv.agent.rawValue),
                        .text(inv.sessionID),
                        .text(inv.invocationID),
                        .text(inv.turnID),
                        .text(inv.model?.name),
                        .text(inv.model?.provider),
                        .text(inv.model?.effort),
                        .text(inv.model?.isAuxiliary == true ? SessionSurface.subagent.rawValue : SessionSurface.unknown.rawValue),
                        .int64(Self.toMs(inv.startedAt)),
                        .int64(inv.completedAt.map(Self.toMs)),
                        .double(durMs),
                        .text(tokJSON),
                        .text(scopeJSON),
                        .int64(Int64(callCount))
                    ])
                    try stepDoneLocked(stmt, db: db)
                    sqlite3_reset(stmt)
                }
            }
        }
    }

    public func queryUserTurns(agent: AgentKind? = nil, sessionID: String? = nil, limit: Int = 200) -> [UserTurnRecord] {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return [] }
        var clauses: [String] = []
        var binds: [SQLBindValue] = []
        if let agent {
            clauses.append("agent = ?")
            binds.append(.text(agent.rawValue))
        }
        if let sessionID, !sessionID.isEmpty {
            clauses.append("session_id = ?")
            binds.append(.text(sessionID))
        }
        let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
            SELECT agent, session_id, turn_id, started_ms, completed_ms,
                   COALESCE(NULLIF((SELECT json_group_array(m.invocation_id) FROM model_invocations m
                    WHERE m.agent = t.agent AND m.session_id = t.session_id AND m.turn_id = t.turn_id), '[]'), t.invocation_ids_json),
                   t.tool_call_count,
                   (SELECT COUNT(*) FROM events e WHERE e.agent = t.agent AND e.session_id = t.session_id
                    AND e.turn_id = t.turn_id AND e.record_kind = 'tool_call' AND e.tool_name != 'model_invocation')
            FROM user_turns t
            \(whereClause)
            ORDER BY started_ms DESC
            LIMIT ?;
        """
        binds.append(.int(Int32(max(1, min(limit, 1000)))))
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return [] }
        defer { sqlite3_finalize(stmt) }
        bindAll(stmt, values: binds)
        var out: [UserTurnRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            func str(_ col: Int32) -> String? {
                guard sqlite3_column_type(stmt, col) != SQLITE_NULL,
                      let c = sqlite3_column_text(stmt, col) else { return nil }
                return String(cString: c)
            }
            guard let agentRaw = str(0), let ag = AgentKind(rawValue: agentRaw),
                  let sid = str(1), let tid = str(2) else { continue }
            let invIDs = str(5).flatMap { try? jsonDecoder.decode([String].self, from: Data($0.utf8)) } ?? []
            out.append(UserTurnRecord(
                turnID: tid,
                sessionID: sid,
                agent: ag,
                startedAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 3)) / 1000.0),
                completedAt: sqlite3_column_type(stmt, 4) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 4)) / 1000.0),
                invocationIDs: invIDs,
                toolCallCount: Int(sqlite3_column_int64(stmt, 6)),
                linkedToolCallCount: Int(sqlite3_column_int64(stmt, 7))
            ))
        }
        return out
    }

    public func queryModelInvocations(agent: AgentKind? = nil, sessionID: String? = nil, limit: Int = 200) -> [ModelInvocationRecord] {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return [] }
        var clauses: [String] = []
        var binds: [SQLBindValue] = []
        if let agent {
            clauses.append("agent = ?")
            binds.append(.text(agent.rawValue))
        }
        if let sessionID, !sessionID.isEmpty {
            clauses.append("session_id = ?")
            binds.append(.text(sessionID))
        }
        let whereClause = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
        let sql = """
            SELECT agent, session_id, invocation_id, turn_id, model_name, provider, reasoning_effort,
                   surface, started_ms, completed_ms, duration_ms, tokens_json, attribution_scope_json, tool_call_count
            FROM model_invocations
            \(whereClause)
            ORDER BY started_ms DESC
            LIMIT ?;
        """
        binds.append(.int(Int32(max(1, min(limit, 1000)))))
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return [] }
        defer { sqlite3_finalize(stmt) }
        bindAll(stmt, values: binds)
        var out: [ModelInvocationRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            func str(_ col: Int32) -> String? {
                guard sqlite3_column_type(stmt, col) != SQLITE_NULL,
                      let c = sqlite3_column_text(stmt, col) else { return nil }
                return String(cString: c)
            }
            guard let agentRaw = str(0), let ag = AgentKind(rawValue: agentRaw),
                  let sid = str(1), let iid = str(2) else { continue }
            let scope = str(12).flatMap { try? jsonDecoder.decode(TokenAttributionScope.self, from: Data($0.utf8)) } ?? .unattributed
            let usage = str(11).flatMap { try? jsonDecoder.decode(TokenUsageRecord.self, from: Data($0.utf8)) } ?? TokenUsageRecord()
            let durInt = sqlite3_column_type(stmt, 10) == SQLITE_NULL ? nil : Int(sqlite3_column_double(stmt, 10).rounded())
            let model = ReportedModel(str(4), provider: str(5), effort: str(6))
            out.append(ModelInvocationRecord(
                invocationID: iid,
                sessionID: sid,
                turnID: str(3),
                agent: ag,
                model: model,
                startedAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 8)) / 1000.0),
                completedAt: sqlite3_column_type(stmt, 9) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 9)) / 1000.0),
                apiDurationMs: durInt,
                thinkingDurationMs: durInt,
                tokens: usage,
                attributionScope: scope
            ))
        }
        return out
    }

    // MARK: - Sessions (v0.3.0)

    public func upsertSessions(_ sessions: [SessionRecord]) throws {
        guard !sessions.isEmpty else { return }
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let sql = """
                INSERT INTO sessions (
                    agent, session_id, root_session_id, parent_session_id, is_subagent,
                    forked_from_session_id, resumed_from_session_id, surface,
                    workspace_path, git_branch, sandbox_policy, approval_mode, lifecycle_state,
                    started_ms, ended_ms, last_activity_ms, source_statuses_json,
                    direct_tokens_json, descendant_tokens_json, tree_total_tokens_json,
                    direct_call_count, descendant_call_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent, session_id) DO UPDATE SET
                    root_session_id = excluded.root_session_id,
                    parent_session_id = COALESCE(excluded.parent_session_id, sessions.parent_session_id),
                    is_subagent = MAX(sessions.is_subagent, excluded.is_subagent),
                    forked_from_session_id = COALESCE(excluded.forked_from_session_id, sessions.forked_from_session_id),
                    resumed_from_session_id = COALESCE(excluded.resumed_from_session_id, sessions.resumed_from_session_id),
                    surface = CASE WHEN excluded.surface != 'unknown' THEN excluded.surface ELSE sessions.surface END,
                    workspace_path = COALESCE(excluded.workspace_path, sessions.workspace_path),
                    git_branch = COALESCE(excluded.git_branch, sessions.git_branch),
                    sandbox_policy = COALESCE(excluded.sandbox_policy, sessions.sandbox_policy),
                    approval_mode = COALESCE(excluded.approval_mode, sessions.approval_mode),
                    lifecycle_state = CASE
                        WHEN excluded.lifecycle_state = 'working' THEN 'working'
                        WHEN excluded.ended_ms IS NOT NULL OR sessions.ended_ms IS NOT NULL THEN 'ended'
                        WHEN excluded.last_activity_ms >= sessions.last_activity_ms THEN excluded.lifecycle_state
                        ELSE sessions.lifecycle_state
                    END,
                    started_ms = MIN(sessions.started_ms, excluded.started_ms),
                    ended_ms = COALESCE(excluded.ended_ms, sessions.ended_ms),
                    last_activity_ms = MAX(sessions.last_activity_ms, excluded.last_activity_ms),
                    source_statuses_json = CASE WHEN excluded.last_activity_ms >= sessions.last_activity_ms THEN excluded.source_statuses_json ELSE sessions.source_statuses_json END,
                    direct_tokens_json = COALESCE(excluded.direct_tokens_json, sessions.direct_tokens_json),
                    descendant_tokens_json = COALESCE(excluded.descendant_tokens_json, sessions.descendant_tokens_json),
                    tree_total_tokens_json = COALESCE(excluded.tree_total_tokens_json, sessions.tree_total_tokens_json),
                    direct_call_count = MAX(sessions.direct_call_count, excluded.direct_call_count),
                    descendant_call_count = MAX(sessions.descendant_call_count, excluded.descendant_call_count);
            """
            let stmt = try prepareLocked(sql, db: db)
            defer { sqlite3_finalize(stmt) }
            try transactionLocked(db: db) {
                for session in sessions where isAfterClearLocked(session.lastActivityAt) {
                    let sourcesDict = Dictionary(uniqueKeysWithValues: session.sourceStatuses.map { ($0.key.rawValue, $0.value.rawValue) })
                    let sourcesJSON = (try? jsonEncoder.encode(sourcesDict)).flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
                    let directJSON = session.directTokens.flatMap { try? jsonEncoder.encode($0) }.flatMap { String(data: $0, encoding: .utf8) }
                    let descJSON = session.descendantTokens.flatMap { try? jsonEncoder.encode($0) }.flatMap { String(data: $0, encoding: .utf8) }
                    let treeJSON = session.treeTotalTokens.flatMap { try? jsonEncoder.encode($0) }.flatMap { String(data: $0, encoding: .utf8) }
                    bindAll(stmt, values: [
                        .text(session.agent.rawValue),
                        .text(session.sessionID),
                        .text(session.rootSessionID),
                        .text(session.parentSessionID),
                        .int(session.isSubagent ? 1 : 0),
                        .text(session.forkedFromSessionID),
                        .text(session.resumedFromSessionID),
                        .text(session.surface.rawValue),
                        .text(session.workspacePath),
                        .text(session.gitBranch),
                        .text(session.sandboxPolicy),
                        .text(session.approvalMode),
                        .text(session.lifecycleState.rawValue),
                        .int64(Self.toMs(session.startedAt)),
                        .int64(session.endedAt.map(Self.toMs)),
                        .int64(Self.toMs(session.lastActivityAt)),
                        .text(sourcesJSON),
                        .text(directJSON),
                        .text(descJSON),
                        .text(treeJSON),
                        .int64(Int64(session.directCallCount)),
                        .int64(Int64(session.descendantCallCount))
                    ])
                    try stepDoneLocked(stmt, db: db)
                    sqlite3_reset(stmt)
                }
            }
        }
    }

    /// Downgrades open session states persisted from prior launches so dead sessions
    /// are not shown as active until live evidence re-establishes them.
    public func finalizeStaleSessionsOnStartup() throws {
        lock.lock()
        defer { lock.unlock() }
        guard db != nil else { throw databaseUnavailable }
        try executeSQLLocked("""
            UPDATE sessions
            SET lifecycle_state = CASE WHEN ended_ms IS NOT NULL THEN 'ended' ELSE 'historical' END
            WHERE lifecycle_state IN ('working', 'waiting', 'idle');
        """)
    }

    public struct SessionLineageLink: Equatable, Sendable {
        public let agent: AgentKind
        public let sessionID: String
        public let parentSessionID: String?
        public let isSubagent: Bool
        public let forkedFromSessionID: String?

        public init(
            agent: AgentKind,
            sessionID: String,
            parentSessionID: String?,
            isSubagent: Bool,
            forkedFromSessionID: String?
        ) {
            self.agent = agent
            self.sessionID = sessionID
            self.parentSessionID = parentSessionID
            self.isSubagent = isSubagent
            self.forkedFromSessionID = forkedFromSessionID
        }
    }

    public struct SessionModelUsageSummary: Identifiable, Equatable, Sendable {
        public var id: String { "\(modelName)|\(provider ?? "")" }
        public let modelName: String
        public let provider: String?
        public let invocationCount: Int
        public let usage: TokenUsageRecord

        public init(modelName: String, provider: String?, invocationCount: Int, usage: TokenUsageRecord) {
            self.modelName = modelName
            self.provider = provider
            self.invocationCount = invocationCount
            self.usage = usage
        }
    }

    public struct AuthoritativeTokenSummary: Sendable {
        public let todayByAgent: [AgentKind: TokenUsageRecord]
        public let lifetimeByAgent: [AgentKind: TokenUsageRecord]
        public let directBySessionKey: [String: TokenUsageRecord]
        public let todayDirectBySessionKey: [String: TokenUsageRecord]
        public let invocationCountBySessionKey: [String: Int]
        public let lineage: [SessionLineageLink]
    }

    /// Computes exact untruncated agent-wide today/lifetime, per-session today/lifetime, invocation counts,
    /// and full session lineage across all stored invocations and sessions.
    public func queryUntruncatedTokenTotals(now: Date = Date()) -> AuthoritativeTokenSummary {
        lock.lock()
        defer { lock.unlock() }
        guard let db else {
            return AuthoritativeTokenSummary(
                todayByAgent: [:],
                lifetimeByAgent: [:],
                directBySessionKey: [:],
                todayDirectBySessionKey: [:],
                invocationCountBySessionKey: [:],
                lineage: []
            )
        }

        let calendar = Calendar(identifier: .gregorian)
        let todayStart = calendar.startOfDay(for: now)
        let tomorrowStart = calendar.date(byAdding: .day, value: 1, to: todayStart)
        let todayStartMs = Self.toMs(todayStart)
        let tomorrowStartMs = tomorrowStart.map(Self.toMs) ?? Int64.max
        let sql = """
            SELECT agent, session_id, started_ms, completed_ms,
                   json_extract(usage, '$.inputNonCached'), json_extract(usage, '$.cachedInput'),
                   json_extract(usage, '$.cacheCreationInput'), json_extract(usage, '$.outputVisible'),
                   json_extract(usage, '$.reasoningOutput'), json_extract(usage, '$.totalOutput'),
                   json_extract(usage, '$.contextWindowTokens'), json_extract(usage, '$.completeness')
            FROM (SELECT agent, session_id, started_ms, completed_ms,
                         CASE WHEN json_valid(tokens_json) THEN tokens_json END AS usage
                  FROM model_invocations);
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return AuthoritativeTokenSummary(
                todayByAgent: [:],
                lifetimeByAgent: [:],
                directBySessionKey: [:],
                todayDirectBySessionKey: [:],
                invocationCountBySessionKey: [:],
                lineage: []
            )
        }
        defer { sqlite3_finalize(stmt) }

        var todayBuckets: [AgentKind: [TokenUsageRecord]] = [:]
        var lifeBuckets: [AgentKind: [TokenUsageRecord]] = [:]
        var sessionBuckets: [String: [TokenUsageRecord]] = [:]
        var todaySessionBuckets: [String: [TokenUsageRecord]] = [:]
        var invocationCounts: [String: Int] = [:]

        while sqlite3_step(stmt) == SQLITE_ROW {
            guard sqlite3_column_type(stmt, 0) != SQLITE_NULL,
                  let agentCStr = sqlite3_column_text(stmt, 0),
                  let agent = AgentKind(rawValue: String(cString: agentCStr)),
                  sqlite3_column_type(stmt, 1) != SQLITE_NULL,
                  let sidCStr = sqlite3_column_text(stmt, 1) else { continue }
            let sid = String(cString: sidCStr)
            let sKey = "\(agent.rawValue)|\(sid)"
            invocationCounts[sKey, default: 0] += 1

            guard let completenessText = sqlite3_column_text(stmt, 11),
                  let completeness = TokenCompleteness(rawValue: String(cString: completenessText)),
                  completeness != .unavailable,
                  (4...10).allSatisfy({ sqlite3_column_type(stmt, Int32($0)) == SQLITE_INTEGER || sqlite3_column_type(stmt, Int32($0)) == SQLITE_NULL }) else { continue }
            func token(_ column: Int32) -> Int? {
                sqlite3_column_type(stmt, column) == SQLITE_NULL ? nil : Int(sqlite3_column_int64(stmt, column))
            }
            let usage = TokenUsageRecord(inputNonCached: token(4), cachedInput: token(5),
                cacheCreationInput: token(6), outputVisible: token(7), reasoningOutput: token(8),
                totalOutput: token(9), contextWindowTokens: token(10), completeness: completeness)

            lifeBuckets[agent, default: []].append(usage)
            sessionBuckets[sKey, default: []].append(usage)

            let eventMs = sqlite3_column_type(stmt, 3) != SQLITE_NULL
                ? sqlite3_column_int64(stmt, 3)
                : sqlite3_column_int64(stmt, 2)
            if eventMs >= todayStartMs && eventMs < tomorrowStartMs {
                todayBuckets[agent, default: []].append(usage)
                todaySessionBuckets[sKey, default: []].append(usage)
            }
        }

        var lineage: [SessionLineageLink] = []
        let linSQL = "SELECT agent, session_id, parent_session_id, is_subagent, forked_from_session_id FROM sessions;"
        var linStmt: OpaquePointer?
        if sqlite3_prepare_v2(db, linSQL, -1, &linStmt, nil) == SQLITE_OK, let linStmt {
            defer { sqlite3_finalize(linStmt) }
            while sqlite3_step(linStmt) == SQLITE_ROW {
                guard sqlite3_column_type(linStmt, 0) != SQLITE_NULL,
                      let agC = sqlite3_column_text(linStmt, 0),
                      let ag = AgentKind(rawValue: String(cString: agC)),
                      sqlite3_column_type(linStmt, 1) != SQLITE_NULL,
                      let sidC = sqlite3_column_text(linStmt, 1) else { continue }
                let parent = sqlite3_column_type(linStmt, 2) == SQLITE_NULL ? nil : sqlite3_column_text(linStmt, 2).map { String(cString: $0) }
                let fork = sqlite3_column_type(linStmt, 4) == SQLITE_NULL ? nil : sqlite3_column_text(linStmt, 4).map { String(cString: $0) }
                lineage.append(SessionLineageLink(
                    agent: ag,
                    sessionID: String(cString: sidC),
                    parentSessionID: parent,
                    isSubagent: sqlite3_column_int(linStmt, 3) != 0,
                    forkedFromSessionID: fork
                ))
            }
        }

        return AuthoritativeTokenSummary(
            todayByAgent: todayBuckets.mapValues(TokenUsageRecord.combine),
            lifetimeByAgent: lifeBuckets.mapValues(TokenUsageRecord.combine),
            directBySessionKey: sessionBuckets.mapValues(TokenUsageRecord.combine),
            todayDirectBySessionKey: todaySessionBuckets.mapValues(TokenUsageRecord.combine),
            invocationCountBySessionKey: invocationCounts,
            lineage: lineage
        )
    }

    public func querySessionModelUsage(agent: AgentKind, sessionID: String) -> (models: [SessionModelUsageSummary], totalInvocations: Int) {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return ([], 0) }
        let sql = "SELECT model_name, provider, tokens_json FROM model_invocations WHERE agent = ? AND session_id = ?;"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return ([], 0) }
        defer { sqlite3_finalize(stmt) }
        bindAll(stmt, values: [.text(agent.rawValue), .text(sessionID)])

        struct Bucket {
            let modelName: String
            let provider: String?
            var count: Int = 0
            var usages: [TokenUsageRecord] = []
        }
        var grouped: [String: Bucket] = [:]
        var totalCount = 0
        while sqlite3_step(stmt) == SQLITE_ROW {
            totalCount += 1
            let name = sqlite3_column_type(stmt, 0) == SQLITE_NULL ? "Unknown model" : (sqlite3_column_text(stmt, 0).map { String(cString: $0) } ?? "Unknown model")
            let prov = sqlite3_column_type(stmt, 1) == SQLITE_NULL ? nil : sqlite3_column_text(stmt, 1).map { String(cString: $0) }
            let key = "\(name)|\(prov ?? "")"
            var b = grouped[key] ?? Bucket(modelName: name, provider: prov)
            b.count += 1
            if sqlite3_column_type(stmt, 2) != SQLITE_NULL,
               let tokC = sqlite3_column_text(stmt, 2),
               let usage = try? jsonDecoder.decode(TokenUsageRecord.self, from: Data(String(cString: tokC).utf8)),
               usage.completeness != .unavailable {
                b.usages.append(usage)
            }
            grouped[key] = b
        }
        let summaries = grouped.values.map { b in
            SessionModelUsageSummary(
                modelName: b.modelName,
                provider: b.provider,
                invocationCount: b.count,
                usage: TokenUsageRecord.combine(b.usages)
            )
        }.sorted { lhs, rhs in
            let lt = lhs.usage.knownTotalTokens ?? -1
            let rt = rhs.usage.knownTotalTokens ?? -1
            if lt != rt { return lt > rt }
            return lhs.invocationCount > rhs.invocationCount
        }
        return (summaries, totalCount)
    }

    public struct SessionEvidenceCounts: Equatable, Sendable {
        public var corroborated: Int
        public var osObserved: Int
        public var reportedOnly: Int
        public var inferred: Int

        public var isEmpty: Bool {
            corroborated == 0 && osObserved == 0 && reportedOnly == 0 && inferred == 0
        }

        public init(corroborated: Int = 0, osObserved: Int = 0, reportedOnly: Int = 0, inferred: Int = 0) {
            self.corroborated = corroborated
            self.osObserved = osObserved
            self.reportedOnly = reportedOnly
            self.inferred = inferred
        }
    }

    public func querySessionEvidenceCounts(agent: AgentKind, sessionID: String) -> SessionEvidenceCounts {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return SessionEvidenceCounts() }
        let sql = """
            SELECT verification_state, COUNT(*)
            FROM events
            WHERE agent = ? AND session_id = ? AND record_kind != 'security_incident'
            GROUP BY verification_state;
            """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return SessionEvidenceCounts()
        }
        defer { sqlite3_finalize(stmt) }
        bindAll(stmt, values: [.text(agent.rawValue), .text(sessionID)])

        var counts = SessionEvidenceCounts()
        while sqlite3_step(stmt) == SQLITE_ROW {
            let count = Int(sqlite3_column_int64(stmt, 1))
            let stateRaw = sqlite3_column_type(stmt, 0) == SQLITE_NULL
                ? nil
                : sqlite3_column_text(stmt, 0).map { String(cString: $0) }
            switch stateRaw.flatMap(OperationVerificationState.init(rawValue:)) {
            case .corroborated:
                counts.corroborated += count
            case .osObserved:
                counts.osObserved += count
            case .inferred:
                counts.inferred += count
            case .reportedOnly, nil:
                counts.reportedOnly += count
            }
        }
        return counts
    }

    public func databaseFootprintBytes() -> UInt64 {
        let fm = FileManager.default
        let paths = [databaseURL.path, databaseURL.path + "-wal", databaseURL.path + "-shm"]
        return paths.reduce(0) { sum, path in
            let size = (try? fm.attributesOfItem(atPath: path)[.size] as? NSNumber)?.uint64Value ?? 0
            return sum + size
        }
    }

    public func querySessions(agent: AgentKind? = nil, excludingAgents: Set<AgentKind> = [], limit: Int? = 200) -> [SessionRecord] {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return [] }
        var clauses: [String] = []
        var binds: [SQLBindValue] = []
        if let agent {
            clauses.append("agent = ?")
            binds.append(.text(agent.rawValue))
        }
        if !excludingAgents.isEmpty {
            clauses.append("agent NOT IN (\(Array(repeating: "?", count: excludingAgents.count).joined(separator: ",")))")
            binds.append(contentsOf: excludingAgents.map { .text($0.rawValue) })
        }
        let whereClause = clauses.isEmpty ? "" : "WHERE \(clauses.joined(separator: " AND "))"
        let sql = """
            WITH RECURSIVE selected AS (
                SELECT * FROM sessions \(whereClause) ORDER BY last_activity_ms DESC \(limit == nil ? "" : "LIMIT ?")
            ), descendants(agent, ancestor_id, child_id) AS (
                SELECT s.agent, s.session_id, c.session_id
                FROM selected s JOIN sessions c ON c.agent = s.agent AND c.parent_session_id = s.session_id
                WHERE c.session_id != s.session_id
                UNION
                SELECT d.agent, d.ancestor_id, c.session_id
                FROM descendants d JOIN sessions c ON c.agent = d.agent AND c.parent_session_id = d.child_id
                WHERE c.session_id != d.ancestor_id
            )
            SELECT agent, session_id, root_session_id, parent_session_id, is_subagent,
                   forked_from_session_id, resumed_from_session_id, surface,
                   workspace_path, git_branch, sandbox_policy, approval_mode, lifecycle_state,
                   started_ms, ended_ms, last_activity_ms, source_statuses_json,
                   direct_tokens_json, descendant_tokens_json, tree_total_tokens_json,
                   (SELECT COUNT(*) FROM events e WHERE e.agent = s.agent AND e.session_id = s.session_id
                       AND e.record_kind = 'tool_call' AND e.tool_name != 'model_invocation'),
                   (SELECT COUNT(*) FROM descendants d JOIN events e
                       ON e.agent = d.agent AND e.session_id = d.child_id
                       WHERE d.agent = s.agent AND d.ancestor_id = s.session_id
                           AND e.record_kind = 'tool_call' AND e.tool_name != 'model_invocation')
            FROM selected s
            ORDER BY last_activity_ms DESC;
        """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { return [] }
        defer { sqlite3_finalize(stmt) }
        if let limit { binds.append(.int(Int32(max(1, min(limit, 1000))))) }
        bindAll(stmt, values: binds)

        var out: [SessionRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let rec = decodeSessionRow(stmt) { out.append(rec) }
        }
        return out
    }

    private func decodeSessionRow(_ stmt: OpaquePointer) -> SessionRecord? {
        func str(_ col: Int32) -> String? {
            guard sqlite3_column_type(stmt, col) != SQLITE_NULL,
                  let c = sqlite3_column_text(stmt, col) else { return nil }
            return String(cString: c)
        }
        guard let agentRaw = str(0), let agent = AgentKind(rawValue: agentRaw),
              let sid = str(1), let rootID = str(2) else { return nil }
        let sourcesMap: [EventSource: SessionSourceStatus] = {
            guard let json = str(16),
                  let decoded = try? jsonDecoder.decode([String: String].self, from: Data(json.utf8)) else { return [:] }
            var map: [EventSource: SessionSourceStatus] = [:]
            for (k, v) in decoded {
                if let src = EventSource(rawValue: k), let st = SessionSourceStatus(rawValue: v) { map[src] = st }
            }
            return map
        }()
        return SessionRecord(
            sessionID: sid,
            agent: agent,
            rootSessionID: rootID,
            parentSessionID: str(3),
            isSubagent: sqlite3_column_int(stmt, 4) != 0,
            forkedFromSessionID: str(5),
            resumedFromSessionID: str(6),
            surface: str(7).flatMap(SessionSurface.init(rawValue:)) ?? .unknown,
            workspacePath: str(8),
            gitBranch: str(9),
            sandboxPolicy: str(10),
            approvalMode: str(11),
            lifecycleState: str(12).flatMap(SessionLifecycleState.init(rawValue:)) ?? .idle,
            startedAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 13)) / 1000.0),
            endedAt: sqlite3_column_type(stmt, 14) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 14)) / 1000.0),
            lastActivityAt: Date(timeIntervalSince1970: Double(sqlite3_column_int64(stmt, 15)) / 1000.0),
            sourceStatuses: sourcesMap,
            directTokens: str(17).flatMap { try? jsonDecoder.decode(TokenUsageRecord.self, from: Data($0.utf8)) },
            descendantTokens: str(18).flatMap { try? jsonDecoder.decode(TokenUsageRecord.self, from: Data($0.utf8)) },
            treeTotalTokens: str(19).flatMap { try? jsonDecoder.decode(TokenUsageRecord.self, from: Data($0.utf8)) },
            directCallCount: Int(sqlite3_column_int64(stmt, 20)),
            descendantCallCount: Int(sqlite3_column_int64(stmt, 21))
        )
    }

    // MARK: - Retention & Consistent Clear

    public func prune(
        retentionDays: Int = defaultDetailedRetentionDays,
        incidentRetentionDays: Int = defaultIncidentRetentionDays,
        maxDatabaseBytes: UInt64 = defaultMaxDatabaseBytes
    ) {
        lock.lock()
        defer { lock.unlock() }
        guard let db else { return }

        let detailedDays = max(1, retentionDays)
        let longDays = max(90, max(incidentRetentionDays, detailedDays))
        let cutoffDetailedMs = Self.toMs(Date().addingTimeInterval(-Double(detailedDays) * 86_400))
        let cutoffLongMs = Self.toMs(Date().addingTimeInterval(-Double(longDays) * 86_400))
        var deletedAny = false

        func pruneChunks(_ sql: String, cutoff: Int64) throws {
            while true {
                var removed = 0
                try transactionLocked(db: db) {
                    let stmt = try prepareLocked(sql, db: db)
                    defer { sqlite3_finalize(stmt) }
                    sqlite3_bind_int64(stmt, 1, cutoff)
                    try stepDoneLocked(stmt, db: db)
                    removed = Int(sqlite3_changes(db))
                }
                if removed > 0 { deletedAny = true }
                if removed < 1000 { break }
            }
        }

        func pageUsage() throws -> (total: UInt64, free: UInt64, size: UInt64) {
            let stmt = try prepareLocked("SELECT page_count, freelist_count, page_size FROM pragma_page_count, pragma_freelist_count, pragma_page_size;", db: db)
            defer { sqlite3_finalize(stmt) }
            let result = sqlite3_step(stmt)
            guard result == SQLITE_ROW else { throw sqliteError(db, result: result) }
            let total = sqlite3_column_int64(stmt, 0)
            let free = sqlite3_column_int64(stmt, 1)
            let size = sqlite3_column_int64(stmt, 2)
            guard total >= free, free >= 0, size > 0 else {
                throw NSError(domain: "AgentStats.HistoryStore", code: Int(SQLITE_CORRUPT),
                              userInfo: [NSLocalizedDescriptionKey: "Invalid database page usage"])
            }
            return (UInt64(total), UInt64(free), UInt64(size))
        }

        do {
            try pruneChunks("DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE timestamp_ms < ? ORDER BY timestamp_ms ASC LIMIT 1000);", cutoff: cutoffDetailedMs)
            try pruneChunks("DELETE FROM security_incidents WHERE rowid IN (SELECT rowid FROM security_incidents WHERE last_seen_ms < ? ORDER BY last_seen_ms ASC LIMIT 1000);", cutoff: cutoffLongMs)
            try pruneChunks("DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE last_activity_ms < ? ORDER BY last_activity_ms ASC LIMIT 1000);", cutoff: cutoffLongMs)
            try pruneChunks("DELETE FROM user_turns WHERE rowid IN (SELECT rowid FROM user_turns WHERE started_ms < ? ORDER BY started_ms ASC LIMIT 1000);", cutoff: cutoffLongMs)
            try pruneChunks("DELETE FROM model_invocations WHERE rowid IN (SELECT rowid FROM model_invocations WHERE started_ms < ? ORDER BY started_ms ASC LIMIT 1000);", cutoff: cutoffLongMs)

            // Reusable pages and duplicate WAL frames do not represent retained history.
            var usage = try pageUsage()
            let maxPages = maxDatabaseBytes / usage.size
            if usage.total - usage.free > maxPages {
                // FTS5 deletions may leave mergeable segments even after their content is gone.
                try executeSQLLocked("INSERT INTO events_fts(events_fts) VALUES('optimize');")
                usage = try pageUsage()
            }
            var iterations = 0
            while usage.total - usage.free > maxPages && iterations < 64 {
                iterations += 1
                var removed = 0
                try transactionLocked(db: db) {
                    try executeSQLLocked("DELETE FROM events WHERE rowid IN (SELECT rowid FROM events ORDER BY timestamp_ms ASC LIMIT 1000);")
                    removed = Int(sqlite3_changes(db))
                }
                if removed > 0 { deletedAny = true }
                usage = try pageUsage()
                if removed > 0 && usage.total - usage.free > maxPages {
                    try executeSQLLocked("INSERT INTO events_fts(events_fts) VALUES('optimize');")
                    usage = try pageUsage()
                }
                if removed < 1000 { break }
            }

            let excessPages = usage.total > maxPages ? usage.total - maxPages : 0
            let reclaimPages = min(usage.free, max(excessPages, deletedAny ? 64 : 0))
            if reclaimPages > 0 {
                try executeSQLLocked("PRAGMA incremental_vacuum(\(reclaimPages));")
            }
            if deletedAny { try executeSQLLocked("PRAGMA optimize;") }
            let walSize = (try? FileManager.default.attributesOfItem(atPath: databaseURL.path + "-wal")[.size] as? NSNumber)?.uint64Value ?? 0
            if deletedAny || reclaimPages > 0 || walSize > UInt64(Self.retainedWALBytes) {
                try executeSQLLocked("PRAGMA wal_checkpoint(TRUNCATE);")
            }
        } catch {
            Logger(subsystem: "com.agentstats", category: "HistoryStore").error("History pruning failed: \(error.localizedDescription, privacy: .private)")
        }
        cleanupExpiredMigrationBackup(near: databaseURL)
        Self.pruneBackups(in: backupDirectoryURL, maxBackups: Self.defaultMaxBackupCount, retentionDays: detailedDays)
    }

    public func clearAllHistory(spoolDirectory: URL, journalDirectory: URL, through date: Date = Date()) throws {
        try lock.withLock {
            guard let db else { throw databaseUnavailable }
            let cutoff = max(clearedThroughMs ?? Int64.min, Self.toMs(date))
            try transactionLocked(db: db) {
                try executeSQLLocked("""
                    DELETE FROM events;
                    DELETE FROM security_incidents;
                    DELETE FROM sessions;
                    DELETE FROM user_turns;
                    DELETE FROM model_invocations;
                    DELETE FROM checkpoints;
                    DELETE FROM integrations_inventory;
                    DELETE FROM ingestion_checkpoints;
                    DELETE FROM token_watermarks;
                    DELETE FROM schema_meta WHERE key = 'last_backup_ms';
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
            if FileManager.default.fileExists(atPath: backupDirectoryURL.path) {
                let backups = (try? FileManager.default.contentsOfDirectory(at: backupDirectoryURL, includingPropertiesForKeys: nil)) ?? []
                for file in backups where file.lastPathComponent.contains(".sqlite") || file.lastPathComponent.contains(".tmp") {
                    try? FileManager.default.removeItem(at: file)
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
            turnID: str(30),
            invocationID: str(31),
            parentSessionID: str(32),
            surface: str(33).flatMap(SessionSurface.init(rawValue:)),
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
            processID: processID,
            verificationState: str(34).flatMap(OperationVerificationState.init(rawValue:)),
            agentConfidence: str(35).flatMap(AttributionConfidence.init(rawValue:)),
            sessionConfidence: str(36).flatMap(AttributionConfidence.init(rawValue:)),
            parentToolCallID: str(37),
            supportingObservationCount: Int(sqlite3_column_int(stmt, 38)),
            observedByteCount: sqlite3_column_type(stmt, 39) == SQLITE_NULL ? nil : UInt64(max(0, sqlite3_column_int64(stmt, 39)))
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
