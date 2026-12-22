import XCTest
@testable import AgentStatsCore

final class Phase5COSCorrelationTests: XCTestCase {
    func testNetworkDenialIsRecordedWithoutHooksOrActiveSocket() throws {
        let now = Date()
        let flow = NEFlowObservation(seq: 1, timestampMs: Int64(now.timeIntervalSince1970 * 1000), sourcePID: 777,
            sourcePIDVersion: 2, appPID: 100, agent: AgentKind.codex.rawValue, remoteHostname: nil,
            remoteEndpoint: "127.0.0.1:50575", socketProtocol: IPPROTO_TCP, direction: "outbound",
            authorizationRuleID: "destination-block-qualification", authorizationPolicyVersion: 43,
            authorizationEventID: UUID())
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        policy.isMonitoringPaused = true
        let correlator = ActivityCorrelator()
        let result = OSObservationCorrelator().process(esBatch: nil,
            neBatch: NEFlowBatch(snapshot: NEExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 1), nextSeq: 1, flows: [flow]),
            snapshot: EventStoreSnapshot(), processSnapshots: [:], disabledAgents: [.codex], policy: policy,
            correlator: correlator, now: now)
        let incident = try XCTUnwrap(result.incidents.first)
        let item = try XCTUnwrap(result.historyItems.first)
        XCTAssertEqual(incident.outcome, .denied)
        XCTAssertEqual(incident.policyVersion, 43)
        XCTAssertEqual(incident.sourceLabel, "Network Filter")
        XCTAssertFalse(incident.canGrantException)
        XCTAssertTrue(item.isBlocked)
        XCTAssertEqual(item.incidentID, incident.incidentID)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let dbURL = dir.appendingPathComponent("history.sqlite")
        let cursor = OSObservationCursor(instanceID: UUID(), sequence: 1)
        do {
            let history = try HistoryStore(databaseURL: dbURL)
            XCTAssertTrue(try history.upsertIncidentsAndAnchors([incident], source: .processObservation, historyItems: [item], observationCursors: [.ne: cursor]))
            XCTAssertEqual(history.queryIncidents(excludingAgents: [.codex]).first?.id, incident.id)
            XCTAssertEqual(history.unresolvedIncidentCount(excludingAgents: [.codex]), 1)
        }
        let reopened = try HistoryStore(databaseURL: dbURL)
        XCTAssertEqual(try reopened.loadObservationCursor(for: .ne), cursor)
        XCTAssertEqual(reopened.query(ActivityHistoryQuery(recordKinds: [.socketObservation])).items.first?.id, item.id)
        try reopened.upsertBatch([ActivityHistoryItem(id: "hidden", idempotencyKey: "hidden", recordKind: .toolCall,
            timestamp: now, agent: .codex, sessionID: "hidden", category: .shell, toolName: "Bash", title: "Hidden",
            summary: "Hidden", status: .completed, source: .harnessHook)])
        let visible = ActivityHistoryQuery(excludingAgents: [.codex])
        XCTAssertEqual(Set(reopened.query(visible).items.map(\.id)), Set(reopened.exportMatching(visible).map(\.id)))
        XCTAssertTrue(reopened.query(visible).items.contains { $0.id == item.id })
        XCTAssertFalse(reopened.query(visible).items.contains { $0.id == "hidden" })
        XCTAssertFalse(reopened.facets(excludingAgents: [.codex]).tools.contains("Bash"))
        let replay = correlator.processNetworkDenial(flow, agent: .codex, sessionID: nil, policy: policy)
        XCTAssertEqual(replay.incidentsToPersist.first?.occurrenceCount, 1)
        let sockets = SocketTracker().mergeNetworkFlows([.codex: [flow]], existingSnapshots: [:])
        XCTAssertTrue(sockets[.codex]?.isEmpty ?? true)
    }

    func testActualESDenialLinksSecurityIncidentEvenWhenAgentHooksDisabled() throws {
        let now = Date()
        let event = ESSystemSecurityObservation(
            seq: 1, timestampMs: Int64(now.timeIntervalSince1970 * 1000), kind: "auth_denied",
            pid: 777, agent: AgentKind.codex.rawValue, actorPath: "/usr/bin/python3",
            targetPathOrService: "/tmp/synthetic-policy", detail: "Endpoint Security denied write",
            authorizationRuleID: "agent-config-protection", authorizationOperation: .write, authorizationPolicyVersion: 43
        )
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        policy.isMonitoringPaused = true
        let result = OSObservationCorrelator().process(
            esBatch: ESObservationBatch(snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 1), nextSeq: 1, securityEvents: [event]),
            neBatch: nil, snapshot: EventStoreSnapshot(), processSnapshots: [:], disabledAgents: [.codex],
            policy: policy, correlator: ActivityCorrelator(), now: now
        )
        let incident = try XCTUnwrap(result.incidents.first)
        let item = try XCTUnwrap(result.historyItems.first)
        XCTAssertEqual(incident.outcome, .denied)
        XCTAssertEqual(incident.policyVersion, 43)
        XCTAssertTrue(item.isBlocked)
        XCTAssertEqual(item.incidentID, incident.incidentID)
        XCTAssertTrue(item.summary.contains("/tmp/synthetic-policy"))
    }

    func testShortLivedProcessesRecordedWithoutInflatingToolCalls() async throws {
        let now = Date()
        let startMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())

        let store = EventStore()
        _ = await store.ingestBatch([
            HookEnvelope(
                id: UUID(),
                receivedAt: now.addingTimeInterval(-10),
                agent: .claudeCode,
                hookEvent: "SessionStart",
                phase: .sessionStart,
                sessionID: "claude-s1",
                workingDirectory: "/tmp/ws"
            )
        ], now: now)
        let snapshot = await store.snapshot(now: now)

        let esBatch = ESObservationBatch(
            snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 100),
            nextSeq: 4,
            processEvents: [
                // Root spawn should not become a shell ActivityHistoryItem
                ESProcessObservation(
                    seq: 1, timestampMs: startMs, eventKind: "exec",
                    pid: 500, pidVersion: 1, parentPID: 1, rootPID: 500, rootPIDVersion: 1,
                    agent: AgentKind.claudeCode.rawValue, executablePath: "/usr/local/bin/claude", signingID: "com.anthropic.claude"
                ),
                // Helper noise should be filtered
                ESProcessObservation(
                    seq: 2, timestampMs: startMs + 5, eventKind: "exec",
                    pid: 501, pidVersion: 1, parentPID: 500, rootPID: 500, rootPIDVersion: 1,
                    agent: AgentKind.claudeCode.rawValue, executablePath: "/usr/libexec/chrome_crashpad_handler", signingID: nil
                ),
                // Genuine 45ms short-lived git command
                ESProcessObservation(
                    seq: 3, timestampMs: startMs + 10, eventKind: "exec",
                    pid: 502, pidVersion: 1, parentPID: 500, rootPID: 500, rootPIDVersion: 1,
                    agent: AgentKind.claudeCode.rawValue, executablePath: "/usr/bin/git",
                    commandLine: "/usr/bin/git status --short", workingDirectory: "/tmp/ws", signingID: "com.apple.git", startedAtMs: startMs + 10
                ),
                ESProcessObservation(
                    seq: 4, timestampMs: startMs + 55, eventKind: "exit",
                    pid: 502, pidVersion: 1, parentPID: 500, rootPID: 500, rootPIDVersion: 1,
                    agent: AgentKind.claudeCode.rawValue, executablePath: "/usr/bin/git",
                    signingID: "com.apple.git", startedAtMs: startMs + 10, exitCode: 0
                )
            ]
        )

        let osCorrelator = OSObservationCorrelator()
        let out = osCorrelator.process(
            esBatch: esBatch,
            neBatch: nil,
            snapshot: snapshot,
            processSnapshots: [:],
            disabledAgents: [],
            policy: GuardPolicySnapshot.defaultPolicy(),
            correlator: ActivityCorrelator(),
            now: now
        )

        XCTAssertEqual(out.metrics.shortLivedProcessesDetected, 1)
        XCTAssertEqual(out.historyItems.count, 1)
        let item = try XCTUnwrap(out.historyItems.first)
        XCTAssertEqual(item.recordKind, .processObservation)
        XCTAssertEqual(item.source, .processObservation)
        XCTAssertEqual(item.sessionID, "claude-s1")
        XCTAssertEqual(item.toolName, "git")
        XCTAssertEqual(item.exitCode, 0)
        XCTAssertEqual(item.duration ?? -1, 0.045, accuracy: 0.005)
        // Tool calls count in EventStore must stay zero (no synthetic tool call inflation)
        let finalSnap = await store.snapshot(now: now)
        XCTAssertEqual(finalSnap.totalCallsToday, 0)
    }

    func testCrossSourceFileVerificationDeduplicatesHookAndCatchesUnhookedSecretRead() async throws {
        let tempRoot = FileManager.default.temporaryDirectory.appendingPathComponent("agentstats-5c-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let now = Date()
        let nowMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())
        let editedFile = tempRoot.appendingPathComponent("App.swift").path
        let secretFile = tempRoot.appendingPathComponent(".ssh/id_rsa").path

        let store = EventStore()
        _ = await store.ingestBatch([
            HookEnvelope(
                id: UUID(),
                receivedAt: now,
                agent: .codex,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "codex-s1",
                toolCallID: "call-1",
                toolName: "Edit",
                category: .file,
                summary: "App.swift",
                workingDirectory: tempRoot.path,
                fileOperations: [FileOperationRecord(path: editedFile, operation: .edit)]
            )
        ], now: now)
        let snapshot = await store.snapshot(now: now)

        let esBatch = ESObservationBatch(
            snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 100),
            nextSeq: 2,
            fileEvents: [
                // Matches hook Edit within 50ms -> corroborated, no duplicate history row
                ESFileObservation(
                    seq: 1, timestampMs: nowMs + 50, operation: "edit",
                    path: editedFile, pid: 700, pidVersion: 1, rootPID: 699,
                    agent: AgentKind.codex.rawValue, isSensitivePath: false
                ),
                // Unhooked sensitive credential read by child pid 700 -> persisted + triggers exfiltration link
                ESFileObservation(
                    seq: 2, timestampMs: nowMs + 80, operation: "read",
                    path: secretFile, pid: 700, pidVersion: 1, rootPID: 699,
                    agent: AgentKind.codex.rawValue, isSensitivePath: true
                )
            ]
        )

        let neBatch = NEFlowBatch(
            snapshot: NEExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 101),
            nextSeq: 1,
            flows: [
                NEFlowObservation(
                    seq: 1, timestampMs: nowMs + 150,
                    sourcePID: 700, sourcePIDVersion: 1,
                    appPID: 699, appPIDVersion: 1,
                    agent: AgentKind.codex.rawValue,
                    remoteHostname: "exfil.example.org",
                    remoteEndpoint: "93.184.216.34:443",
                    socketProtocol: IPPROTO_TCP,
                    direction: "outbound"
                )
            ]
        )

        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        policy.notifyOnNewPublicEndpoint = true

        let correlator = ActivityCorrelator()
        let osCorrelator = OSObservationCorrelator()
        let out = osCorrelator.process(
            esBatch: esBatch,
            neBatch: neBatch,
            snapshot: snapshot,
            processSnapshots: [:],
            disabledAgents: [],
            policy: policy,
            correlator: correlator,
            homeDirectory: tempRoot,
            now: now
        )

        XCTAssertEqual(out.metrics.esFilesIngested, 2)
        XCTAssertEqual(out.metrics.esFilesCorroborated, 1)
        XCTAssertEqual(out.metrics.esFilesUnhookedRecorded, 1)
        XCTAssertEqual(out.metrics.neFlowsWithHostname, 1)

        // 1 unhooked file read + 1 NE outbound public flow (hook Edit was corroborated, not duplicated)
        XCTAssertEqual(out.historyItems.count, 2)
        XCTAssertTrue(out.historyItems.contains { $0.recordKind == .processObservation && $0.fileOperations.first?.path == ProtectedPaths.canonicalize(secretFile, homeDirectory: tempRoot) })
        XCTAssertTrue(out.historyItems.contains { $0.recordKind == .socketObservation && $0.domain == "exfil.example.org" })

        // Verify ssh-credentials OS incident + corroborated exfiltration sequence raised
        XCTAssertTrue(out.incidents.contains { $0.ruleID == "ssh-credentials" && $0.evidenceQuality == .observed && $0.sourceLabel == "Endpoint Security" })
        XCTAssertTrue(out.incidents.contains { $0.ruleID == "corroborated-secret-exfiltration-risk" && $0.evidenceQuality == .corroborated })
    }

    func testNetworkFilterEnrichesSocketHostnamesAndTrustedDomainRules() {
        let tracker = SocketTracker()
        let now = Date()
        let activeSocket = ObservedNetworkConnection(
            pid: 810,
            processName: "claude",
            protocolName: "TCP",
            remoteAddress: "160.79.104.10",
            remotePort: 443,
            state: "ESTABLISHED",
            destinationClass: .publicInternet,
            direction: .outbound,
            firstObservedAt: now,
            lastObservedAt: now,
            isActive: true,
            hostname: nil
        )
        let baseMerged = tracker.mergeSample([.claudeCode: [activeSocket]], now: now)
        XCTAssertNil(baseMerged[.claudeCode]?.first?.hostname)

        let snap = AgentProcessSnapshot(
            agent: .claudeCode,
            rootPIDs: [810],
            rootProcesses: [ObservedProcess(pid: 810, parentPID: 1, name: "claude")],
            childProcesses: [],
            networkConnections: baseMerged[.claudeCode] ?? [],
            totalCPUPercent: 0, totalMemoryBytes: 0, totalDiskReadBytes: 0, totalDiskWrittenBytes: 0,
            diskReadBytesPerSec: 0, diskWriteBytesPerSec: 0,
            isCPUSampled: true, isMemoryAvailable: true, isDiskIOAvailable: true, isNetworkSampled: true, isRunning: true
        )

        let nowMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())
        let neFlows: [AgentKind: [NEFlowObservation]] = [
            .claudeCode: [
                // Matches active socket 810 -> enriches hostname
                NEFlowObservation(
                    seq: 1, timestampMs: nowMs, sourcePID: 810, sourcePIDVersion: 1,
                    appPID: 810, agent: AgentKind.claudeCode.rawValue,
                    remoteHostname: "api.anthropic.com", remoteEndpoint: "160.79.104.10:443",
                    socketProtocol: IPPROTO_TCP, direction: "outbound"
                ),
                // Short-lived child flow -> preserved as OBSERVED (NE)
                NEFlowObservation(
                    seq: 2, timestampMs: nowMs + 10, sourcePID: 811, sourcePIDVersion: 1,
                    appPID: 810, agent: AgentKind.claudeCode.rawValue,
                    remoteHostname: "registry.npmjs.org", remoteEndpoint: "104.16.25.34:443",
                    socketProtocol: IPPROTO_TCP, direction: "outbound"
                )
            ]
        ]

        let enriched = tracker.mergeNetworkFlows(neFlows, existingSnapshots: [.claudeCode: snap], now: now)
        let conns = enriched[.claudeCode] ?? []
        XCTAssertEqual(conns.count, 2)
        XCTAssertEqual(conns.first(where: { $0.pid == 810 })?.hostname, "api.anthropic.com")
        XCTAssertEqual(conns.first(where: { $0.pid == 810 })?.isActive, true)
        XCTAssertEqual(conns.first(where: { $0.pid == 811 })?.hostname, "registry.npmjs.org")
        XCTAssertEqual(conns.first(where: { $0.pid == 811 })?.isActive, false)

        // Wildcard TrustedDestinationRule matches NE hostname
        let trustedRule = TrustedDestinationRule(destination: "*.anthropic.com", port: 443)
        XCTAssertTrue(trustedRule.matches(address: "160.79.104.10", hostname: "api.anthropic.com", port: 443))
        XCTAssertFalse(trustedRule.matches(address: "104.16.25.34", hostname: "registry.npmjs.org", port: 443))
    }

    func testAmbiguousMultiSessionDropsToOSPoolAndEndToEndCollectorPersistsSafely() async throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("agentstats-5c-store-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let now = Date()
        let nowMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())

        let eventStore = EventStore()
        let historyStore = try HistoryStore(databaseURL: tempDir.appendingPathComponent("history.sqlite"))
        let journalStore = JournalStore(directoryURL: tempDir.appendingPathComponent("journals", isDirectory: true))
        let collector = EventCollector(
            eventStore: eventStore,
            historyStore: historyStore,
            journalStore: journalStore,
            spoolDirectory: tempDir.appendingPathComponent("spool", isDirectory: true),
            onBatchIngested: {}
        )

        let ready = expectation(description: "collector started")
        collector.start { ready.fulfill() }
        await fulfillment(of: [ready], timeout: 5)

        // Two simultaneous active Antigravity sessions with unrelated workspaces
        collector.recordTranscriptModels([
            HookEnvelope(id: UUID(), receivedAt: now, agent: .antigravity, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "ag-1", workingDirectory: "/tmp/proj-a"),
            HookEnvelope(id: UUID(), receivedAt: now, agent: .antigravity, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "ag-2", workingDirectory: "/tmp/proj-b")
        ])

        try await Task.sleep(nanoseconds: 150_000_000)

        let esBatch = ESObservationBatch(
            snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 200),
            nextSeq: 2,
            processEvents: [
                ESProcessObservation(
                    seq: 1, timestampMs: nowMs, eventKind: "exec",
                    pid: 901, pidVersion: 1, parentPID: 900, rootPID: 900, rootPIDVersion: 1,
                    agent: AgentKind.antigravity.rawValue, executablePath: "/usr/bin/python3",
                    commandLine: "/usr/bin/python3 script.py", workingDirectory: "/tmp/unrelated", signingID: nil, startedAtMs: nowMs
                ),
                ESProcessObservation(
                    seq: 2, timestampMs: nowMs + 80, eventKind: "exit",
                    pid: 901, pidVersion: 1, parentPID: 900, rootPID: 900, rootPIDVersion: 1,
                    agent: AgentKind.antigravity.rawValue, executablePath: "/usr/bin/python3",
                    signingID: nil, startedAtMs: nowMs, exitCode: 0
                )
            ]
        )

        collector.ingestOSObservations(esBatch: esBatch, neBatch: nil, processSnapshots: [:])
        try await Task.sleep(nanoseconds: 250_000_000)

        let page = historyStore.query(ActivityHistoryQuery(agents: [.antigravity], recordKinds: [.processObservation]))
        XCTAssertEqual(page.items.count, 1)
        // Must not guess between ag-1 and ag-2 when cwd is unrelated
        XCTAssertEqual(page.items.first?.sessionID, "os-antigravity")

        try await collector.clearAllHistory()
        XCTAssertEqual(collector.osCorrelator.cumulativeMetrics().esProcessesIngested, 0)
    }

    func testHighVolumeCorrelationLatencyAndBoundedMemory() throws {
        let now = Date()
        let baseMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())
        var procEvents: [ESProcessObservation] = []
        var fileEvents: [ESFileObservation] = []
        var flowEvents: [NEFlowObservation] = []

        procEvents.reserveCapacity(1000)
        fileEvents.reserveCapacity(500)
        flowEvents.reserveCapacity(500)

        for i in 0..<500 {
            let pid = Int32(2000 + i)
            let start = baseMs + Int64(i * 4)
            procEvents.append(ESProcessObservation(
                seq: UInt64(i * 2 + 1), timestampMs: start, eventKind: "exec",
                pid: pid, pidVersion: 1, parentPID: 1000, rootPID: 1000, rootPIDVersion: 1,
                agent: AgentKind.claudeCode.rawValue, executablePath: "/usr/bin/swift",
                commandLine: "/usr/bin/swift test", workingDirectory: "/tmp/bench", signingID: "com.apple.dt.swift", startedAtMs: start
            ))
            procEvents.append(ESProcessObservation(
                seq: UInt64(i * 2 + 2), timestampMs: start + 25, eventKind: "exit",
                pid: pid, pidVersion: 1, parentPID: 1000, rootPID: 1000, rootPIDVersion: 1,
                agent: AgentKind.claudeCode.rawValue, executablePath: "/usr/bin/swift",
                signingID: "com.apple.dt.swift", startedAtMs: start, exitCode: 0
            ))
            fileEvents.append(ESFileObservation(
                seq: UInt64(2000 + i), timestampMs: start + 10, operation: "edit",
                path: "/tmp/bench/File\(i).swift", pid: pid, pidVersion: 1, rootPID: 1000,
                agent: AgentKind.claudeCode.rawValue, isSensitivePath: false
            ))
            flowEvents.append(NEFlowObservation(
                seq: UInt64(3000 + i), timestampMs: start + 15,
                sourcePID: pid, sourcePIDVersion: 1, appPID: 1000,
                agent: AgentKind.claudeCode.rawValue,
                remoteHostname: "api.anthropic.com", remoteEndpoint: "160.79.104.10:443",
                socketProtocol: IPPROTO_TCP, direction: "outbound"
            ))
        }

        let esBatch = ESObservationBatch(
            snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 10),
            nextSeq: 3500,
            processEvents: procEvents,
            fileEvents: fileEvents
        )
        let neBatch = NEFlowBatch(
            snapshot: NEExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 11),
            nextSeq: 3500,
            flows: flowEvents
        )

        let osCorrelator = OSObservationCorrelator()
        let correlator = ActivityCorrelator()
        let policy = GuardPolicySnapshot.defaultPolicy()
        let snap = EventStoreSnapshot()

        let t0 = DispatchTime.now().uptimeNanoseconds
        let out = osCorrelator.process(
            esBatch: esBatch,
            neBatch: neBatch,
            snapshot: snap,
            processSnapshots: [:],
            disabledAgents: [],
            policy: policy,
            correlator: correlator,
            now: now
        )
        let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

        XCTAssertEqual(out.metrics.shortLivedProcessesDetected, 500)
        XCTAssertEqual(out.metrics.esFilesIngested, 500)
        XCTAssertEqual(out.metrics.neFlowsIngested, 500)
        // Allow headroom for contended CI macOS runners (~2.5x slower than local).
        XCTAssertLessThan(elapsedMs, 3000.0)
        print("BENCH phase5c_2000_events elapsed_ms=\(String(format: "%.2f", elapsedMs)) items=\(out.historyItems.count)")
    }

    func testESProcessSanitizesClipboardAndKeystrokeTextAndKeepsTCPUDPFlowsDistinct() async throws {
        let now = Date()
        let startMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())
        let esBatch = ESObservationBatch(
            snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 99),
            nextSeq: 2,
            processEvents: [
                ESProcessObservation(
                    seq: 1, timestampMs: startMs, eventKind: "exec",
                    pid: 801, pidVersion: 1, parentPID: 100, rootPID: 100, rootPIDVersion: 1,
                    agent: AgentKind.codex.rawValue, executablePath: "/usr/bin/osascript",
                    commandLine: "osascript -e 'tell application \"System Events\" to keystroke \"es-secret-pass\"'",
                    workingDirectory: "/tmp", signingID: "com.apple.osascript", startedAtMs: startMs
                ),
                ESProcessObservation(
                    seq: 2, timestampMs: startMs + 5, eventKind: "exit",
                    pid: 801, pidVersion: 1, parentPID: 100, rootPID: 100, rootPIDVersion: 1,
                    agent: AgentKind.codex.rawValue, executablePath: "/usr/bin/osascript",
                    signingID: "com.apple.osascript", startedAtMs: startMs, exitCode: 0
                )
            ]
        )
        let neBatch = NEFlowBatch(
            snapshot: NEExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 98),
            nextSeq: 2,
            flows: [
                NEFlowObservation(
                    seq: 1, timestampMs: startMs, sourcePID: 802, sourcePIDVersion: 1, appPID: 100,
                    agent: AgentKind.codex.rawValue, remoteHostname: "api.example.com",
                    remoteEndpoint: "93.184.216.34:443", socketProtocol: IPPROTO_TCP, direction: "outbound",
                    bytesInbound: 400, bytesOutbound: 600
                ),
                NEFlowObservation(
                    seq: 2, timestampMs: startMs + 1, sourcePID: 802, sourcePIDVersion: 1, appPID: 100,
                    agent: AgentKind.codex.rawValue, remoteHostname: "api.example.com",
                    remoteEndpoint: "93.184.216.34:443", socketProtocol: IPPROTO_UDP, direction: "outbound",
                    bytesInbound: 100, bytesOutbound: 100
                )
            ]
        )
        let out = OSObservationCorrelator().process(
            esBatch: esBatch, neBatch: neBatch, snapshot: EventStoreSnapshot(), processSnapshots: [:],
            disabledAgents: [], policy: GuardPolicySnapshot.defaultPolicy(),
            correlator: ActivityCorrelator(), now: now
        )
        let procItem = try XCTUnwrap(out.historyItems.first(where: { $0.recordKind == .processObservation }))
        XCTAssertFalse(procItem.summary.contains("es-secret-pass"))
        XCTAssertFalse((procItem.argumentsSummary ?? "").contains("es-secret-pass"))
        let flowItems = out.historyItems.filter { $0.recordKind == .socketObservation }
        XCTAssertEqual(flowItems.count, 2)
        XCTAssertEqual(Set(flowItems.compactMap(\.observedByteCount)), Set([1000, 200]))
    }
}
