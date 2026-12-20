import Foundation
import XCTest
@testable import AgentStatsCore

final class Phase5C3And5C4Tests: XCTestCase {
    func testCodexProcessScopingExcludesGenericChatGPTWindow() {
        XCTAssertNil(ProcessMonitor.classifyAgent(
            name: "ChatGPT",
            executablePath: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            commandLine: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
        ))
        XCTAssertNil(ProcessMonitor.classifyAgent(
            name: "ChatGPT Helper (Renderer)",
            executablePath: "/Applications/ChatGPT.app/Contents/Frameworks/ChatGPT Helper (Renderer).app/Contents/MacOS/ChatGPT Helper (Renderer)",
            commandLine: "--type=renderer"
        ))
        XCTAssertEqual(ProcessMonitor.classifyAgent(
            name: "codex",
            executablePath: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
            commandLine: "codex app-server"
        ), .codex)
        XCTAssertEqual(ProcessMonitor.classifyAgent(
            name: "codex-code-mode-host",
            executablePath: "/opt/homebrew/bin/codex-code-mode-host",
            commandLine: nil
        ), .codex)
        XCTAssertEqual(ProcessMonitor.classifyAgent(
            name: "SkyComputerUseService",
            executablePath: "/Users/test/.codex/computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService",
            commandLine: nil
        ), .codex)
    }

    func testShellSubcommandsArePreservedWhileExactWrapperIsCorroborated() {
        let correlator = OSObservationCorrelator()
        let ac = ActivityCorrelator()
        let base = Date()
        let ms = Int64(base.timeIntervalSince1970 * 1000.0)

        let hookTool = ToolEvent(
            sessionID: "sess-a",
            toolCallID: "toolu_123",
            agent: .claudeCode,
            toolName: "Bash",
            category: .shell,
            activeTitle: "Running command",
            completedTitle: "Ran command",
            summary: "curl https://example.com && python3 --version",
            timestamp: base,
            completedAt: base.addingTimeInterval(0.5),
            workingDirectory: "/tmp/proj",
            status: .completed,
            source: .harnessHook,
            processID: 5001
        )
        let snapshot = EventStoreSnapshot(
            recentEvents: [hookTool],
            sessionsByAgent: [
                .claudeCode: [SessionRecord(
                    sessionID: "sess-a", agent: .claudeCode,
                    workspacePath: "/tmp/proj", lifecycleState: .working,
                    startedAt: base, lastActivityAt: base
                )]
            ]
        )

        // Wrapper zsh + child curl + child python3
        let wrapperExec = ESProcessObservation(
            seq: 1, timestampMs: ms + 10, eventKind: "exec",
            pid: 5010, pidVersion: 1, parentPID: 5001, parentPIDVersion: 1,
            rootPID: 5001, rootPIDVersion: 1, agent: "claude_code",
            executablePath: "/bin/zsh",
            commandLine: "/bin/zsh -c \"curl https://example.com && python3 --version\"",
            workingDirectory: "/tmp/proj", signingID: "com.apple.zsh", startedAtMs: ms + 10
        )
        let wrapperExit = ESProcessObservation(
            seq: 2, timestampMs: ms + 400, eventKind: "exit",
            pid: 5010, pidVersion: 1, parentPID: 5001, parentPIDVersion: 1,
            rootPID: 5001, rootPIDVersion: 1, agent: "claude_code",
            executablePath: "/bin/zsh", signingID: "com.apple.zsh", startedAtMs: ms + 10, exitCode: 0
        )
        let curlExec = ESProcessObservation(
            seq: 3, timestampMs: ms + 20, eventKind: "exec",
            pid: 5011, pidVersion: 1, parentPID: 5010, parentPIDVersion: 1,
            rootPID: 5001, rootPIDVersion: 1, agent: "claude_code",
            executablePath: "/usr/bin/curl",
            commandLine: "curl https://example.com",
            workingDirectory: "/tmp/proj", signingID: "com.apple.curl", startedAtMs: ms + 20
        )
        let curlExit = ESProcessObservation(
            seq: 4, timestampMs: ms + 200, eventKind: "exit",
            pid: 5011, pidVersion: 1, parentPID: 5010, parentPIDVersion: 1,
            rootPID: 5001, rootPIDVersion: 1, agent: "claude_code",
            executablePath: "/usr/bin/curl", signingID: "com.apple.curl", startedAtMs: ms + 20, exitCode: 0
        )

        let esBatch = ESObservationBatch(
            snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 99),
            nextSeq: 4,
            processEvents: [wrapperExec, curlExec, curlExit, wrapperExit]
        )

        let out = correlator.process(
            esBatch: esBatch,
            neBatch: nil,
            snapshot: snapshot,
            processSnapshots: [:],
            disabledAgents: [],
            policy: .defaultPolicy(),
            correlator: ac,
            now: base.addingTimeInterval(0.5)
        )

        // Outer zsh wrapper is corroborated (not emitted as duplicate row), while subcommand `curl` is preserved!
        XCTAssertEqual(out.historyItems.count, 1)
        XCTAssertEqual(out.historyItems.first?.toolName, "curl")
        XCTAssertEqual(out.historyItems.first?.parentToolCallID, "toolu_123")
        XCTAssertEqual(out.historyItems.first?.verificationState, OperationVerificationState.osObserved)
        XCTAssertEqual(out.historyItems.first?.agentConfidence, AttributionConfidence.exactLineage)
        XCTAssertTrue(out.corroboratedToolCallKeys.contains(ActivityHistoryItem.toolKey(agent: .claudeCode, sessionID: "sess-a", callID: "toolu_123")))
    }

    func testSlidingDebounceAndMultipleSessionAmbiguity() {
        let correlator = OSObservationCorrelator()
        let ac = ActivityCorrelator()
        let now = Date()
        // Two events 150ms apart straddling a 3000ms epoch boundary
        let f1 = ESFileObservation(
            seq: 1, timestampMs: 2950, operation: "chmod",
            path: "/tmp/shared/script.sh", pid: 7001, pidVersion: 1, rootPID: 7000,
            agent: "codex", detail: "mode 0755"
        )
        let f2 = ESFileObservation(
            seq: 2, timestampMs: 3100, operation: "chmod",
            path: "/tmp/shared/script.sh", pid: 7001, pidVersion: 1, rootPID: 7000,
            agent: "codex", detail: "mode 0755"
        )

        // Two concurrent active Codex sessions in different workspaces -> must NOT blindly attribute to one
        let snap = EventStoreSnapshot(
            sessionsByAgent: [
                .codex: [
                    SessionRecord(sessionID: "s1", agent: .codex, workspacePath: "/work/one", lifecycleState: .working, startedAt: now, lastActivityAt: now),
                    SessionRecord(sessionID: "s2", agent: .codex, workspacePath: "/work/two", lifecycleState: .working, startedAt: now, lastActivityAt: now)
                ]
            ]
        )

        let out = correlator.process(
            esBatch: ESObservationBatch(snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 1), nextSeq: 2, fileEvents: [f1, f2]),
            neBatch: nil,
            snapshot: snap,
            processSnapshots: [:],
            disabledAgents: [],
            policy: .defaultPolicy(),
            correlator: ac,
            now: now
        )

        XCTAssertEqual(out.historyItems.count, 1) // Sliding 800ms coalesced across 3000ms boundary
        XCTAssertEqual(out.historyItems.first?.sessionID, "os-codex")
        XCTAssertEqual(out.historyItems.first?.sessionConfidence, AttributionConfidence.ambiguousAgentPool)
        XCTAssertEqual(out.historyItems.first?.toolName, "os_file_chmod")
    }

    func testSensitiveReadPlusAIProviderStillTriggersExfiltrationSignal() {
        let correlator = OSObservationCorrelator()
        let ac = ActivityCorrelator()
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        let now = Date()
        let testHome = URL(fileURLWithPath: "/Users/test")

        let readObs = ESFileObservation(
            seq: 1, timestampMs: Int64(now.timeIntervalSince1970 * 1000),
            operation: "open_read", path: "/Users/test/.ssh/id_rsa",
            pid: 8001, pidVersion: 1, rootPID: 8000, agent: "claude_code", isSensitivePath: true
        )
        let flowObs = NEFlowObservation(
            seq: 1, timestampMs: Int64(now.timeIntervalSince1970 * 1000) + 100,
            sourcePID: 8001, sourcePIDVersion: 1, appPID: 8000, appPIDVersion: 1,
            agent: "claude_code", remoteHostname: "api.openai.com",
            remoteEndpoint: "104.18.6.192:443", socketProtocol: IPPROTO_TCP, direction: "outbound",
            bytesInbound: 1200, bytesOutbound: 48000, durationMs: 320
        )

        let snap = EventStoreSnapshot(
            sessionsByAgent: [
                .claudeCode: [SessionRecord(
                    sessionID: "sess-x", agent: .claudeCode,
                    workspacePath: "/Users/test/repo", lifecycleState: .working,
                    startedAt: now, lastActivityAt: now
                )]
            ]
        )

        let out = correlator.process(
            esBatch: ESObservationBatch(snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 1), nextSeq: 1, fileEvents: [readObs]),
            neBatch: NEFlowBatch(snapshot: NEExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 2), nextSeq: 1, flows: [flowObs]),
            snapshot: snap,
            processSnapshots: [:],
            disabledAgents: [],
            policy: policy,
            correlator: ac,
            homeDirectory: testHome,
            now: now
        )

        XCTAssertTrue(out.incidents.contains(where: { $0.ruleID == "corroborated-secret-exfiltration-risk" }))
        let neItem = out.historyItems.first(where: { $0.recordKind == .socketObservation })
        XCTAssertEqual(neItem?.observedByteCount, 49200)
    }

    func testSecurityEventsAudioAndSocketNormalization() {
        XCTAssertEqual(SocketTracker.normalizeIPAddress("::ffff:192.168.1.5"), "192.168.1.5")
        XCTAssertEqual(SocketTracker.normalizeIPAddress("10.0.0.1"), "10.0.0.1")

        // Ambiguous two different endpoints sharing port 443 must not assign same hostname blindly
        let sockA = ObservedNetworkConnection(
            pid: 100, processName: "curl", protocolName: "TCP",
            remoteAddress: "1.1.1.1", remotePort: 443, state: "ESTABLISHED",
            destinationClass: .publicInternet, direction: .outbound, isActive: true, hostname: nil
        )
        let sockB = ObservedNetworkConnection(
            pid: 100, processName: "curl", protocolName: "TCP",
            remoteAddress: "9.9.9.9", remotePort: 443, state: "ESTABLISHED",
            destinationClass: .publicInternet, direction: .outbound, isActive: true, hostname: nil
        )
        let flowA = NEFlowObservation(
            seq: 1, timestampMs: 1000, sourcePID: 100, sourcePIDVersion: 1,
            appPID: 100, appPIDVersion: 1, agent: "codex",
            remoteHostname: "example.com", remoteEndpoint: "1.1.1.1:443",
            socketProtocol: IPPROTO_TCP, direction: "outbound",
            bytesInbound: 100, bytesOutbound: 200, durationMs: 50
        )
        let tracker = SocketTracker()
        let codexSnap = AgentProcessSnapshot(
            agent: .codex,
            rootPIDs: [100],
            rootProcesses: [ObservedProcess(pid: 100, parentPID: 1, name: "curl")],
            networkConnections: [sockA, sockB]
        )
        let merged = tracker.mergeNetworkFlows(
            [.codex: [flowA]],
            existingSnapshots: [.codex: codexSnap],
            now: Date()
        )[.codex] ?? []
        XCTAssertEqual(merged.first(where: { $0.remoteAddress == "1.1.1.1" })?.hostname, "example.com")
        XCTAssertEqual(merged.first(where: { $0.remoteAddress == "1.1.1.1" })?.bytesCount, 300)
        XCTAssertNil(merged.first(where: { $0.remoteAddress == "9.9.9.9" })?.hostname)

        // Security + Audio events through OSObservationCorrelator
        let correlator = OSObservationCorrelator()
        let ac = ActivityCorrelator()
        let now = Date()
        let ms = Int64(now.timeIntervalSince1970 * 1000)
        let sec = ESSystemSecurityObservation(
            seq: 1, timestampMs: ms, kind: "tcc_modify", pid: 400, pidVersion: 1,
            agent: "codex", actorPath: "/usr/bin/tccutil", targetPathOrService: "kTCCServiceScreenCapture"
        )
        let audio = OSAudioObservation(pid: 400, bundleID: "com.openai.chat", direction: .input, isRunning: true, timestamp: now)
        let snapProc = AgentProcessSnapshot(agent: .codex, rootPIDs: [400], rootProcesses: [
            ObservedProcess(pid: 400, parentPID: 1, name: "codex", cpuPercent: 0, memoryBytes: 0)
        ])

        let out = correlator.process(
            esBatch: ESObservationBatch(snapshot: ESExtensionStatusSnapshot(state: .active, statusDetail: "ok", extensionPID: 1), nextSeq: 1, securityEvents: [sec]),
            neBatch: nil,
            audioObservations: [audio],
            snapshot: EventStoreSnapshot(),
            processSnapshots: [.codex: snapProc],
            disabledAgents: [],
            policy: .defaultPolicy(),
            correlator: ac,
            now: now
        )
        XCTAssertTrue(out.incidents.contains(where: { $0.ruleID == "os-tcc-modify" && $0.category == RuleCategory.privacy }))
        XCTAssertTrue(out.historyItems.contains(where: {
            $0.toolName == "coreaudio_input" && $0.title == "Audio input active" && $0.category == .media
        }))
        XCTAssertTrue(out.historyItems.contains(where: {
            $0.toolName == "os_tcc_modify" && $0.category == .systemSecurity
        }))
    }

    func testSeparateAudioStartsPersistWithoutDuplicatingReplay() throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let observations = [0.0, 3.0].map {
            OSAudioObservation(pid: 400, direction: .output, isRunning: true, timestamp: start.addingTimeInterval($0))
        }
        let process = AgentProcessSnapshot(agent: .codex, rootPIDs: [400], rootProcesses: [
            ObservedProcess(pid: 400, parentPID: 1, name: "codex")
        ])
        let result = OSObservationCorrelator().process(
            esBatch: nil, neBatch: nil, audioObservations: observations,
            snapshot: EventStoreSnapshot(), processSnapshots: [.codex: process],
            disabledAgents: [], policy: .defaultPolicy(), correlator: ActivityCorrelator(),
            now: start.addingTimeInterval(4)
        )
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = try HistoryStore(databaseURL: directory.appendingPathComponent("history.sqlite"))
        try store.upsertBatch(result.historyItems)
        try store.upsertBatch(result.historyItems)
        let items = store.query(ActivityHistoryQuery(limit: 10)).items
        XCTAssertEqual(items.count, 2)
        XCTAssertEqual(Set(items.map(\.timestamp)), Set(observations.map(\.timestamp)))
        XCTAssertTrue(items.allSatisfy { $0.category == .media && $0.verificationState == .osObserved })
    }

    func testUIQueryFiltersWorkspaceDeviceExemptionAndCSVExport() throws {
        XCTAssertEqual(ToolCategory.media.summaryBucket, .other)
        XCTAssertEqual(ToolCategory.systemSecurity.summaryBucket, .other)

        // 1. Standard device paths (/dev/null etc.) are exempt from workspace-write boundary alerts.
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        let devNullCheck = SecurityRuleEngine.evaluate(
            context: SecurityEvaluationContext(
                agent: .claudeCode,
                sessionID: "s-1",
                operation: .write,
                toolName: "Bash",
                workspacePath: "/tmp/ws",
                targetPaths: ["/dev/null"],
                rawCommand: "echo ok > /dev/null"
            ),
            policy: policy
        )
        XCTAssertNotEqual(
            devNullCheck.result.matchedRule?.id,
            "protect-workspace-write",
            "Redirecting output to /dev/null must not trigger an outside-workspace write alert"
        )
        XCTAssertEqual(devNullCheck.result.responseAction, .passThrough)

        // 2. HistoryStore filters by verificationState and parentToolCallID + CSV provenance columns.
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("agentstats-5c-ui-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = try HistoryStore(databaseURL: tmpDir.appendingPathComponent("history.sqlite"))
        let parent = ActivityHistoryItem(
            id: "ev-parent",
            idempotencyKey: ActivityHistoryItem.toolKey(agent: .codex, sessionID: "s-ui", callID: "call-1"),
            recordKind: .toolCall,
            timestamp: Date(),
            agent: .codex,
            sessionID: "s-ui",
            category: .shell,
            toolName: "exec_command",
            title: "python3 run.py",
            summary: "python3 run.py",
            status: .completed,
            source: .harnessHook,
            verificationState: .corroborated,
            agentConfidence: .anchoredByPID,
            sessionConfidence: .anchoredByPID,
            supportingObservationCount: 1
        )
        let child = ActivityHistoryItem(
            id: "ev-child",
            idempotencyKey: "es-child-1",
            recordKind: .processObservation,
            timestamp: Date(),
            agent: .codex,
            sessionID: "s-ui",
            category: .systemSecurity,
            toolName: "es_tcc_modify",
            title: "TCC permission check",
            summary: "kTCCServiceMicrophone",
            status: .completed,
            source: .processObservation,
            verificationState: .osObserved,
            agentConfidence: .anchoredByPID,
            sessionConfidence: .anchoredByPID,
            parentToolCallID: "call-1",
            observedByteCount: 512
        )
        try store.upsertBatch([parent, child])

        let corroboratedOnly = store.query(ActivityHistoryQuery(verificationState: .corroborated, limit: 10))
        XCTAssertEqual(corroboratedOnly.items.map(\.id), ["ev-parent"])

        let linkedChildren = store.query(ActivityHistoryQuery(parentToolCallID: "call-1", limit: 10))
        XCTAssertEqual(linkedChildren.items.map(\.id), ["ev-child"])

        let csv = ActivityHistoryExporter.exportCSV(from: store, query: ActivityHistoryQuery(limit: 10))
        XCTAssertTrue(csv.contains("verification,agent_confidence,session_confidence,observed_bytes,parent_tool_call_id"))
        XCTAssertTrue(csv.contains("os_observed,anchored_by_pid,anchored_by_pid,512,call-1"))

        // 3. Session evidence summary aggregates full session in SQL (excluding security incidents and >100 bursts).
        var extraRows: [ActivityHistoryItem] = (0..<120).map { idx in
            ActivityHistoryItem(
                id: "ev-os-\(idx)",
                idempotencyKey: "es-burst-\(idx)",
                recordKind: .processObservation,
                timestamp: Date().addingTimeInterval(Double(idx + 1)),
                agent: .codex,
                sessionID: "s-ui",
                category: .file,
                toolName: "es_open",
                title: "open",
                summary: "file \(idx)",
                status: .completed,
                source: .processObservation,
                verificationState: .osObserved
            )
        }
        extraRows.append(
            ActivityHistoryItem(
                id: "ev-incident",
                idempotencyKey: "inc-1",
                recordKind: .securityIncident,
                timestamp: Date(),
                agent: .codex,
                sessionID: "s-ui",
                category: .file,
                toolName: "incident",
                title: "alert",
                summary: "alert",
                status: .failed,
                source: .harnessHook,
                isBlocked: true,
                verificationState: nil
            )
        )
        try store.upsertBatch(extraRows)
        let counts = store.querySessionEvidenceCounts(agent: .codex, sessionID: "s-ui")
        XCTAssertEqual(counts, HistoryStore.SessionEvidenceCounts(corroborated: 1, osObserved: 121, reportedOnly: 0, inferred: 0))
    }

    func testHookAdapterCapabilitiesAndHistoryStoreProvenanceRoundTrip() throws {
        // 1. Claude PermissionRequest & SubagentStart
        let claude = ClaudeCodeAdapter()
        let perm = claude.normalizeHookPayload([
            "hook_event_name": "PermissionRequest",
            "session_id": "s-claude",
            "tool_name": "Bash"
        ], hookEventHint: "PermissionRequest")
        XCTAssertEqual(perm?.phase, .waitingForPermission)

        let sub = claude.normalizeHookPayload([
            "hook_event_name": "SubagentStart",
            "session_id": "s-claude",
            "agent_id": "sub-1",
            "agent_type": "Explore"
        ], hookEventHint: "SubagentStart")
        XCTAssertEqual(sub?.phase, .toolStart)
        XCTAssertEqual(sub?.category, .subagent)
        XCTAssertEqual(sub?.isSubagent, true)

        // 2. Codex UserPromptSubmit & Interrupt
        let codex = CodexAdapter()
        let prompt = codex.normalizeHookPayload([
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-codex"
        ], hookEventHint: "UserPromptSubmit")
        XCTAssertEqual(prompt?.phase, .invocationStart)

        let intr = codex.normalizeHookPayload([
            "hook_event_name": "Interrupt",
            "session_id": "s-codex"
        ], hookEventHint: "Interrupt")
        XCTAssertEqual(intr?.phase, .stop)

        // 3. HistoryStore provenance persistence + markCorroborated
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("agentstats-5c3-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let store = try HistoryStore(databaseURL: tmpDir.appendingPathComponent("history.sqlite"))
        let item = ActivityHistoryItem(
            id: "ev-1",
            idempotencyKey: "key-1",
            recordKind: .toolCall,
            timestamp: Date(),
            agent: .claudeCode,
            sessionID: "s-claude",
            category: .shell,
            toolName: "Bash",
            title: "ls",
            summary: "ls",
            status: .completed,
            source: .harnessHook,
            verificationState: .reportedOnly,
            agentConfidence: .anchoredByPID,
            sessionConfidence: .anchoredByPID,
            parentToolCallID: "parent-1",
            supportingObservationCount: 0,
            observedByteCount: 2048
        )
        try store.upsertBatch([item])
        try store.markCorroborated(idempotencyKeys: ["key-1"])

        let page = store.query(ActivityHistoryQuery(limit: 10))
        XCTAssertEqual(page.items.count, 1)
        XCTAssertEqual(page.items.first?.verificationState, OperationVerificationState.corroborated)
        XCTAssertEqual(page.items.first?.supportingObservationCount, 1)
        XCTAssertEqual(page.items.first?.observedByteCount, 2048)
        XCTAssertEqual(page.items.first?.parentToolCallID, "parent-1")
    }
}
