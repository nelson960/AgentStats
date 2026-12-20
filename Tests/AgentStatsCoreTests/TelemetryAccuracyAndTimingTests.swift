import XCTest
@testable import AgentStatsCore

final class TelemetryAccuracyAndTimingTests: XCTestCase {
    func testNestedAgentTreesAttributeEachProcessOnce() {
        let processes = [
            RawProcessRecord(pid: 10, parentPID: 1, name: "claude", residentBytes: 10),
            RawProcessRecord(pid: 11, parentPID: 10, name: "worker", residentBytes: 11),
            RawProcessRecord(pid: 12, parentPID: 11, name: "claude", residentBytes: 12),
            RawProcessRecord(pid: 20, parentPID: 12, name: "codex", residentBytes: 20),
            RawProcessRecord(pid: 21, parentPID: 20, name: "worker", residentBytes: 21)
        ]
        let snapshots = ProcessMonitor.buildSnapshotsWithRates(from: processes, previousSamples: [:], now: Date(), classifier: {
            switch $0.name {
            case "claude": return .claudeCode
            case "codex": return .codex
            default: return nil
            }
        }).0

        XCTAssertEqual(snapshots[.claudeCode]?.rootPIDs, [10])
        XCTAssertEqual(snapshots[.claudeCode]?.allObservedProcesses.map(\.pid).sorted(), [10, 11, 12])
        XCTAssertEqual(snapshots[.claudeCode]?.totalMemoryBytes, 33)
        XCTAssertEqual(snapshots[.codex]?.allObservedProcesses.map(\.pid).sorted(), [20, 21])
        XCTAssertEqual(snapshots[.codex]?.totalMemoryBytes, 41)
    }

    func testChatGPTDesktopDeepTreeCPUAndDiskRateCalculations() {
        let t0 = Date()
        let t1 = t0.addingTimeInterval(2.0)

        let rawT0: [RawProcessRecord] = [
            RawProcessRecord(
                pid: 18566,
                parentPID: 1,
                name: "codex",
                executablePath: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
                commandLine: "codex app-server",
                cpuTimeNanoseconds: 1_000_000_000,
                residentBytes: 388 * 1024 * 1024,
                diskReadBytes: 10 * 1024 * 1024,
                diskWrittenBytes: 1 * 1024 * 1024
            ),
            RawProcessRecord(
                pid: 18666,
                parentPID: 18566,
                name: "ChatGPT Computer Use",
                executablePath: "/Applications/ChatGPT.app/Contents/Helpers/ChatGPT Computer Use",
                cpuTimeNanoseconds: 500_000_000,
                residentBytes: 46 * 1024 * 1024,
                diskReadBytes: 2 * 1024 * 1024,
                diskWrittenBytes: 512 * 1024
            ),
            // Deep grandchild chain depth > 3 (root -> zsh -> swift -> swift-frontend -> xctest)
            RawProcessRecord(pid: 20001, parentPID: 18566, name: "zsh", cpuTimeNanoseconds: 0, residentBytes: 4_000_000),
            RawProcessRecord(pid: 20002, parentPID: 20001, name: "swift", cpuTimeNanoseconds: 0, residentBytes: 12_000_000),
            RawProcessRecord(pid: 20003, parentPID: 20002, name: "swift-frontend", cpuTimeNanoseconds: 0, residentBytes: 90_000_000),
            RawProcessRecord(
                pid: 20004,
                parentPID: 20003,
                name: "xctest",
                cpuTimeNanoseconds: 100_000_000,
                residentBytes: 30_000_000,
                diskReadBytes: 0,
                diskWrittenBytes: 0
            ),
            // Unrelated browser & generic ChatGPT chat window must NOT be classified
            RawProcessRecord(
                pid: 99001,
                parentPID: 1,
                name: "ChatGPT",
                executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                cpuTimeNanoseconds: 9_000_000_000,
                residentBytes: 500_000_000
            ),
            RawProcessRecord(
                pid: 99002,
                parentPID: 1,
                name: "ChatGPT",
                executablePath: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
                cpuTimeNanoseconds: 2_000_000_000,
                residentBytes: 300_000_000
            )
        ]

        let (_, samples0) = ProcessMonitor.buildSnapshotsWithRates(from: rawT0, previousSamples: [:], now: t0)

        var rawT1 = rawT0
        // +2.0s wall time: xctest burns 2.0s CPU (=100% CPU) and writes 4 MB (=2 MB/s)
        rawT1[5] = RawProcessRecord(
            pid: 20004,
            parentPID: 20003,
            name: "xctest",
            cpuTimeNanoseconds: 2_100_000_000,
            residentBytes: 30_000_000,
            diskReadBytes: 2 * 1024 * 1024,
            diskWrittenBytes: 4 * 1024 * 1024
        )

        let (snaps1, _) = ProcessMonitor.buildSnapshotsWithRates(from: rawT1, previousSamples: samples0, now: t1)
        let codexSnap = snaps1[.codex]!
        XCTAssertEqual(AgentKind.codex.displayName, "Codex (ChatGPT)")
        XCTAssertTrue(codexSnap.isRunning)
        XCTAssertEqual(codexSnap.totalCPUPercent, 100.0, accuracy: 0.5)
        XCTAssertTrue(codexSnap.childProcesses.contains(where: { $0.name == "xctest" }))
        XCTAssertEqual(codexSnap.diskReadBytesPerSec, 1024 * 1024, accuracy: 1024)
        XCTAssertEqual(codexSnap.diskWriteBytesPerSec, 2 * 1024 * 1024, accuracy: 1024)
        XCTAssertTrue(codexSnap.hasActiveWorkload)

        // Aperitif Chromium helpers are runtime helpers, while SkyComputerUseService maps to .codex
        let aperitif = RawProcessRecord(pid: 18601, parentPID: 18566, name: "Codex (Aperitif)")
        let computerUse = RawProcessRecord(
            pid: 18666,
            parentPID: 18566,
            name: "SkyComputerUseService",
            executablePath: "/Users/developer/.codex/computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService"
        )
        XCTAssertEqual(ProcessMonitor.classifyAgent(aperitif), .codex)
        XCTAssertEqual(ProcessMonitor.classifyAgent(computerUse), .codex)
        XCTAssertTrue(ProcessMonitor.isRuntimeHelperProcess(name: aperitif.name, executablePath: nil))
    }

    func testCodexDualSourceDeduplicationAndTurnCompleteCloseDanglingCalls() async {
        let store = EventStore()
        let t0 = Date()

        // The hook and session log independently report the same native call identity.
        let hookStart = HookEnvelope(
            receivedAt: t0,
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "sess-rollout",
            toolCallID: "call_123",
            toolName: "Bash",
            category: .shell,
            activeTitle: "Running shell command",
            completedTitle: "Ran shell command",
            summary: "swift test --filter Foo",
            source: .harnessHook
        )
        // The session log reports the same call one second later.
        let logStart = HookEnvelope(
            receivedAt: t0.addingTimeInterval(1.0),
            agent: .codex,
            hookEvent: "function_call",
            phase: .toolStart,
            sessionID: "sess-rollout",
            toolCallID: "call_123",
            toolName: "shell",
            category: .shell,
            activeTitle: "Running shell command",
            completedTitle: "Ran shell command",
            summary: "swift test --filter Foo",
            source: .sessionLog
        )

        await store.ingest(hookStart, now: t0)
        await store.ingest(logStart, now: t0.addingTimeInterval(1.0))

        var snap = await store.snapshot(now: t0.addingTimeInterval(1.5))
        XCTAssertEqual(snap.activeCalls.count, 1)
        XCTAssertEqual(snap.totalCallsToday, 1)

        // The session-log completion closes the hook-opened call by native identity.
        let logEnd = HookEnvelope(
            receivedAt: t0.addingTimeInterval(3.0),
            agent: .codex,
            hookEvent: "function_call_output",
            phase: .toolComplete,
            sessionID: "sess-rollout",
            toolCallID: "call_123",
            toolName: "shell",
            category: .shell,
            summary: "swift test --filter Foo",
            source: .sessionLog
        )
        await store.ingest(logEnd, now: t0.addingTimeInterval(3.0))

        snap = await store.snapshot(now: t0.addingTimeInterval(3.1))
        XCTAssertEqual(snap.activeCalls.count, 0)
        XCTAssertEqual(snap.recentEvents.count, 1)
        XCTAssertEqual(snap.recentEvents.first?.duration ?? -1, 3.0, accuracy: 0.01)

        // turn_complete must also close any leftover dangling call in the session
        let dangling = HookEnvelope(
            receivedAt: t0.addingTimeInterval(10.0),
            agent: .codex,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "sess-turn",
            toolCallID: "call_dangling",
            toolName: "Bash",
            category: .shell,
            summary: "echo hi",
            source: .harnessHook
        )
        let turnComplete = HookEnvelope(
            receivedAt: t0.addingTimeInterval(14.0),
            agent: .codex,
            hookEvent: "turn_complete",
            phase: .invocationEnd,
            sessionID: "sess-turn",
            source: .sessionLog
        )
        await store.ingest(dangling, now: t0.addingTimeInterval(10.0))
        await store.ingest(turnComplete, now: t0.addingTimeInterval(14.0))
        snap = await store.snapshot(now: t0.addingTimeInterval(14.1))
        XCTAssertEqual(snap.activeCalls.count, 0)
        XCTAssertEqual(snap.recentEvents.first?.status, .unknown)
        XCTAssertNil(snap.recentEvents.first?.duration)
    }

    func testAntigravityInstallsAndUpgradesToolStartObservation() throws {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-agy-hooks-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let configDir = tmp.appendingPathComponent(".gemini/config", isDirectory: true)
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        let legacy = tmp.appendingPathComponent(".gemini/antigravity/hooks.json")
        try FileManager.default.createDirectory(at: legacy.deletingLastPathComponent(), withIntermediateDirectories: true)

        let installer = IntegrationInstaller(
            homeDirectory: tmp,
            forwarderPath: "/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
        )
        try installer.install(for: .antigravity)
        XCTAssertEqual(installer.status(for: .antigravity), .installed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacy.path))

        let config = configDir.appendingPathComponent("hooks.json")
        let data = try Data(contentsOf: config)
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        var group = try XCTUnwrap(root["agentstats"] as? [String: Any])
        let preToolHook = try XCTUnwrap(group.removeValue(forKey: "PreToolUse"))
        for event in ["PostToolUse", "PreInvocation", "PostInvocation"] {
            XCTAssertNotNil(group[event])
        }
        group["customMetadata"] = "preserve"
        root["agentstats"] = group
        root["unrelated"] = true
        try JSONSerialization.data(withJSONObject: root).write(to: config)
        XCTAssertEqual(installer.status(for: .antigravity), .needsRepair("Hook missing or modified"))
        try installer.upgradeAntigravityToolStartHooks()
        XCTAssertEqual(installer.status(for: .antigravity), .installed)
        let upgraded = try Data(contentsOf: config)
        let upgradedRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: upgraded) as? [String: Any])
        let upgradedGroup = try XCTUnwrap(upgradedRoot["agentstats"] as? [String: Any])
        XCTAssertEqual(upgradedRoot["unrelated"] as? Bool, true)
        XCTAssertEqual(upgradedGroup["customMetadata"] as? String, "preserve")
        XCTAssertEqual(upgradedGroup["PreToolUse"] as? NSArray, preToolHook as? NSArray)
        try installer.upgradeAntigravityToolStartHooks()
        XCTAssertEqual(try Data(contentsOf: config), upgraded)
        group["enabled"] = false
        group["Stop"] = (group["Stop"] as? [[String: Any]] ?? []) + [["command": "/usr/bin/true"]]
        root["agentstats"] = group
        let disabled = try JSONSerialization.data(withJSONObject: root)
        try disabled.write(to: config)
        try installer.upgradeAntigravityToolStartHooks()
        XCTAssertEqual(installer.status(for: .antigravity), .needsRepair("Disabled in Antigravity"))
        XCTAssertEqual(try Data(contentsOf: config), disabled)

        try installer.install(for: .antigravity)
        XCTAssertEqual(installer.status(for: .antigravity), .needsRepair("Disabled in Antigravity"))
        try installer.uninstall(for: .antigravity)
        XCTAssertEqual(installer.status(for: .antigravity), .notInstalled)
        let removedRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: config)) as? [String: Any])
        let remaining = try XCTUnwrap(removedRoot["agentstats"] as? [String: Any])
        XCTAssertEqual(remaining["customMetadata"] as? String, "preserve")
        XCTAssertEqual(remaining["enabled"] as? Bool, false)
        XCTAssertEqual(remaining["Stop"] as? [[String: String]], [["command": "/usr/bin/true"]])
        XCTAssertNil(remaining["PreToolUse"])
    }

    func testLongCodexAppServerCommandIsClassifiedBeforeShorteningForDisplay() throws {
        let path = "/fixture/.vscode/extensions/openai.chatgpt-darwin-arm64/bin/macos-aarch64/codex"
        let command = "\(path) -c features.code_mode_host=true -c features.windows_sandbox_service=true app-server"
        XCTAssertGreaterThan(command.distance(from: command.startIndex, to: try XCTUnwrap(command.range(of: "app-server")).lowerBound), 140)

        let (snapshots, _) = ProcessMonitor.buildSnapshots(from: [
            RawProcessRecord(pid: 10, parentPID: 1, name: "codex", executablePath: path, commandLine: command)
        ])

        let server = try XCTUnwrap(snapshots[.codex]?.rootProcesses.first)
        XCTAssertTrue(server.isRuntimeHelper)
        let preview = try XCTUnwrap(server.commandLine)
        XCTAssertEqual(preview.count, 140)
        XCTAssertFalse(preview.contains("app-server"))
    }

    func testDesktopDiskIODoesNotCountAsWorkForAnIdleCodexCLI() throws {
        let t0 = Date()
        let desktop = RawProcessRecord(pid: 10, parentPID: 1, name: "ChatGPT")
        let server = RawProcessRecord(
            pid: 11, parentPID: 10, name: "codex",
            executablePath: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
            diskWrittenBytes: 65_536
        )
        let cli = RawProcessRecord(pid: 20, parentPID: 1, name: "codex", executablePath: "/opt/homebrew/bin/codex")
        let previous = [11, 20].reduce(into: [Int32: ProcessMonitor.PIDMetricSample]()) { samples, pid in
            samples[pid] = .init(cpuNanoseconds: 0, timestamp: t0)
        }
        let t1 = t0.addingTimeInterval(1)
        let (snapshots, _) = ProcessMonitor.buildSnapshotsWithRates(
            from: [desktop, server, cli], previousSamples: previous, now: t1
        )

        let codex = try XCTUnwrap(snapshots[.codex])
        XCTAssertEqual(codex.diskWriteBytesPerSec, 65_536)
        XCTAssertEqual(codex.activeWorkerRootCount, 0)
        let idleCards = AgentDiscovery.buildAgentCards(
            snapshot: EventStoreSnapshot(), processSnapshots: snapshots, integrationStatuses: [.codex: .installed]
        )
        let idleCard = try XCTUnwrap(idleCards.first { $0.agent == .codex })
        XCTAssertEqual(idleCard.status, .idle)
        XCTAssertEqual(idleCard.activeInFlightCount, 0)

        let workingCLI = RawProcessRecord(
            pid: 20, parentPID: 1, name: "codex", executablePath: "/opt/homebrew/bin/codex", diskReadBytes: 16_384
        )
        let (workingSnapshots, _) = ProcessMonitor.buildSnapshotsWithRates(
            from: [desktop, server, workingCLI], previousSamples: previous, now: t1
        )
        let workingCards = AgentDiscovery.buildAgentCards(
            snapshot: EventStoreSnapshot(), processSnapshots: workingSnapshots, integrationStatuses: [.codex: .installed]
        )
        let workingCard = try XCTUnwrap(workingCards.first { $0.agent == .codex })
        XCTAssertEqual(workingCard.status, .backgroundActivity)
        XCTAssertEqual(workingCard.activeInFlightCount, 1)
    }

    func testIdleDesktopRuntimeDaemonsDoNotInflateInFlightOrActiveWorkload() {
        let idleDesktopProcs: [RawProcessRecord] = [
            RawProcessRecord(
                pid: 11652,
                parentPID: 1,
                name: "ChatGPT",
                executablePath: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"
            ),
            RawProcessRecord(
                pid: 11671,
                parentPID: 11652,
                name: "Codex (Aperitif)",
                executablePath: "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/158.0/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)"
            ),
            RawProcessRecord(
                pid: 11718,
                parentPID: 11652,
                name: "bare-modifier-monitor",
                executablePath: "/Applications/ChatGPT.app/Contents/Resources/native/bare-modifier-monitor"
            ),
            RawProcessRecord(
                pid: 11735,
                parentPID: 11671,
                name: "codex",
                executablePath: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
            ),
            RawProcessRecord(
                pid: 11800,
                parentPID: 11652,
                name: "SkyComputerUseService",
                executablePath: "/Users/developer/.codex/computer-use/Codex Computer Use.app/Contents/MacOS/SkyComputerUseService"
            ),
            RawProcessRecord(
                pid: 11893,
                parentPID: 11652,
                name: "node",
                executablePath: "/Users/developer/Library/Application Support/Codex/artifact-sessions/runtime-generations/gen1/runtime/bin/node"
            ),
            RawProcessRecord(
                pid: 11902,
                parentPID: 11735,
                name: "node_repl",
                executablePath: "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
            ),
            RawProcessRecord(
                pid: 11911,
                parentPID: 11735,
                name: "node",
                executablePath: "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node"
            ),
            RawProcessRecord(
                pid: 12307,
                parentPID: 11735,
                name: "codex-code-mode-host",
                executablePath: "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex-code-mode-host"
            ),
            RawProcessRecord(
                pid: 15502,
                parentPID: 1,
                name: "Antigravity",
                executablePath: "/Applications/Antigravity.app/Contents/MacOS/Antigravity"
            ),
            RawProcessRecord(
                pid: 15506,
                parentPID: 15502,
                name: "Antigravity Helper",
                executablePath: "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper"
            )
        ]

        let mcpProcesses = ["blender-mcp", "code-index-mcp", "blender-mcp", "code-index-mcp"].enumerated().flatMap { index, server in
            let launcherPID = Int32(24000 + index * 2)
            return [
                RawProcessRecord(pid: launcherPID, parentPID: 11735, name: "uv",
                                 executablePath: "/opt/homebrew/bin/uv", commandLine: "uvx \(server)"),
                RawProcessRecord(pid: launcherPID + 1, parentPID: launcherPID, name: "python3.11",
                                 executablePath: "/opt/homebrew/bin/python3.11",
                                 commandLine: "/tmp/venv/bin/python /tmp/venv/bin/\(server)")
            ]
        }
        let (snapsIdle, _) = ProcessMonitor.buildSnapshots(from: idleDesktopProcs + mcpProcesses, ownPID: 999)
        let codexIdle = snapsIdle[.codex]!
        let agyIdle = snapsIdle[.antigravity]!

        XCTAssertTrue(codexIdle.isRunning)
        XCTAssertEqual(codexIdle.activeWorkerRootCount, 0)
        XCTAssertFalse(codexIdle.hasActiveWorkload)
        let observedMCP = codexIdle.childProcesses.filter { $0.pid >= 24000 }
        XCTAssertEqual(Set(observedMCP.map(\.pid)), Set(mcpProcesses.map(\.pid)))
        XCTAssertTrue(observedMCP.allSatisfy(\.isRuntimeHelper))
        XCTAssertFalse(ProcessMonitor.isRuntimeHelperProcess(
            name: "python3.11", executablePath: "/opt/homebrew/bin/python3.11",
            commandLine: "python3.11 /workspace/check_mcp.py"
        ))
        XCTAssertTrue(agyIdle.isRunning)
        XCTAssertEqual(agyIdle.activeWorkerRootCount, 0)
        XCTAssertFalse(agyIdle.hasActiveWorkload)

        let cards = AgentDiscovery.buildAgentCards(
            snapshot: EventStoreSnapshot(),
            processSnapshots: snapsIdle,
            integrationStatuses: [.codex: .installed, .antigravity: .installed]
        )
        XCTAssertEqual(cards.first(where: { $0.agent == .codex })?.status, .idle)
        XCTAssertEqual(cards.first(where: { $0.agent == .antigravity })?.status, .idle)

        // When Codex spawns an actual shell command under the embedded codex app-server, count exactly 1 worker root
        var withRealWork = idleDesktopProcs + mcpProcesses
        withRealWork.append(
            RawProcessRecord(
                pid: 22001,
                parentPID: 11735,
                name: "zsh",
                executablePath: "/bin/zsh",
                commandLine: "zsh -c swift test"
            )
        )
        withRealWork.append(
            RawProcessRecord(
                pid: 22002,
                parentPID: 22001,
                name: "swift",
                executablePath: "/usr/bin/swift",
                commandLine: "swift test"
            )
        )
        let (snapsActive, _) = ProcessMonitor.buildSnapshots(from: withRealWork, ownPID: 999)
        let codexActive = snapsActive[.codex]!
        XCTAssertEqual(codexActive.activeWorkerRootCount, 1)
        XCTAssertTrue(codexActive.hasActiveWorkload)

        // Idle helpers stay outside the reported and observed work counts.
        XCTAssertEqual(cards.first(where: { $0.agent == .codex })?.activeInFlightCount, 0)
        let generatingCard = AgentCardState(
            agent: .antigravity,
            status: .generating,
            pendingTurnCount: 1,
            generatingStartedAt: Date(),
            processSnapshot: agyIdle
        )
        XCTAssertEqual(generatingCard.activeInFlightCount, 1)
        XCTAssertEqual(AgentCardState(agent: .codex, status: .waitingForPermission, pendingTurnCount: 1).activeInFlightCount, 1)
        let osWorkerCard = AgentCardState(
            agent: .codex,
            status: .backgroundActivity,
            processSnapshot: codexActive
        )
        XCTAssertEqual(osWorkerCard.activeInFlightCount, 1)
        XCTAssertEqual(osWorkerCard.processSnapshot?.activeWorkerRootCount, 1)
        let hookedCard = AgentCardState(
            agent: .claudeCode,
            status: .executingTools,
            inFlightTools: [
                ToolEvent(sessionID: "s1", agent: .claudeCode, toolName: "Bash", category: .shell, activeTitle: "Running Bash", completedTitle: "Ran Bash", summary: "ls", status: .running),
                ToolEvent(sessionID: "s1", agent: .claudeCode, toolName: "Read", category: .file, activeTitle: "Reading file", completedTitle: "Read file", summary: "a.swift", status: .running, source: .sessionLog)
            ],
            processSnapshot: codexActive
        )
        XCTAssertEqual(hookedCard.activeInFlightCount, 2)
    }
}
