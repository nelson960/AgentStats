import XCTest
@testable import AgentStatsCore

final class IntegrationInstallerTests: XCTestCase {
    func testClaudeAndAntigravityInstallPreservesExistingKeysAndUninstallsCleanly() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let claudeDir = tmpRoot.appendingPathComponent(".claude", isDirectory: true)
        try FileManager.default.createDirectory(at: claudeDir, withIntermediateDirectories: true)
        let settingsURL = claudeDir.appendingPathComponent("settings.json")
        let initialClaude = """
        {
          "model": "claude-sonnet",
          "hooks": {
            "PreToolUse": [
              {
                "matcher": "Bash",
                "hooks": [
                  { "type": "command", "command": "/usr/local/bin/custom-guard" }
                ]
              }
            ]
          }
        }
        """
        try initialClaude.write(to: settingsURL, atomically: true, encoding: .utf8)

        let installer = IntegrationInstaller(
            homeDirectory: tmpRoot,
            forwarderPath: "/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
        )
        XCTAssertEqual(installer.status(for: .claudeCode), .notInstalled)

        try installer.install(for: .claudeCode)
        XCTAssertEqual(installer.status(for: .claudeCode), .installed)
        XCTAssertTrue(FileManager.default.fileExists(atPath: settingsURL.appendingPathExtension("agentstats.bak").path))

        // Verify custom guard and unrelated keys were preserved
        let data = try Data(contentsOf: settingsURL)
        let parsed = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(parsed["model"] as? String, "claude-sonnet")
        let hooks = try XCTUnwrap(parsed["hooks"] as? [String: Any])
        let preEntries = try XCTUnwrap(hooks["PreToolUse"] as? [[String: Any]])
        XCTAssertEqual(preEntries.count, 2)

        // Path change triggers needsRepair
        let movedInstaller = IntegrationInstaller(
            homeDirectory: tmpRoot,
            forwarderPath: "/Users/developer/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
        )
        if case .needsRepair = movedInstaller.status(for: .claudeCode) {
            // Expected
        } else {
            XCTFail("Expected needsRepair when binary path changed")
        }

        // Uninstall removes only AgentStats entries
        try installer.uninstall(for: .claudeCode)
        XCTAssertEqual(installer.status(for: .claudeCode), .notInstalled)
        let afterData = try Data(contentsOf: settingsURL)
        let afterParsed = try XCTUnwrap(JSONSerialization.jsonObject(with: afterData) as? [String: Any])
        let afterHooks = try XCTUnwrap(afterParsed["hooks"] as? [String: Any])
        let afterPre = try XCTUnwrap(afterHooks["PreToolUse"] as? [[String: Any]])
        XCTAssertEqual(afterPre.count, 1)

        // Antigravity group install/uninstall (writes ~/.gemini/config/hooks.json with Antigravity schema)
        try installer.install(for: .antigravity)
        XCTAssertEqual(installer.status(for: .antigravity), .installed)
        let agyConfigURL = tmpRoot.appendingPathComponent(".gemini/config/hooks.json")
        let agyData = try Data(contentsOf: agyConfigURL)
        let agyRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: agyData) as? [String: Any])
        let agyGroup = try XCTUnwrap(agyRoot["agentstats"] as? [String: Any])
        let preGroup = try XCTUnwrap(agyGroup["PreToolUse"] as? [[String: Any]])
        XCTAssertEqual(preGroup.first?["matcher"] as? String, "")
        let stopGroup = try XCTUnwrap(agyGroup["Stop"] as? [[String: Any]])
        XCTAssertNotNil(stopGroup.first?["command"] as? String)

        try installer.install(for: .antigravity)
        XCTAssertEqual(try Data(contentsOf: agyConfigURL), agyData)

        try installer.uninstall(for: .antigravity)
        XCTAssertEqual(installer.status(for: .antigravity), .notInstalled)
    }

    func testProcessMonitorBuildsChildTreeWithoutDoubleCounting() {
        let procs = [
            RawProcessRecord(pid: 100, parentPID: 1, name: "claude", executablePath: "/usr/local/bin/claude", residentBytes: 50_000_000),
            RawProcessRecord(pid: 200, parentPID: 100, name: "zsh", executablePath: "/bin/zsh", residentBytes: 5_000_000),
            RawProcessRecord(pid: 300, parentPID: 200, name: "swift-build", executablePath: "/usr/bin/swift-build", residentBytes: 20_000_000),
            RawProcessRecord(pid: 301, parentPID: 300, name: "swift-frontend", executablePath: "/usr/bin/swift-frontend", residentBytes: 40_000_000),
            RawProcessRecord(pid: 400, parentPID: 1, name: "AgentStats", executablePath: "/Applications/AgentStats.app/Contents/MacOS/AgentStats")
        ]

        let (snapshots, _) = ProcessMonitor.buildSnapshots(from: procs, ownPID: 400)
        let claude = snapshots[.claudeCode]
        XCTAssertEqual(claude?.isRunning, true)
        XCTAssertEqual(claude?.rootPIDs, [100])
        XCTAssertEqual(claude?.childProcesses.map(\.name), ["zsh", "swift-build", "swift-frontend"])
        XCTAssertEqual(claude?.childProcesses.map(\.depth), [0, 1, 2])
    }

    func testElectronHelpersDoNotTriggerBackgroundActivity() {
        let agyProcs = [
            RawProcessRecord(pid: 500, parentPID: 1, name: "Antigravity", executablePath: "/Applications/Antigravity.app/Contents/MacOS/Electron"),
            RawProcessRecord(pid: 501, parentPID: 500, name: "Antigravity Helper (Renderer)", executablePath: "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper"),
            RawProcessRecord(pid: 502, parentPID: 500, name: "language_server_macos", executablePath: "/Applications/Antigravity.app/Contents/Resources/language_server_macos"),
            RawProcessRecord(pid: 503, parentPID: 502, name: "dart", executablePath: "/opt/flutter/bin/dart", commandLine: "dart mcp-server --stdio")
        ]

        let (snapshots, _) = ProcessMonitor.buildSnapshots(from: agyProcs, ownPID: 999)
        let agySnap = snapshots[.antigravity]
        XCTAssertEqual(agySnap?.isRunning, true)
        XCTAssertEqual(agySnap?.childProcesses.count, 3)
        XCTAssertTrue(agySnap?.workChildProcesses.isEmpty == true)

        let cards = AgentDiscovery.buildAgentCards(
            snapshot: EventStoreSnapshot(lastActivityAtByAgent: [.antigravity: Date()]),
            processSnapshots: snapshots,
            integrationStatuses: [.antigravity: .installed]
        )
        XCTAssertEqual(cards.first?.status, .idle)

        let rootSlashProc = ObservedProcess(
            pid: 500,
            parentPID: 1,
            name: "Antigravity",
            executablePath: "/Applications/Antigravity.app/Contents/MacOS/Electron",
            workingDirectory: "/"
        )
        XCTAssertEqual(rootSlashProc.displayPath, "/Applications/Antigravity.app/Contents/MacOS/Electron")

        // uv / uvx running an MCP stdio daemon must be treated as runtime helper, while `uv run pytest` stays real work
        XCTAssertTrue(ProcessMonitor.isRuntimeHelperProcess(name: "uv", executablePath: "/opt/homebrew/bin/uv", commandLine: "uv tool run mcp-server-fetch --stdio"))
        XCTAssertTrue(ProcessMonitor.isRuntimeHelperProcess(name: "uv", executablePath: "/opt/homebrew/bin/uv", commandLine: nil))
        XCTAssertFalse(ProcessMonitor.isRuntimeHelperProcess(name: "uv", executablePath: "/opt/homebrew/bin/uv", commandLine: "uv run pytest tests/"))
    }

    func testStaleMissingBinaryShowsRemovedReasonAndUninstallAllCleansAll() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("agentstats-removeall-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let oldInstaller = IntegrationInstaller(
            homeDirectory: tmpRoot,
            forwarderPath: "/tmp/nonexistent-AgentStats-\(UUID().uuidString).app/Contents/MacOS/event-forwarder"
        )
        try oldInstaller.install(for: .claudeCode)
        try oldInstaller.install(for: .codex)
        try oldInstaller.install(for: .antigravity)

        let newInstaller = IntegrationInstaller(
            homeDirectory: tmpRoot,
            forwarderPath: "/Users/developer/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
        )
        XCTAssertEqual(newInstaller.status(for: .claudeCode), .needsRepair("Previous app removed"))
        XCTAssertEqual(newInstaller.status(for: .codex), .needsRepair("Previous app removed"))
        XCTAssertEqual(newInstaller.status(for: .antigravity), .needsRepair("Previous app removed"))

        try newInstaller.uninstallAll()
        XCTAssertEqual(newInstaller.status(for: .claudeCode), .notInstalled)
        XCTAssertEqual(newInstaller.status(for: .codex), .notInstalled)
        XCTAssertEqual(newInstaller.status(for: .antigravity), .notInstalled)
    }

    func testAutoInstallDetectedHooksRespectsExplicitOptOutAndDetectsCodexReadiness() throws {
        let fm = FileManager.default
        let tmpRoot = fm.temporaryDirectory
            .appendingPathComponent("agentstats-autoinstall-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: tmpRoot) }

        try fm.createDirectory(at: tmpRoot.appendingPathComponent(".claude"), withIntermediateDirectories: true)
        try fm.createDirectory(at: tmpRoot.appendingPathComponent(".codex"), withIntermediateDirectories: true)

        let suiteName = "agentstats.test.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        let preferences = ActivityPreferences(defaults: defaults)
        preferences.saveDisabledHookAgents([.claudeCode])

        let installer = IntegrationInstaller(
            homeDirectory: tmpRoot,
            forwarderPath: "/Users/developer/Applications/AgentStats.app/Contents/MacOS/event-forwarder"
        )
        let policyStore = GuardPolicyStore(rootDirectory: tmpRoot.appendingPathComponent("guard-state"))

        let installed = try HookLifecycleCoordinator.ensureDetectedHooksInstalled(
            installer: installer,
            guardPolicyStore: policyStore,
            preferences: preferences
        )
        XCTAssertEqual(installed, [.codex])
        XCTAssertEqual(installer.status(for: .claudeCode), .notInstalled)
        XCTAssertEqual(installer.status(for: .codex), .installed)
        XCTAssertEqual(installer.status(for: .antigravity), .notInstalled)

        // Codex config.toml checks: disabled feature flag (legacy + current), missing/non-pre-tool trust hash, and trusted pre_tool_use state
        let codexConfig = tmpRoot.appendingPathComponent(".codex/config.toml")
        try "[features]\ncodex_hooks = false\n".write(to: codexConfig, atomically: true, encoding: .utf8)
        XCTAssertEqual(installer.codexHookReadiness(), .featureDisabledInCodex)

        try "[features]\nhooks = false\n".write(to: codexConfig, atomically: true, encoding: .utf8)
        XCTAssertEqual(installer.codexHookReadiness(), .featureDisabledInCodex)

        try "[features]\njs_repl = false\n".write(to: codexConfig, atomically: true, encoding: .utf8)
        XCTAssertEqual(installer.codexHookReadiness(), .needsTrustApproval)

        // PostToolUse trust alone does not establish PreToolUse blocking readiness.
        let postOnlyToml = """
        [hooks.state."\(tmpRoot.path)/.codex/hooks.json:post_tool_use:0:0"]
        trusted_hash = "sha256:abc"
        """
        try postOnlyToml.write(to: codexConfig, atomically: true, encoding: .utf8)
        XCTAssertEqual(installer.codexHookReadiness(), .needsTrustApproval)

        let trustedToml = """
        [features]
        js_repl = false

        [hooks.state."\(tmpRoot.path)/.codex/hooks.json:pre_tool_use:0:0"]
        trusted_hash = "sha256:abc"
        """
        try trustedToml.write(to: codexConfig, atomically: true, encoding: .utf8)
        XCTAssertEqual(installer.codexHookReadiness(), .ready)
    }
}
