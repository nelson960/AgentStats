import XCTest
@testable import AgentStatsCore

final class RedactorAndSummaryTests: XCTestCase {
    func testSecretRedactorMasksSensitiveTokensAndURLs() {
        let input = "curl -H \"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload123.sig456\" https://alice:supersecret@api.example.com --token=sk-ant-1234567890abcdef API_KEY=ghp_1234567890abcdef"
        let redacted = SecretRedactor.redact(input, maxLength: 300)

        XCTAssertFalse(redacted.contains("eyJhbGciOiJIUzI1NiJ9"))
        XCTAssertFalse(redacted.contains("supersecret"))
        XCTAssertFalse(redacted.contains("sk-ant-1234567890abcdef"))
        XCTAssertFalse(redacted.contains("ghp_1234567890abcdef"))
        XCTAssertTrue(redacted.contains("[REDACTED]"))
    }

    func testActivitySummaryBuilderProducesReadableLabels() {
        let swiftBuild = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": "swift build -c release"],
            workingDirectory: "/Users/developer/Projects/agentstats"
        )
        XCTAssertEqual(swiftBuild.category, .shell)
        XCTAssertEqual(swiftBuild.activeTitle, "Building Swift application")
        XCTAssertEqual(swiftBuild.summary, "swift build -c release")

        let mcp = ActivitySummaryBuilder.build(
            toolName: "mcp__github__list_issues",
            input: [:],
            workingDirectory: nil
        )
        XCTAssertEqual(mcp.category, .mcp)
        XCTAssertEqual(mcp.summary, "github.list_issues")

        let unknown = ActivitySummaryBuilder.build(
            toolName: "custom_profiler",
            input: ["name": "heap_snapshot"],
            workingDirectory: nil
        )
        XCTAssertEqual(unknown.category, .other)
        XCTAssertEqual(unknown.activeTitle, "Running custom_profiler")
        XCTAssertEqual(unknown.summary, "heap_snapshot")
    }

    func testShellCommandExtractsExecutableAndPreservesFullSanitizedCommand() {
        let envCmd = "CLANG_MODULE_CACHE_PATH=/tmp/clang-cache TMPDIR=/tmp swift test --disable-sandbox --scratch-path /tmp/agentstats-build"
        let built = ActivitySummaryBuilder.build(
            toolName: "run_command",
            input: ["command": envCmd],
            workingDirectory: "/Users/developer/Projects/agentstats"
        )
        XCTAssertEqual(built.activeTitle, "Running Swift tests")
        XCTAssertEqual(built.summary, "swift test --disable-sandbox --scratch-path /tmp/agentstats-build")
        XCTAssertEqual(built.argumentsSummary, envCmd)

        let secretEnvCmd = "env FOO=\"bar baz\" API_KEY=sk-ant-1234567890abcdef python3 app.py --port 8080"
        let secretBuilt = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": secretEnvCmd],
            workingDirectory: nil
        )
        XCTAssertEqual(secretBuilt.activeTitle, "Running Python script")
        XCTAssertEqual(secretBuilt.summary, "python3 app.py --port 8080")
        XCTAssertTrue(secretBuilt.argumentsSummary?.contains("API_KEY=[REDACTED]") == true)
        XCTAssertFalse(secretBuilt.argumentsSummary?.contains("sk-ant-1234567890abcdef") == true)

        let setExportCmd = "set -e; export TMPDIR=/tmp/x; swift build -c release"
        let setExportBuilt = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": setExportCmd],
            workingDirectory: nil
        )
        XCTAssertEqual(setExportBuilt.summary, "swift build -c release")

        let capitalPathRead = ActivitySummaryBuilder.build(
            toolName: "read_file",
            input: ["Path": "/Users/developer/Projects/agentstats/Sources/AgentStatsApp/Views/PopoverView.swift"],
            workingDirectory: "/Users/developer/Projects/agentstats"
        )
        XCTAssertEqual(capitalPathRead.category, .file)
        XCTAssertEqual(capitalPathRead.summary, "Sources/AgentStatsApp/Views/PopoverView.swift")
    }

    func testPhaseAOperationCategoriesAndPrivacyRedaction() {
        // 1. Browser navigation/interactions
        let agBrowser = ActivitySummaryBuilder.build(
            toolName: "webview_browser",
            input: ["intention": "Inspect localhost UI", "script": "page.goto('https://example.com/app')"],
            workingDirectory: nil
        )
        XCTAssertEqual(agBrowser.category, .browser)
        XCTAssertEqual(agBrowser.summary, "Inspect localhost UI")

        let pwMCP = ActivitySummaryBuilder.build(
            toolName: "mcp__playwright__browser_navigate",
            input: ["url": "https://docs.example.org/guide"],
            workingDirectory: nil
        )
        XCTAssertEqual(pwMCP.category, .browser)
        XCTAssertEqual(pwMCP.reportedHostname, "docs.example.org")

        // 2. Computer use (keystroke content must never be stored)
        let cuaClick = ActivitySummaryBuilder.build(
            toolName: "mcp__cua_repl__js",
            input: ["title": "Clicking Save in Safari", "code": "await sky.click({ app: \"Safari\", x: 100, y: 200 });"],
            workingDirectory: nil
        )
        XCTAssertEqual(cuaClick.category, .computerUse)
        XCTAssertEqual(cuaClick.summary, "Clicking Save in Safari")

        let osaKeystroke = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": "osascript -e 'tell application \"System Events\" to keystroke \"super_secret_pw\"'"],
            workingDirectory: nil
        )
        XCTAssertEqual(osaKeystroke.category, .computerUse)
        XCTAssertFalse(osaKeystroke.summary.contains("super_secret_pw"))
        XCTAssertFalse((osaKeystroke.argumentsSummary ?? "").contains("super_secret_pw"))
        XCTAssertFalse((osaKeystroke.formattedCommand?.rawRedactedCommand ?? "").contains("super_secret_pw"))

        // 3. Screen capture
        let screenCap = ActivitySummaryBuilder.build(
            toolName: "exec_command",
            input: ["cmd": "screencapture -x /tmp/window.png"],
            workingDirectory: nil
        )
        XCTAssertEqual(screenCap.category, .screenCapture)
        XCTAssertEqual(screenCap.formattedCommand?.executable, "screencapture")

        let claudeShot = ActivitySummaryBuilder.build(
            toolName: "computer",
            input: ["action": "screenshot"],
            workingDirectory: nil
        )
        XCTAssertEqual(claudeShot.category, .screenCapture)

        // 4. Clipboard (piped secret must never be stored)
        let pbcopy = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": "printf 'top-secret-clipboard-token' | pbcopy"],
            workingDirectory: nil
        )
        XCTAssertEqual(pbcopy.category, .clipboard)
        XCTAssertFalse(pbcopy.summary.contains("top-secret-clipboard-token"))
        XCTAssertFalse((pbcopy.formattedCommand?.rawRedactedCommand ?? "").contains("top-secret-clipboard-token"))

        let pbpaste = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": "pbpaste"],
            workingDirectory: nil
        )
        XCTAssertEqual(pbpaste.category, .clipboard)

        // 5. App control & desktop automation
        let openApp = ActivitySummaryBuilder.build(
            toolName: "run_command",
            input: ["command": "open -a Simulator"],
            workingDirectory: nil
        )
        XCTAssertEqual(openApp.category, .automation)

        // 6. Remote tools & services
        let codexRemote = ActivitySummaryBuilder.build(
            toolName: "mcp__codex_apps__github__list_repositories",
            input: [:],
            workingDirectory: nil
        )
        XCTAssertEqual(codexRemote.category, .remote)
        XCTAssertEqual(codexRemote.summary, "codex_apps.github_list_repositories")

        let sshCmd = ActivitySummaryBuilder.build(
            toolName: "Bash",
            input: ["command": "ssh deploy@prod.example.internal hostname"],
            workingDirectory: nil
        )
        XCTAssertEqual(sshCmd.category, .remote)
        XCTAssertEqual(sshCmd.reportedHostname, "prod.example.internal")
        XCTAssertEqual(sshCmd.formattedCommand?.executable, "ssh")
    }

    func testSanitizeSensitiveCommandStripsClipboardAndKeystrokePayloads() {
        let cases = [
            ("osascript -e 'tell application \"System Events\" to keystroke \"my-private-pass\"'", "my-private-pass"),
            ("osascript -e 'set the clipboard to \"clipboard-secret-value\"'", "clipboard-secret-value"),
            ("printf 'copied-secret-token' | pbcopy", "copied-secret-token"),
            ("echo 'copied-wl-secret' | wl-copy", "copied-wl-secret"),
            ("cliclick --type-text \"typed-secret\"", "typed-secret")
        ]
        for (raw, secret) in cases {
            let cleaned = SecretRedactor.redact(SecretRedactor.sanitizeSensitiveCommand(raw), maxLength: 280)
            XCTAssertFalse(cleaned.contains(secret), "Sanitized command leaked secret: \(cleaned)")
        }
    }

    func testInactiveAppHookDoesNotSpoolOrBlock() throws {
        let tmpRoot = FileManager.default.temporaryDirectory.appendingPathComponent("agentstats-inactive-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }
        let payload = Data(#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#.utf8)
        let outcome = HookGuardEvaluator.evaluateHook(
            agent: .claudeCode,
            hookEventHint: "PreToolUse",
            rawStdinData: payload,
            guardRootDirectory: tmpRoot,
            requireLiveApp: true
        )
        XCTAssertEqual(outcome.responseAction, .passThrough)
        XCTAssertFalse(outcome.shouldAppendToSpool)
    }
}
