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
}
