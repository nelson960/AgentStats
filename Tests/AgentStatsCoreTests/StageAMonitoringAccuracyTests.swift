import XCTest
@testable import AgentStatsCore

final class StageAMonitoringAccuracyTests: XCTestCase {
    func testMultiFileApplyPatchExtractsAllOperationsWithoutDoubleCounting() async {
        let patch = """
        *** Begin Patch
        *** Update File: /Users/developer/Projects/app/Sources/Views.swift
        @@ -1,2 +1,2 @@
        -old
        +new
        *** Add File: /Users/developer/Projects/app/Sources/AudioEngine.swift
        +struct AudioEngine {}
        *** Delete File: /Users/developer/Projects/app/Sources/Legacy.swift
        *** End Patch
        """

        let summary = ActivitySummaryBuilder.build(
            toolName: "apply_patch",
            input: ["patch": patch],
            workingDirectory: "/Users/developer/Projects/app"
        )

        XCTAssertEqual(summary.completedTitle, "Modified 3 files")
        XCTAssertEqual(summary.fileOperations.count, 3)
        XCTAssertEqual(summary.fileOperations.map(\.fileName), ["Views.swift", "AudioEngine.swift", "Legacy.swift"])
        XCTAssertEqual(summary.fileOperations.map(\.operation), [.edit, .create, .delete])
        XCTAssertFalse(summary.summary.contains("patch"))

        // EventStore keeps totalCallsToday == 1 for the multi-file patch tool call
        let store = EventStore()
        let t0 = Date()
        await store.ingest(
            HookEnvelope(
                receivedAt: t0,
                agent: .codex,
                hookEvent: "PostToolUse",
                phase: .toolComplete,
                sessionID: "s-patch",
                toolCallID: "p-1",
                toolName: "apply_patch",
                category: summary.category,
                activeTitle: summary.activeTitle,
                completedTitle: summary.completedTitle,
                summary: summary.summary,
                argumentsSummary: summary.argumentsSummary,
                workingDirectory: "/Users/developer/Projects/app",
                fileOperations: summary.fileOperations
            ),
            now: t0
        )

        let snap = await store.snapshot(now: t0)
        XCTAssertEqual(snap.totalCallsToday, 1)
        XCTAssertEqual(snap.recentEvents.first?.fileOperations?.count, 3)
    }

    func testCommandFormatterParsesEnvPrefixScriptsAndTargetsWithoutExecuting() {
        let envCmd = "CLANG_MODULE_CACHE_PATH=/tmp/clang-cache TMPDIR=/tmp swift test --package-path /Users/developer/Projects/agentstats"
        let formatted = CommandFormatter.format(envCmd, workingDirectory: "/Users/developer/Projects/agentstats")
        XCTAssertEqual(formatted.executable, "swift")
        XCTAssertEqual(formatted.subcommand, "test")
        XCTAssertTrue(formatted.displaySummary.hasPrefix("swift test"))
        XCTAssertNotNil(formatted.strippedEnvPrefix)

        let scriptCmd = "/bin/bash -c 'set -euo pipefail; ./scripts/build_app.sh && swift test'"
        let formattedScript = CommandFormatter.format(scriptCmd, workingDirectory: "/Users/developer/Projects/agentstats")
        XCTAssertEqual(formattedScript.scriptName, "build_app.sh")
        XCTAssertTrue(formattedScript.isComplexScript)
        XCTAssertGreaterThanOrEqual(formattedScript.stepCount, 2)
        XCTAssertTrue(formattedScript.displaySummary.contains("+1 steps") || formattedScript.displaySummary.contains("build_app.sh"))
    }

    func testSocketClassifierAndTrackerTrackLifecycleAndNewPublicEndpoints() {
        XCTAssertEqual(SocketClassifier.classifyIP("127.0.0.1"), .loopback)
        XCTAssertEqual(SocketClassifier.classifyIP("::1"), .loopback)
        XCTAssertEqual(SocketClassifier.classifyIP("192.168.1.40"), .privateNetwork)
        XCTAssertEqual(SocketClassifier.classifyIP("10.0.0.12"), .privateNetwork)
        XCTAssertEqual(SocketClassifier.classifyIP("172.18.0.2"), .privateNetwork)
        XCTAssertEqual(SocketClassifier.classifyIP("169.254.42.1"), .linkLocal)
        XCTAssertEqual(SocketClassifier.classifyIP("fe80::1%en0"), .linkLocal)
        XCTAssertEqual(SocketClassifier.classifyIP("104.18.32.47"), .publicInternet)

        let tracker = SocketTracker()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let t1 = t0.addingTimeInterval(15)

        let pubConn = ObservedNetworkConnection(
            pid: 500,
            processName: "codex",
            executablePath: "/usr/local/bin/codex",
            protocolName: "TCP",
            remoteAddress: "104.18.32.47",
            remotePort: 443,
            state: "ESTABLISHED"
        )
        let localConn = ObservedNetworkConnection(
            pid: 500,
            processName: "python3",
            protocolName: "TCP",
            remoteAddress: "127.0.0.1",
            remotePort: 8000,
            state: "LISTEN"
        )

        let r1 = tracker.mergeSample([.codex: [pubConn, localConn]], now: t0)
        XCTAssertEqual(r1[.codex]?.first(where: { $0.remotePort == 8000 })?.direction, .inboundListening)
        XCTAssertEqual(r1[.codex]?.first(where: { $0.remotePort == 443 })?.direction, .outbound)
        let correlator = ActivityCorrelator()
        var policy = GuardPolicySnapshot.defaultPolicy()
        policy.mode = .protect
        let first = correlator.processNewPublicSocket(pubConn, agent: .codex, policy: policy)
        XCTAssertEqual(first.incidentsToPersist.filter { $0.ruleID == "new-public-endpoint" }.count, 1)

        XCTAssertNil(tracker.mergeSample([:], now: t0.addingTimeInterval(1))[.codex])

        // Second observation preserves firstObservedAt
        let r2 = tracker.mergeSample([.codex: [pubConn]], now: t1)
        let trackedPub = r2[.codex]?.first(where: { $0.remotePort == 443 })
        let trackedLocal = r2[.codex]?.first(where: { $0.remotePort == 8000 })
        XCTAssertEqual(trackedPub?.firstObservedAt, t0)
        XCTAssertEqual(trackedPub?.lastObservedAt, t1)
        XCTAssertEqual(trackedPub?.isActive, true)
        XCTAssertEqual(trackedLocal?.isActive, false)
        let repeatSample = correlator.processNewPublicSocket(pubConn, agent: .codex, policy: policy)
        XCTAssertFalse(repeatSample.incidentsToPersist.contains { $0.ruleID == "new-public-endpoint" })
    }
}
