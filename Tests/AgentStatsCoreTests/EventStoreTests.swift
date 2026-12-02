import XCTest
@testable import AgentStatsCore

final class EventStoreTests: XCTestCase {
    func testSingleCountDeduplicationAcrossStartAndCompletion() async {
        let store = EventStore(maxRecentEvents: 1000)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let t1 = t0.addingTimeInterval(3.5)

        let start = HookEnvelope(
            receivedAt: t0,
            agent: .claudeCode,
            hookEvent: "PreToolUse",
            phase: .toolStart,
            sessionID: "s1",
            toolCallID: "call_1",
            toolName: "Bash",
            category: .shell,
            activeTitle: "Executing shell command",
            completedTitle: "Executed command",
            summary: "git diff --stat"
        )
        let end = HookEnvelope(
            receivedAt: t1,
            agent: .claudeCode,
            hookEvent: "PostToolUse",
            phase: .toolComplete,
            sessionID: "s1",
            toolCallID: "call_1",
            toolName: "Bash",
            category: .shell,
            activeTitle: "Executing shell command",
            completedTitle: "Executed command",
            summary: "git diff --stat",
            exitCode: 0
        )

        await store.ingest(start, now: t0)
        var snap = await store.snapshot(now: t0)
        XCTAssertEqual(snap.activeCalls.count, 1)
        XCTAssertEqual(snap.totalCallsToday, 1)
        XCTAssertEqual(snap.categoryCountsToday[.shell], 1)

        await store.ingest(end, now: t1)
        snap = await store.snapshot(now: t1)
        XCTAssertEqual(snap.activeCalls.count, 0)
        XCTAssertEqual(snap.totalCallsToday, 1)
        XCTAssertEqual(snap.recentEvents.count, 1)
        XCTAssertEqual(snap.recentEvents[0].status, .completed)
        XCTAssertEqual(snap.recentEvents[0].duration ?? -1, 3.5, accuracy: 0.01)
    }

    func testConcurrentCallsAndRingBufferCapacity() async {
        let store = EventStore(maxRecentEvents: 10)
        let base = Date()

        // Two simultaneous active calls for Claude Code
        for idx in 1...2 {
            await store.ingest(
                HookEnvelope(
                    receivedAt: base.addingTimeInterval(Double(idx)),
                    agent: .claudeCode,
                    hookEvent: "PreToolUse",
                    phase: .toolStart,
                    sessionID: "s1",
                    toolCallID: "active_\(idx)",
                    toolName: "Bash",
                    category: .shell,
                    activeTitle: "Running",
                    completedTitle: "Ran",
                    summary: "cmd \(idx)"
                ),
                now: base.addingTimeInterval(3)
            )
        }

        // Fill 15 completed events to exceed maxRecentEvents = 10
        for idx in 1...15 {
            await store.ingest(
                HookEnvelope(
                    receivedAt: base.addingTimeInterval(Double(idx + 5)),
                    agent: .codex,
                    hookEvent: "PostToolUse",
                    phase: .toolComplete,
                    sessionID: "s2",
                    toolCallID: "done_\(idx)",
                    toolName: "Read",
                    category: .file,
                    activeTitle: "Reading",
                    completedTitle: "Read file",
                    summary: "file_\(idx).swift"
                ),
                now: base.addingTimeInterval(25)
            )
        }

        let snap = await store.snapshot(now: base.addingTimeInterval(25))
        // Active calls dictionary remains intact despite ring buffer overflow
        XCTAssertEqual(snap.activeCalls.count, 2)
        XCTAssertEqual(snap.recentEvents.count, 10)
        XCTAssertEqual(snap.totalCallsToday, 17)
    }

    func testFeedQueryFilteringSortingAndGrouping() {
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let events = [
            ToolEvent(sessionID: "s1", agent: .claudeCode, toolName: "Bash", category: .shell, activeTitle: "Running", completedTitle: "Executed command", summary: "swift test", timestamp: t0, workingDirectory: "/repo/a", status: .failed, duration: 5.0),
            ToolEvent(sessionID: "s2", agent: .codex, toolName: "apply_patch", category: .file, activeTitle: "Patching", completedTitle: "Modified file", summary: "A.swift", timestamp: t0.addingTimeInterval(10), workingDirectory: "/repo/b", status: .completed, duration: 1.0),
            ToolEvent(sessionID: "s3", agent: .antigravity, toolName: "search_web", category: .web, activeTitle: "Searching", completedTitle: "Searched the web", summary: "SwiftUI", timestamp: t0.addingTimeInterval(20), workingDirectory: "/repo/a", status: .completed, duration: 12.0)
        ]

        let failedFirst = FeedQueryEngine.query(
            events: events,
            agentFilter: .all,
            toolFilter: .all,
            statusFilter: .all,
            sortOrder: .failuresFirst,
            groupBy: .none,
            limit: .ten
        )
        XCTAssertEqual(failedFirst.sections.first?.events.first?.status, .failed)

        let groupedByAgent = FeedQueryEngine.query(
            events: events,
            agentFilter: .all,
            toolFilter: .all,
            statusFilter: .all,
            sortOrder: .newestFirst,
            groupBy: .agent,
            limit: .five
        )
        XCTAssertEqual(groupedByAgent.sections.count, 3)
        XCTAssertEqual(groupedByAgent.displayedCount, 3)
    }

    func testInvocationLifecycleTracksGeneratingAndLogsChatTurnWithoutTool() async {
        let store = EventStore()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        let t1 = t0.addingTimeInterval(2.0)

        await store.ingest(
            HookEnvelope(
                receivedAt: t0,
                agent: .antigravity,
                hookEvent: "PreInvocation",
                phase: .invocationStart,
                sessionID: "conv-1",
                toolName: "model_invocation",
                category: .other,
                activeTitle: "Generating response",
                completedTitle: "Agent interaction",
                summary: "Turn #1",
                argumentsSummary: "gemini-pro"
            ),
            now: t0
        )

        var snap = await store.snapshot(now: t0)
        XCTAssertNotNil(snap.activeInvocationsByAgent[.antigravity])
        XCTAssertEqual(snap.generatingModelByAgent[.antigravity], "gemini-pro")

        await store.ingest(
            HookEnvelope(
                receivedAt: t1,
                agent: .antigravity,
                hookEvent: "PostInvocation",
                phase: .invocationEnd,
                sessionID: "conv-1",
                toolName: "model_invocation",
                category: .other,
                activeTitle: "Generating response",
                completedTitle: "Agent interaction",
                summary: "Turn #1"
            ),
            now: t1
        )

        snap = await store.snapshot(now: t1)
        XCTAssertNil(snap.activeInvocationsByAgent[.antigravity])
        XCTAssertEqual(snap.recentEvents.count, 1)
        XCTAssertEqual(snap.recentEvents.first?.completedTitle, "Agent interaction")
        XCTAssertEqual(snap.recentEvents.first?.summary, "Turn #1")
        XCTAssertEqual(snap.totalCallsToday, 1)
    }

    func testSearchTextAndSevenAgentStatesDiscovery() async {
        let store = EventStore()
        let t0 = Date()

        // Concurrent sessions on Claude Code + permission waiting on Antigravity
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .claudeCode, hookEvent: "PreToolUse", phase: .toolStart, sessionID: "c-1", toolCallID: "t1", toolName: "Bash", category: .shell, activeTitle: "Running", completedTitle: "Ran", summary: "swift test", workingDirectory: "/Users/developer/Projects/agentstats"), now: t0)
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .claudeCode, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "c-2"), now: t0)
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .antigravity, hookEvent: "Notification", phase: .waitingForPermission, sessionID: "a-1", toolName: "permission_prompt", category: .other, summary: "Approval requested"), now: t0)

        let snap = await store.snapshot(now: t0)

        // Codex process running with NO hooks installed must report monitoringIncomplete (never idle!)
        let procs: [AgentKind: AgentProcessSnapshot] = [
            .codex: AgentProcessSnapshot(agent: .codex, rootPIDs: [900], isRunning: true),
            .claudeCode: AgentProcessSnapshot(agent: .claudeCode, rootPIDs: [800], isRunning: true)
        ]
        let statuses: [AgentKind: IntegrationInstallStatus] = [
            .claudeCode: .installed,
            .codex: .notInstalled,
            .antigravity: .installed
        ]

        let cards = AgentDiscovery.buildAgentCards(snapshot: snap, processSnapshots: procs, integrationStatuses: statuses, now: t0)
        let claudeCard = cards.first { $0.agent == .claudeCode }
        let agyCard = cards.first { $0.agent == .antigravity }
        let codexCard = cards.first { $0.agent == .codex }

        XCTAssertEqual(claudeCard?.status, .executingTools)
        XCTAssertEqual(claudeCard?.activeSessionCount, 2)
        XCTAssertEqual(agyCard?.status, .waitingForPermission)
        XCTAssertEqual(codexCard?.status, .monitoringIncomplete)

        // Interrupted Stop closes dangling active calls as cancelled
        await store.ingest(HookEnvelope(receivedAt: t0.addingTimeInterval(2), agent: .claudeCode, hookEvent: "turn_aborted", phase: .stop, sessionID: "c-1", isInterrupt: true), now: t0.addingTimeInterval(2))
        let afterStop = await store.snapshot(now: t0.addingTimeInterval(2))
        XCTAssertEqual(afterStop.activeCalls.count, 0)
        XCTAssertEqual(afterStop.recentEvents.first?.status, .cancelled)

        let searchMatch = FeedQueryEngine.query(
            events: afterStop.recentEvents,
            searchText: "agentstats",
            agentFilter: .all,
            toolFilter: .all,
            statusFilter: .all,
            sortOrder: .newestFirst,
            groupBy: .none,
            limit: .ten
        )
        XCTAssertEqual(searchMatch.displayedCount, 1)
    }

    func testClearAgentAndClearTodayResetPerAgentState() async {
        let store = EventStore()
        let t0 = Date()

        await store.ingest(HookEnvelope(receivedAt: t0, agent: .codex, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "cx-1", source: .sessionLog), now: t0)
        await store.ingest(HookEnvelope(receivedAt: t0, agent: .antigravity, hookEvent: "SessionStart", phase: .sessionStart, sessionID: "ag-1"), now: t0)

        var snap = await store.snapshot(now: t0)
        XCTAssertNotNil(snap.lastActivityAtByAgent[.codex])
        XCTAssertNotNil(snap.lastActivityAtByAgent[.antigravity])

        await store.clearAgent(.codex)
        snap = await store.snapshot(now: t0)
        XCTAssertNil(snap.lastActivityAtByAgent[.codex])
        XCTAssertNil(snap.lastEventSourceByAgent[.codex])
        XCTAssertNil(snap.activeSessionIDsByAgent[.codex])
        XCTAssertNotNil(snap.lastActivityAtByAgent[.antigravity])

        await store.clearToday()
        snap = await store.snapshot(now: t0)
        XCTAssertNil(snap.lastActivityAtByAgent[.antigravity])
        XCTAssertNil(snap.activeSessionIDsByAgent[.antigravity])
    }
}
