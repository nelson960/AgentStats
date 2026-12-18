import Foundation
import XCTest
@testable import AgentStatsCore

final class Stage5SystemExtensionXPCTests: XCTestCase {
    func testObservationCoverageRequiresLivePermissionAndRegistration() {
        let active = OSObservationCoverage(esEnabled: true, esState: .active, esConnectionHealthy: true,
                                           neEnabled: true, filterEnabled: true, neState: .active, neConnectionHealthy: true)
        XCTAssertTrue(active.fullyActive)
        let disabled = OSObservationCoverage(esEnabled: false, esState: .active, esConnectionHealthy: true,
                                             neEnabled: false, filterEnabled: true, neState: .active, neConnectionHealthy: true)
        XCTAssertFalse(disabled.endpointSecurityActive)
        XCTAssertFalse(disabled.networkFilterActive)
        let revoked = OSObservationCoverage(esEnabled: true, esState: .missingFullDiskAccess, esConnectionHealthy: true,
                                            neEnabled: true, filterEnabled: false, neState: .active, neConnectionHealthy: true)
        XCTAssertFalse(revoked.fullyActive)
        XCTAssertFalse(revoked.endpointSecurityActive)
        XCTAssertFalse(revoked.networkFilterActive)
        let interrupted = OSObservationCoverage(esEnabled: true, esState: .active, esConnectionHealthy: false,
                                                neEnabled: true, filterEnabled: true, neState: .active, neConnectionHealthy: false)
        XCTAssertFalse(interrupted.endpointSecurityActive)
        XCTAssertFalse(interrupted.networkFilterActive)
    }

    func testOptionalObservationCoverageAndInterruption() {
        let endpointOnly = OSObservationCoverage(esEnabled: true, esState: .active, esConnectionHealthy: true,
                                                neEnabled: false, filterEnabled: false, neState: nil, neConnectionHealthy: true)
        XCTAssertTrue(endpointOnly.endpointSecurityActive)
        XCTAssertFalse(endpointOnly.networkFilterActive)
        let networkOnly = OSObservationCoverage(esEnabled: false, esState: .missingFullDiskAccess, esConnectionHealthy: true,
                                               neEnabled: true, filterEnabled: true, neState: .active, neConnectionHealthy: true)
        XCTAssertFalse(networkOnly.endpointSecurityActive)
        XCTAssertTrue(networkOnly.networkFilterActive)
        XCTAssertTrue(OSObservationStatus.active.previouslyActive(after: false))
        XCTAssertTrue(OSObservationStatus.accessRequired.isInterruption(previouslyActive: true))
        XCTAssertFalse(OSObservationStatus.accessRequired.isInterruption(previouslyActive: false))
        XCTAssertFalse(OSObservationStatus.off.isInterruption(previouslyActive: true))
        XCTAssertFalse(OSObservationStatus.off.previouslyActive(after: true))
        XCTAssertTrue(OSObservationStatus.checking.previouslyActive(after: true))
        XCTAssertFalse(OSObservationStatus.checking.isInterruption(previouslyActive: true))
        XCTAssertTrue(OSObservationStatus.unavailable.isInterruption(previouslyActive: true))
    }

    func testCodeSigningRequirementsTargetExpectedTeamAndBundleIDs() {
        XCTAssertEqual(
            SystemExtensionConstants.codeSigningRequirement(bundleIdentifier: SystemExtensionConstants.hostBundleID),
            "anchor apple generic and identifier \"com.agentstats.app\" and certificate leaf[subject.OU] = G3ZVF4UD2K"
        )
        XCTAssertEqual(
            SystemExtensionConstants.codeSigningRequirement(bundleIdentifier: SystemExtensionConstants.esBundleID),
            "anchor apple generic and identifier \"com.agentstats.app.endpoint-security\" and certificate leaf[subject.OU] = G3ZVF4UD2K"
        )
        XCTAssertEqual(
            SystemExtensionConstants.codeSigningRequirement(bundleIdentifier: SystemExtensionConstants.neBundleID),
            "anchor apple generic and identifier \"com.agentstats.app.network-filter\" and certificate leaf[subject.OU] = G3ZVF4UD2K"
        )
    }

    func testESAndNEStatusSnapshotsRoundTripOverAnonymousXPC() throws {
        let esSnapshot = ESExtensionStatusSnapshot(
            state: .active,
            statusDetail: "Observation-only NOTIFY_FORK/EXEC/EXIT active.",
            extensionPID: 4242,
            totalEventsReceived: 128,
            forkCount: 40,
            execCount: 55,
            exitCount: 33,
            sequenceDropCount: 0,
            authenticatedXPCConnections: 2,
            residentBytes: 12 * 1024 * 1024,
            physicalFootprintBytes: 6 * 1024 * 1024,
            recentProcesses: [
                ESProcessObservation(
                    timestampMs: 1_797_300_000_000,
                    eventKind: "exec",
                    pid: 5555,
                    pidVersion: 7,
                    parentPID: 4444,
                    executablePath: "/usr/bin/curl",
                    signingID: "com.apple.curl"
                )
            ]
        )

        let neSnapshot = NEExtensionStatusSnapshot(
            state: .active,
            statusDetail: "Observation-only NEFilterDataProvider active.",
            extensionPID: 4243,
            totalFlowsObserved: 19,
            flowsWithHostname: 7,
            flowsWithoutHostname: 12,
            authenticatedXPCConnections: 1,
            residentBytes: 9 * 1024 * 1024,
            physicalFootprintBytes: 4 * 1024 * 1024,
            recentFlows: [
                NEFlowObservation(
                    timestampMs: 1_797_300_001_000,
                    sourcePID: 5555,
                    sourcePIDVersion: 7,
                    appPID: 5555,
                    remoteHostname: nil,
                    remoteEndpoint: "1.1.1.1:443",
                    socketProtocol: IPPROTO_TCP,
                    direction: "outbound"
                )
            ]
        )

        final class Delegate: NSObject, NSXPCListenerDelegate, AgentStatsESXPCProtocol, AgentStatsNEXPCProtocol, @unchecked Sendable {
            let esData: Data
            let neData: Data
            var enforceCodeSigning = false
            var rejectedCount = 0
            var serverFetchInvokedWhenEnforced = false
            var onServerConnectionInvalidated: (() -> Void)?

            init(esData: Data, neData: Data) {
                self.esData = esData
                self.neData = neData
            }

            func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
                if enforceCodeSigning {
                    XPCConnectionHelper.configureIncomingHostConnection(newConnection)
                    rejectedCount += 1
                    newConnection.invalidationHandler = { [weak self] in
                        self?.onServerConnectionInvalidated?()
                    }
                }
                newConnection.exportedInterface = NSXPCInterface(
                    with: enforceCodeSigning ? AgentStatsESXPCProtocol.self : AgentStatsESXPCProtocol.self
                )
                newConnection.exportedObject = self
                newConnection.resume()
                return true
            }

            func fetchStatus(reply: @escaping (Data?, NSError?) -> Void) {
                if enforceCodeSigning { serverFetchInvokedWhenEnforced = true }
                reply(esData, nil)
            }
            func recheckClient(reply: @escaping (Data?, NSError?) -> Void) {
                if enforceCodeSigning { serverFetchInvokedWhenEnforced = true }
                reply(esData, nil)
            }
            func fetchObservations(sinceSeq: UInt64, seedsData: Data?, reply: @escaping (Data?, NSError?) -> Void) {
                if enforceCodeSigning { serverFetchInvokedWhenEnforced = true }
                reply(esData, nil)
            }
            func fetchFlows(sinceSeq: UInt64, seedsData: Data?, reply: @escaping (Data?, NSError?) -> Void) {
                if enforceCodeSigning { serverFetchInvokedWhenEnforced = true }
                reply(neData, nil)
            }
        }

        let encoder = JSONEncoder()
        let delegate = Delegate(esData: try encoder.encode(esSnapshot), neData: try encoder.encode(neSnapshot))
        let listener = NSXPCListener.anonymous()
        listener.delegate = delegate
        listener.resume()
        defer { listener.invalidate() }

        // 1. Authorized loopback payload round-trip
        let conn = NSXPCConnection(listenerEndpoint: listener.endpoint)
        conn.remoteObjectInterface = NSXPCInterface(with: AgentStatsESXPCProtocol.self)
        conn.resume()
        let exp = expectation(description: "ES XPC status received")
        let proxy = conn.remoteObjectProxyWithErrorHandler { err in
            XCTFail("Unexpected XPC error: \(err)")
            exp.fulfill()
        } as? AgentStatsESXPCProtocol
        proxy?.fetchStatus { data, err in
            XCTAssertNil(err)
            let decoded = data.flatMap { try? JSONDecoder().decode(ESExtensionStatusSnapshot.self, from: $0) }
            XCTAssertEqual(decoded, esSnapshot)
            exp.fulfill()
        }
        wait(for: [exp], timeout: 3.0)
        conn.invalidate()

        // 2. Caller not matching `com.agentstats.app` + Team `G3ZVF4UD2K` is rejected by XPC requirement
        delegate.enforceCodeSigning = true
        let serverRejectedExp = expectation(description: "Server invalidated untrusted peer connection")
        let clientErrorExp = expectation(description: "Client XPC proxy received rejection error")
        delegate.onServerConnectionInvalidated = { serverRejectedExp.fulfill() }

        let untrusted = NSXPCConnection(listenerEndpoint: listener.endpoint)
        untrusted.remoteObjectInterface = NSXPCInterface(with: AgentStatsESXPCProtocol.self)
        untrusted.resume()
        let badProxy = untrusted.remoteObjectProxyWithErrorHandler { _ in
            clientErrorExp.fulfill()
        } as? AgentStatsESXPCProtocol
        badProxy?.fetchStatus { data, _ in
            XCTFail("Untrusted caller must never receive a reply (\(String(describing: data)))")
        }
        wait(for: [serverRejectedExp, clientErrorExp], timeout: 3.0)
        untrusted.invalidate()
        XCTAssertEqual(delegate.rejectedCount, 1)
        XCTAssertFalse(delegate.serverFetchInvokedWhenEnforced)
    }
}
