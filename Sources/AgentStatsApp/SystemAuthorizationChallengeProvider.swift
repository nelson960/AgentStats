import Foundation
import AppKit
import AgentStatsCore
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

/// macOS Touch ID / device passcode user-presence challenge provider for AgentStatsApp.
struct SystemAuthorizationChallengeProvider: AuthorizationChallengeProvider {
    func authorize(mutation: SensitivePolicyMutation, reason: String) async -> AuthorizationResult {
        #if canImport(LocalAuthentication)
        await MainActor.run {
            NSApp.activate(ignoringOtherApps: true)
        }
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            return .unavailable
        }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, evalError in
                if success {
                    continuation.resume(returning: .authorized)
                } else if let laErr = evalError as? LAError,
                          laErr.code == .userCancel || laErr.code == .appCancel || laErr.code == .systemCancel {
                    continuation.resume(returning: .canceled)
                } else {
                    continuation.resume(returning: .denied)
                }
            }
        }
        #else
        return .unavailable
        #endif
    }
}
