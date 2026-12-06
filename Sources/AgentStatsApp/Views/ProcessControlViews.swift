import SwiftUI
import AgentStatsCore

struct StopConfirmationSheet: View {
    let plan: ProcessStopPlan
    let onConfirm: (_ forceKill: Bool) -> Void
    let onCancel: () -> Void

    @State private var forceKillIfNeeded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "hand.raised.fill")
                    .font(.title3)
                    .foregroundStyle(.red)
                VStack(alignment: .leading, spacing: 2) {
                    Text(plan.scope.displayName)
                        .font(.headline)
                    if let agent = plan.agent {
                        Text("Target agent: \(agent.displayName)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if plan.blockNewToolsFirst {
                Text("Agent Guard saves the emergency block before signaling processes. Only sessions that honor a supported pre-tool hook can enforce it.")
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.orange.opacity(0.12)))
            }

            if plan.targets.isEmpty {
                Text("No verified user-owned worker or agent processes remain to signal.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Processes to signal (SIGTERM -> verify exit):")
                    .font(.caption.weight(.semibold))

                ScrollView {
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(plan.targets) { target in
                            HStack {
                                Text(target.name)
                                    .font(.caption.weight(.medium))
                                Text("PID \(target.pid)")
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                if let exec = target.executablePath {
                                    Text(URL(fileURLWithPath: exec).lastPathComponent)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
                .frame(maxHeight: 130)
            }

            if !plan.excluded.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Protected / preserved processes (will NOT be signaled):")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(plan.excluded) { excl in
                        Text("• \(excl.name) (PID \(excl.pid)) — \(excl.reason)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }

            if !plan.targets.isEmpty {
                Toggle("Escalate to SIGKILL if processes ignore SIGTERM after 1.2s", isOn: $forceKillIfNeeded)
                    .font(.caption)
            }

            HStack {
                Button("Cancel", role: .cancel, action: onCancel)
                Spacer()
                Button(plan.blockNewToolsFirst ? "Block & Stop" : "Confirm Stop", role: .destructive) {
                    onConfirm(forceKillIfNeeded)
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
            }
        }
        .padding(16)
        .frame(width: 420)
    }
}

struct StopResultBanner: View {
    let result: ProcessStopResult
    let onClearEmergencyBlock: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Image(systemName: result.isFullyStopped ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(result.isFullyStopped ? Color.green : Color.orange)
                Text(result.scope.displayName)
                    .font(.caption.weight(.semibold))
                Spacer()
                Button("Dismiss", action: onDismiss)
                    .buttonStyle(.link)
                    .font(.caption2)
            }

            Text("Terminated PIDs: \(result.terminatedPIDs.isEmpty ? "none" : result.terminatedPIDs.map(String.init).joined(separator: ", "))")
                .font(.caption2)

            if !result.stillRunning.isEmpty {
                Text("Still running (SIGKILL not enabled or resisted): \(result.stillRunning.map { "\($0.name) (\($0.pid))" }.joined(separator: ", "))")
                    .font(.caption2)
                    .foregroundStyle(.red)
            }

            if !result.failedOrSkipped.isEmpty {
                ForEach(result.failedOrSkipped) { fail in
                    Text("Skipped PID \(fail.pid) (\(fail.name)): \(fail.reason)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            if let message = result.blockErrorMessage ?? result.blockCoverageMessage {
                Text(message)
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }

            if result.emergencyPolicySaved {
                HStack {
                    Text("Emergency block requested.")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Resume New Tools", action: onClearEmergencyBlock)
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                }
            }
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.primary.opacity(0.05))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.secondary.opacity(0.25), lineWidth: 0.7))
        )
    }
}
