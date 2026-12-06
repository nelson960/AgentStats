import SwiftUI
import AgentStatsCore

public struct MenuBarView: View {
    @ObservedObject var model: AgentStatsModel

    public init(model: AgentStatsModel) {
        self.model = model
    }

    public var body: some View {
        HStack(spacing: 4) {
            Image(systemName: "waveform.path.ecg")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(statusColor)

            Text("\(model.runningAgentCount) · \(model.inFlightCount)")
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .monospacedDigit()
        }
    }

    private var statusColor: Color {
        if model.guardPolicy.hasEmergencyBlock || model.latestUnresolvedIncident?.severity == .critical {
            return .red
        }
        if model.unresolvedAlertCount > 0 {
            return .orange
        }
        if model.runningAgentCards.contains(where: { !$0.inFlightTools.isEmpty }) {
            return .green
        }
        if model.waitingPermissionCount > 0 {
            return .orange
        }
        if model.generatingAgentCount > 0 {
            return .blue
        }
        if model.inFlightCount > 0 {
            return .purple
        }
        return .primary
    }
}
