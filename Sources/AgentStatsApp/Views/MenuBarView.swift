import SwiftUI
import AgentStatsCore

public struct MenuBarView: View {
    @ObservedObject var model: AgentStatsModel

    public init(model: AgentStatsModel) {
        self.model = model
    }

    public var body: some View {
        HStack(spacing: 5) {
            if model.inFlightCount > 0 {
                Image(systemName: "bolt.horizontal.circle.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.green)
                Text("\(model.activeAgentCount) · \(model.inFlightCount)")
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .monospacedDigit()
            } else if model.waitingPermissionCount > 0 {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.orange)
                Text("\(model.activeAgentCount) · !")
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .monospacedDigit()
            } else if model.generatingAgentCount > 0 {
                Image(systemName: "sparkles")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.blue)
                Text("\(model.activeAgentCount) · …")
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .monospacedDigit()
            } else {
                Image(systemName: "waveform.path.ecg")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.primary)
                Text("\(model.activeAgentCount) · 0")
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                    .monospacedDigit()
            }
        }
    }
}
