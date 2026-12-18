import SwiftUI
import AgentStatsCore

public enum MenuBarTint: Equatable {
    case primary
    case red
    case orange
    case green
    case blue
    case purple

    var color: Color {
        switch self {
        case .primary: return .primary
        case .red: return .red
        case .orange: return .orange
        case .green: return .green
        case .blue: return .blue
        case .purple: return .purple
        }
    }
}

public struct MenuBarIndicatorState: Equatable {
    public let runningAgentCount: Int
    public let inFlightCount: Int
    public let tint: MenuBarTint

    public init(runningAgentCount: Int = 0, inFlightCount: Int = 0, tint: MenuBarTint = .primary) {
        self.runningAgentCount = runningAgentCount
        self.inFlightCount = inFlightCount
        self.tint = tint
    }
}

@MainActor
public final class MenuBarIndicatorModel: ObservableObject {
    @Published public private(set) var state = MenuBarIndicatorState()

    public init() {}

    public func updateIfChanged(_ next: MenuBarIndicatorState) {
        if state != next {
            state = next
        }
    }
}

public struct MenuBarView: View {
    @ObservedObject var indicator: MenuBarIndicatorModel

    public init(indicator: MenuBarIndicatorModel) {
        self.indicator = indicator
    }

    public var body: some View {
        HStack(spacing: 4) {
            Image(systemName: "waveform.path.ecg")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(indicator.state.tint.color)

            Text("\(indicator.state.runningAgentCount) · \(indicator.state.inFlightCount)")
                .font(.system(size: 12, weight: .medium, design: .monospaced))
                .monospacedDigit()
        }
    }
}
