import SwiftUI
import AgentStatsCore

struct ActivityGraphView: View {
    let buckets: [Int]
    let callsPerMinute: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            GeometryReader { geo in
                let count = max(1, buckets.count)
                let spacing: CGFloat = 2
                let barWidth = max(2, (geo.size.width - CGFloat(count - 1) * spacing) / CGFloat(count))
                let maxVal = max(1, buckets.max() ?? 1)

                HStack(alignment: .bottom, spacing: spacing) {
                    ForEach(Array(buckets.enumerated()), id: \.offset) { index, value in
                        let heightRatio = value > 0 ? max(0.16, CGFloat(value) / CGFloat(maxVal)) : 0.08
                        let isRecent = index >= count - 6 && value > 0
                        RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                            .fill(isRecent ? Color.green : (value > 0 ? Color.secondary.opacity(0.65) : Color.secondary.opacity(0.22)))
                            .frame(width: barWidth, height: max(2, geo.size.height * heightRatio))
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
            }
            .frame(height: 30)

            HStack {
                Text("Last 60 seconds")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(callsPerMinute) calls/min")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
    }
}
