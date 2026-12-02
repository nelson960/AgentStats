import SwiftUI
import AgentStatsCore

struct ToolUsageBarView: View {
    let counts: [ToolSummaryBucket: Int]
    let totalCalls: Int

    private let orderedBuckets: [ToolSummaryBucket] = [.shell, .files, .web, .mcp, .other]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("Tool usage today")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(totalCalls) calls")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            GeometryReader { geo in
                let total = max(1, orderedBuckets.reduce(0) { $0 + (counts[$1] ?? 0) })
                HStack(spacing: 1) {
                    if totalCalls == 0 {
                        RoundedRectangle(cornerRadius: 3)
                            .fill(Color.secondary.opacity(0.18))
                    } else {
                        ForEach(orderedBuckets) { bucket in
                            let count = counts[bucket] ?? 0
                            if count > 0 {
                                let width = max(4, geo.size.width * CGFloat(count) / CGFloat(total))
                                Rectangle()
                                    .fill(color(for: bucket))
                                    .frame(width: width)
                            }
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: 3, style: .continuous))
            }
            .frame(height: 5)

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), alignment: .leading),
                    GridItem(.flexible(), alignment: .leading),
                    GridItem(.flexible(), alignment: .leading)
                ],
                spacing: 3
            ) {
                ForEach(orderedBuckets) { bucket in
                    HStack(spacing: 5) {
                        Circle()
                            .fill(color(for: bucket))
                            .frame(width: 6, height: 6)
                        Text(bucket.displayName)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Text("\(counts[bucket] ?? 0)")
                            .font(.caption2.weight(.medium).monospacedDigit())
                            .foregroundStyle(.primary)
                    }
                }
            }
        }
    }

    private func color(for bucket: ToolSummaryBucket) -> Color {
        switch bucket {
        case .shell: return .blue
        case .files: return .purple
        case .web: return .green
        case .mcp: return .orange
        case .other: return .indigo
        }
    }
}
