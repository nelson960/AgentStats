import SwiftUI
import AppKit
import AgentStatsCore

public struct PopoverView: View {
    @ObservedObject var model: AgentStatsModel
    @ObservedObject var preferences: ActivityPreferences

    @State private var showingSettings = false

    public init(model: AgentStatsModel) {
        self.model = model
        self.preferences = model.preferences
    }

    private var effectiveHeight: CGFloat {
        let screenHeight = NSScreen.main?.visibleFrame.height ?? 900
        let ceiling = max(460, Double(screenHeight) - 24)
        return CGFloat(min(preferences.maxPopupHeight, ceiling))
    }

    public var body: some View {
        VStack(spacing: 0) {
            Group {
                if showingSettings {
                    SettingsView(model: model, preferences: preferences) {
                        showingSettings = false
                    }
                } else {
                    mainMonitorView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            resizeHandleBar
        }
        .frame(width: 410, height: effectiveHeight)
        .background(Color(nsColor: .windowBackgroundColor))
        .clipped()
        .onAppear {
            model.setPopoverOpen(true)
        }
        .onDisappear {
            model.setPopoverOpen(false)
            showingSettings = false
        }
    }

    private var mainMonitorView: some View {
        VStack(alignment: .leading, spacing: 0) {
            // 1. Fixed Header (draggable to reposition the menu window)
            HStack(spacing: 8) {
                Image(systemName: "waveform.path.ecg")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.primary)
                Text("AgentStats")
                    .font(.subheadline.weight(.semibold))

                Spacer()

                Button {
                    showingSettings = true
                } label: {
                    Image(systemName: "gearshape")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("Settings")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(WindowDragRegion())

            Divider()

            // Pinned Quick overview + 30pt Activity Graph (never pushed off-screen)
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 0) {
                    kpiMetric(
                        title: "Agents",
                        value: "\(model.activeAgentCount)",
                        accent: .primary
                    )
                    kpiMetric(
                        title: "In flight",
                        value: "\(model.inFlightCount)",
                        accent: model.inFlightCount > 0 ? .green : .primary
                    )
                    kpiMetric(
                        title: "Calls today",
                        value: "\(model.snapshot.totalCallsToday)",
                        accent: .primary
                    )
                }

                if preferences.showActivityGraph {
                    ActivityGraphView(
                        buckets: model.snapshot.last60SecondsBuckets,
                        callsPerMinute: model.snapshot.callsPerMinute
                    )
                }
            }
            .padding(.horizontal, 12)
            .padding(.top, 8)
            .padding(.bottom, 7)

            Divider()

            // Scrollable middle (Current activity + Recent activity) anchored to top so expanding never shifts top/bottom bars
            ScrollView {
                VStack(alignment: .leading, spacing: 9) {
                    CurrentActivityView(
                        cards: model.agentCards,
                        recentEvents: model.snapshot.recentEvents,
                        workingCount: model.workingAgentCount,
                        expandedAgent: model.expandedInspectorAgent,
                        now: model.nowTick,
                        preferences: preferences,
                        onToggleInspector: { model.toggleInspector(for: $0) },
                        onOpenSettings: { showingSettings = true }
                    )

                    Divider()

                    RecentActivityView(
                        events: model.snapshot.recentEvents,
                        now: model.nowTick,
                        searchText: $model.searchText,
                        preferences: preferences,
                        onCopy: { model.copyToPasteboard($0) }
                    )
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .topLeading)
                .background(HideScrollbarsHelper())
            }
            .scrollIndicators(.hidden)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)

            Divider()

            // Pinned bottom: Tool Usage Today (always open)
            ToolUsageBarView(
                counts: model.snapshot.categoryCountsToday,
                totalCalls: model.snapshot.totalCallsToday
            )
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    private var resizeHandleBar: some View {
        ZStack {
            Capsule()
                .fill(Color.secondary.opacity(0.35))
                .frame(width: 36, height: 3.5)

            BottomResizeGrip(
                height: $preferences.maxPopupHeight,
                minHeight: 460,
                maxHeight: 1040
            )
        }
        .frame(height: 11)
        .frame(maxWidth: .infinity)
        .help("Drag downward or upward to resize height")
    }

    private func kpiMetric(title: String, value: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.headline.weight(.semibold).monospacedDigit())
                .foregroundStyle(accent)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

enum FormatHelpers {
    static func durationSeconds(_ seconds: Int) -> String {
        if seconds < 60 {
            return "\(seconds)s"
        }
        let mins = seconds / 60
        let rem = seconds % 60
        return "\(mins)m \(rem)s"
    }

    static func durationPrecise(_ seconds: Double) -> String {
        if seconds < 1.0 {
            return String(format: "%.0fms", seconds * 1000)
        }
        if seconds < 60.0 {
            return String(format: "%.1fs", seconds)
        }
        let mins = Int(seconds) / 60
        let rem = Int(seconds) % 60
        return "\(mins)m \(rem)s"
    }

    static func relativeTime(from date: Date, to now: Date) -> String {
        let delta = max(0, Int(now.timeIntervalSince(date)))
        if delta < 2 {
            return "Now"
        }
        if delta < 60 {
            return "\(delta)s ago"
        }
        let mins = delta / 60
        if mins < 60 {
            return "\(mins)m ago"
        }
        let hours = mins / 60
        return "\(hours)h ago"
    }

    static func timestamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .none
        formatter.timeStyle = .medium
        return formatter.string(from: date)
    }
}
