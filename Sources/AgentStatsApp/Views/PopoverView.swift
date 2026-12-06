import SwiftUI
import AppKit
import AgentStatsCore

public struct PopoverView: View {
    @ObservedObject var model: AgentStatsModel
    @ObservedObject var preferences: ActivityPreferences
    @Environment(\.openWindow) private var openWindow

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

    private func openGuard(incidentID: String? = nil) {
        model.guardTab = .incidents
        model.guardIncidentTarget = incidentID
        openWindow(id: "agent-guard")
        NSApp.activate(ignoringOtherApps: true)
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

                if model.guardPolicy.hasEmergencyBlock {
                    Button {
                        model.clearEmergencyBlock(agent: nil)
                    } label: {
                        Text("Resume")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(Color.green.opacity(0.2)))
                            .foregroundStyle(.green)
                    }
                    .buttonStyle(.plain)
                    .help("Resume blocked agent tools")
                }

                Button {
                    openGuard()
                } label: {
                    HStack(spacing: 3) {
                        Image(systemName: hasGuardAlertOrBlock ? "exclamationmark.shield.fill" : "shield")
                            .font(.system(size: 12.5))
                            .foregroundStyle(guardShieldColor)
                        if model.unresolvedAlertCount > 0 {
                            Text("\(model.unresolvedAlertCount)")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(guardShieldColor)
                        }
                    }
                }
                .buttonStyle(.plain)
                .help("Agent Guard (\(model.guardPolicy.mode.displayName) mode)")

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
                        value: "\(model.runningAgentCount)",
                        accent: .primary
                    )
                    kpiMetric(
                        title: "In flight",
                        value: "\(model.inFlightCount)",
                        accent: model.inFlightCount > 0 ? .green : .primary
                    )
                    .help("Running tool calls, active model turns, and pending approvals. Uses observed workers when agent activity is unavailable.")
                    kpiMetric(
                        title: "Calls today",
                        value: "\(model.snapshot.totalCallsToday)",
                        accent: .primary
                    )
                    kpiMetric(
                        title: "Alerts",
                        value: "\(model.unresolvedAlertCount)",
                        accent: model.unresolvedAlertCount > 0 ? .red : .secondary
                    )
                }

                if let incident = model.latestUnresolvedIncident {
                    securityAlertBanner(incident)
                }

                if let stopResult = model.lastStopResult {
                    StopResultBanner(
                        result: stopResult,
                        onClearEmergencyBlock: { model.clearEmergencyBlock(agent: stopResult.agent) },
                        onDismiss: { model.lastStopResult = nil }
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
                        cards: model.runningAgentCards,
                        recentEvents: model.snapshot.recentEvents,
                        workingCount: model.workingAgentCount,
                        expandedAgent: model.expandedInspectorAgent,
                        now: model.nowTick,
                        preferences: preferences,
                        onToggleInspector: { model.toggleInspector(for: $0) },
                        onOpenSettings: { showingSettings = true },
                        onOpenActivity: { event in
                            model.guardActivityTarget = ActivityHistoryItem.fromToolEvent(event).idempotencyKey
                            model.guardTab = .activity
                            openWindow(id: "agent-guard")
                            NSApp.activate(ignoringOtherApps: true)
                        },
                        onCopy: { model.copyToPasteboard($0) },
                        onStopProcess: { agent, proc in
                            openGuard()
                            model.prepareStopPlan(scope: .singleWorker, agent: agent, singleProcess: proc)
                        },
                        onStopWorkers: { agent in
                            openGuard()
                            model.prepareStopPlan(scope: .agentWorkers, agent: agent)
                        }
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
            }
            .scrollIndicators(.never)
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

    private var hasGuardAlertOrBlock: Bool {
        model.guardPolicy.hasEmergencyBlock || model.unresolvedAlertCount > 0
    }

    private var guardShieldColor: Color {
        if hasGuardAlertOrBlock {
            return .red
        }
        if model.guardPolicy.mode == .protect {
            return .orange
        }
        return .secondary
    }

    private func securityAlertBanner(_ incident: SecurityIncident) -> some View {
        let bannerColor: Color = incident.severity == .critical ? .red : .orange
        return VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.caption)
                    .foregroundStyle(bannerColor)
                Text(incident.title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                if incident.occurrenceCount > 1 {
                    Text("×\(incident.occurrenceCount)")
                        .font(.caption2.weight(.semibold).monospacedDigit())
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(Color.primary.opacity(0.08)))
                }
                Spacer()
                Text(FormatHelpers.relativeTime(from: incident.lastSeenAt, to: model.nowTick))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if !incident.summary.isEmpty {
                Text(incident.summary)
                    .font(.caption2)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack(spacing: 4) {
                Text(incident.agent.displayName)
                    .font(.caption2.weight(.semibold))
                Text("· \(incident.outcome.displayName) (\(incident.evidenceQuality.displayName))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                if let resource = incident.resourceKey, !resource.isEmpty {
                    Text("· \(resource)")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            HStack(spacing: 8) {
                Text(incident.actionState.displayName)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(bannerColor)
                Spacer()
                Button("Inspect") {
                    openGuard(incidentID: incident.id)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)

                Button("Stop agent…", role: .destructive) {
                    openGuard()
                    model.prepareStopPlan(scope: .emergencyStopAgent, agent: incident.agent)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)

                Button("Ack") {
                    model.updateIncidentStatus(incidentID: incident.incidentID, status: .acknowledged)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
        }
        .padding(8)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(bannerColor.opacity(0.10))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(bannerColor.opacity(0.35), lineWidth: 0.8)
                )
        )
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
