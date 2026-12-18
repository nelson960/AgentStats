import SwiftUI
import AppKit
import AgentStatsCore

public struct PopoverView: View {
    @ObservedObject var model: AgentStatsModel
    @ObservedObject var preferences: ActivityPreferences
    @Environment(\.openWindow) private var openWindow

    @State private var showingSettings = false
    @State private var windowVisible = false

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
                if !windowVisible {
                    Color.clear
                } else if showingSettings {
                    SettingsView(model: model, preferences: preferences) {
                        showingSettings = false
                    }
                } else {
                    mainMonitorView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if windowVisible { resizeHandleBar }
        }
        .frame(width: 410, height: effectiveHeight)
        .background(.background)
        .preferredColorScheme(model.effectiveColorScheme)
        .overlay {
            if windowVisible, model.pendingStopTarget == .popover, let plan = model.pendingStopPlan {
                ZStack {
                    Color.black.opacity(0.32)
                        .ignoresSafeArea()
                        .onTapGesture { model.cancelPendingStopPlan() }
                    StopConfirmationSheet(
                        plan: plan,
                        compact: true,
                        onConfirm: { model.executePendingStopPlan(forceKill: $0) },
                        onCancel: { model.cancelPendingStopPlan() }
                    )
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.12), lineWidth: 1)
                    )
                    .shadow(color: .black.opacity(0.24), radius: 14, y: 6)
                    .padding(14)
                }
            }
        }
        .clipped()
        .background(WindowVisibilityObserver { visible in
            windowVisible = visible
            model.setPopoverOpen(visible)
            if visible { model.refreshSystemAppearance() }
        })
        .onDisappear {
            model.setPopoverOpen(false)
            windowVisible = false
            showingSettings = false
        }
    }

    private func openGuard(incidentID: String? = nil) {
        if let incidentID {
            model.guardTab = .incidents
            model.guardIncidentTarget = incidentID
        } else {
            model.guardTab = model.unresolvedAlertCount > 0 ? .incidents : .sessions
        }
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
                        onDismiss: { model.lastStopResult = nil }
                    )
                }

                if let degraded = model.monitoringDegradationNotice {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(degraded.title)
                                .font(.caption2.weight(.semibold))
                                .lineLimit(1)
                            Text(degraded.detail)
                                .font(.system(size: 9.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                        Spacer(minLength: 4)
                        if degraded.opensSettings {
                            Button("Settings") {
                                showingSettings = true
                            }
                            .buttonStyle(.link)
                            .font(.caption2)
                        } else {
                            Button("Guard") {
                                openGuard()
                            }
                            .buttonStyle(.link)
                            .font(.caption2)
                        }
                        if degraded.canDismissDrops {
                            Button("Dismiss") {
                                model.acknowledgeOSDropWarnings()
                            }
                            .buttonStyle(.link)
                            .font(.caption2)
                        }
                    }
                    .padding(7)
                    .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.orange.opacity(0.10)))
                }

                if let errorMessage = model.lastErrorMessage {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                        Text(errorMessage)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                        Spacer()
                        Button("Dismiss") {
                            model.lastErrorMessage = nil
                        }
                        .buttonStyle(.link)
                        .font(.caption2)
                    }
                    .padding(7)
                    .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(Color.orange.opacity(0.10)))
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
                        osObservationsForAgent: { model.recentOSObservationsByAgent[$0] ?? [] },
                        sessionsForAgent: { model.allSessions(for: $0) },
                        todayTokensForAgent: { model.snapshot.todayTokensByAgent[$0] },
                        selectedTabForAgent: { agent in
                            Binding(
                                get: { model.inspectorTab(for: agent) },
                                set: { model.setInspectorTab($0, for: agent) }
                            )
                        },
                        workingCount: model.workingAgentCount,
                        hasConfiguredIntegrations: model.integrations.contains { $0.hookStatus.isInstalled },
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
                        onOpenHistoryItem: { item in
                            model.guardActivityTarget = item.id
                            model.guardTab = .activity
                            openWindow(id: "agent-guard")
                            NSApp.activate(ignoringOtherApps: true)
                        },
                        onInspectSession: { session, detailTab in
                            model.openSessionInGuard(agent: session.agent, sessionID: session.sessionID, detailTab: detailTab)
                            openWindow(id: "agent-guard")
                            NSApp.activate(ignoringOtherApps: true)
                        },
                        onInspectTodayUsage: { agent, targetSession in
                            model.openSessionInGuard(
                                agent: agent,
                                sessionID: targetSession?.sessionID ?? "",
                                detailTab: .usage,
                                filterAgent: agent
                            )
                            openWindow(id: "agent-guard")
                            NSApp.activate(ignoringOtherApps: true)
                        },
                        onStopProcess: { agent, proc in
                            model.prepareStopPlan(scope: .singleWorker, agent: agent, singleProcess: proc, target: .popover)
                        },
                        onStopWorkers: { agent in
                            model.prepareStopPlan(scope: .agentWorkers, agent: agent, target: .popover)
                        },
                        onStopAgent: { agent in
                            model.prepareStopPlan(scope: .stopAgent, agent: agent, target: .popover)
                        }
                    )

                    Divider()

                    RecentActivityView(
                        events: model.snapshot.recentEvents,
                        now: model.nowTick,
                        searchText: $model.searchText,
                        preferences: preferences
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
        model.unresolvedAlertCount > 0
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
                    model.prepareStopPlan(scope: .stopAgent, agent: incident.agent, target: .popover)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)

                Button("Ack") {
                    model.updateIncidentStatus(incidentID: incident.incidentID, status: .acknowledged)
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)

                if model.unresolvedAlertCount > 1 {
                    Button("Clear All") {
                        model.acknowledgeAllAlerts()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                    .help("Acknowledge all visible alerts and keep their incident history.")
                }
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
