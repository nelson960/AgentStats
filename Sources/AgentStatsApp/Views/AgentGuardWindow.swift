import SwiftUI
import AppKit
import AgentStatsCore

struct AgentGuardWindow: View {
    @ObservedObject var model: AgentStatsModel
    @State private var showingProtectConfirm = false
    @State private var showingRules = false
    @State private var selectedRuleID: String?
    @State private var activitySession: GuardSessionLink?
    @State private var windowVisible = false

    var body: some View {
        VStack(spacing: 0) {
            if windowVisible {
                protectionToolbar
                Divider()
            }

            ZStack {
                SessionsView(
                    model: model,
                    isPresented: windowVisible && model.guardTab == .sessions,
                    onOpenActivity: { link in
                        activitySession = link
                        model.guardTab = .activity
                    },
                    onOpenIncident: { incidentID in
                        model.guardIncidentTarget = incidentID
                        model.guardTab = .incidents
                    }
                )

                IncidentsView(
                    model: model,
                    isPresented: windowVisible && model.guardTab == .incidents,
                    onShowRule: openRules,
                    onShowSession: { link in
                        model.openSessionInGuard(agent: link.agent, sessionID: link.sessionID, detailTab: link.detailTab)
                    }
                )

                ActivityLogView(model: model, isPresented: windowVisible && model.guardTab == .activity, sessionLink: $activitySession) { incidentID in
                    model.guardIncidentTarget = incidentID
                    model.guardTab = .incidents
                }
            }

            if windowVisible {
                Divider()
                statusBar
            }
        }
        .frame(minWidth: 760, minHeight: 480)
        .background(.background)
        .preferredColorScheme(model.effectiveColorScheme)
        .background(WindowVisibilityObserver { visible in
            windowVisible = visible
            model.setGuardWindowOpen(visible)
            if visible { model.refreshSystemAppearance() }
        })
        .onDisappear { model.setGuardWindowOpen(false) }
        .alert("Enable Protect Mode?", isPresented: $showingProtectConfirm) {
            Button("Enable Protect", role: .destructive) { model.setGuardMode(.protect) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Protect blocks supported pre-execution requests. With Endpoint Security enabled, macOS can also enforce core file and process protection while AgentStats is closed.")
        }
        .sheet(isPresented: $showingRules) {
            ProtectionRulesSheet(model: model, selectedRuleID: $selectedRuleID)
        }
        .sheet(item: guardStopPlanBinding) { plan in
            StopConfirmationSheet(
                plan: plan,
                onConfirm: { model.executePendingStopPlan(forceKill: $0) },
                onCancel: { model.cancelPendingStopPlan() }
            )
        }
    }

    private var guardStopPlanBinding: Binding<ProcessStopPlan?> {
        Binding(
            get: { model.pendingStopTarget == .guardWindow ? model.pendingStopPlan : nil },
            set: { if $0 == nil { model.cancelPendingStopPlan() } }
        )
    }

    private var protectionToolbar: some View {
        let policy = model.guardPolicy
        return HStack(spacing: 12) {
            Image(systemName: "checkmark.shield")
                .font(.system(size: 25, weight: .light))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 2) {
                Text(protectionStatus)
                    .font(.subheadline.weight(.semibold))
                Text(protectionSummary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .accessibilityElement(children: .combine)
            .help(protectionCoverageHelp)

            Spacer(minLength: 12)

            Picker(
                "Guard mode",
                selection: Binding(
                    get: { model.guardPolicy.mode },
                    set: { mode in
                        if mode == .protect && policy.mode != .protect {
                            showingProtectConfirm = true
                        } else {
                            model.setGuardMode(mode)
                        }
                    }
                )
            ) {
                ForEach(GuardMode.allCases, id: \.self) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 225)

            Button("Rules") { openRules() }

            Menu {
                if policy.mode == .protect {
                    Button(policy.isProtectionPaused ? "Resume Guard Blocking" : "Pause Guard Blocking…") {
                        model.setProtectionPaused(!policy.isProtectionPaused)
                    }
                }
                if policy.mode == .protect {
                    Picker(
                        "Protection Failure",
                        selection: Binding(
                            get: { model.guardPolicy.protectionFailMode },
                            set: { model.setProtectionFailMode($0) }
                        )
                    ) {
                        ForEach(ProtectionFailMode.allCases, id: \.self) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    Divider()
                }
                Button(policy.isMonitoringPaused ? "Resume Monitoring" : "Pause Monitoring") {
                    model.setMonitoringPaused(!policy.isMonitoringPaused)
                }
                Button(policy.areNotificationsMuted ? "Unmute Notifications" : "Mute Notifications") {
                    model.setNotificationsMuted(!policy.areNotificationsMuted)
                }
                Divider()
                Button("Stop All Agents…", role: .destructive) {
                    model.prepareStopPlan(scope: .stopAll, target: .guardWindow)
                }
            } label: {
                Label("Guard controls", systemImage: "ellipsis.circle")
                    .labelStyle(.iconOnly)
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Guard controls")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    private var protectionStatus: String {
        if model.guardPolicy.mode == .protect && model.guardPolicy.isProtectionPaused { return "Blocking paused" }
        if model.guardPolicy.isMonitoringPaused { return "Monitoring paused" }
        switch model.guardPolicy.mode {
        case .monitor: return "Monitoring active"
        case .protect: return "Protect mode"
        }
    }

    private var protectionSummary: String {
        let coverage = model.coverageTruth
        let controller = model.extensionController
        let osNote: String
        let networkNote = model.networkDestinationBlockingActive ? "destination blocking active" : "network observation active"
        switch (controller.isEndpointSecurityActive, controller.isNetworkFilterActive) {
        case (true, true): osNote = model.networkDestinationBlockingActive ? "ES observation · \(networkNote)" : "ES/NE observation active"
        case (true, false): osNote = "ES observation active"
        case (false, true): osNote = networkNote
        case (false, false): osNote = "Process/socket observation"
        }
        let sessionNote = model.guardPolicy.hasSessionRestrictions ? " · session restrictions configured" : ""
        if model.guardPolicy.globalProtectionActive {
            if controller.isEndpointSecurityActive && controller.esSnapshot?.authorizationActive == true {
                let scope = controller.esSnapshot?.processAuthorizationActive == true ? "core file & process protection" : "core file protection"
                return (protectedAgents.isEmpty ? "macOS \(scope) active · \(osNote)" : "Hook blocking + macOS \(scope) · \(osNote)") + sessionNote
            }
            if !model.hookEnforcementAvailable { return "Hook enforcement unavailable · \(osNote)" + sessionNote }
            if protectedAgents.isEmpty { return "No ready blocking hooks · \(osNote)" + sessionNote }
            if coverage.osEnforcementAvailable { return "Hook and system blocking active" }
            let monNote = model.guardPolicy.isMonitoringPaused ? " · passive alerts paused" : ""
            return "Blocking via agent hooks\(monNote) · \(osNote)" + sessionNote
        }
        if model.guardPolicy.mode == .protect && model.guardPolicy.isProtectionPaused { return "Rule blocking paused" + sessionNote }
        if model.guardPolicy.isMonitoringPaused { return "Passive observation & alerts paused" + sessionNote }
        if !model.integrations.contains(where: { $0.hookStatus.isInstalled }) {
            return "Passive observation · no healthy hooks · \(osNote)" + sessionNote
        }
        return "\(model.guardPolicy.mode.summary) · \(osNote)" + sessionNote
    }

    private var protectedAgents: [AgentKind] {
        model.configuredBlockingAgents
    }

    private var protectionCoverageHelp: String {
        guard model.guardPolicy.mode == .protect, !protectedAgents.isEmpty else {
            return protectionSummary
        }
        let agents = protectedAgents.map(\.displayName).joined(separator: ", ")
        return "Blocking hooks are configured for \(agents). Enforcement depends on the harness loading and honoring the hook."
    }

    private var statusBar: some View {
        HStack(spacing: 6) {
            let degraded = model.monitoringDegradationNotice
            Circle()
                .fill(model.guardPolicy.isMonitoringPaused ? Color.secondary : (degraded != nil ? Color.orange : Color.green))
                .frame(width: 6, height: 6)
                .accessibilityHidden(true)
            Text(model.guardPolicy.isMonitoringPaused ? "Monitoring paused" : "Local monitoring")
            if let degraded {
                Text("· \(degraded.title)")
                    .foregroundStyle(.orange)
                    .lineLimit(1)
                    .help(degraded.detail)
                if degraded.canDismissDrops {
                    Button("Dismiss") {
                        model.acknowledgeOSDropWarnings()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
            }
            if model.guardPolicy.areNotificationsMuted {
                Text("· Notifications muted")
            }
            if let error = model.lastErrorMessage {
                Text(error)
                    .lineLimit(1)
                    .foregroundStyle(.red)
                    .help(error)
            }
            Spacer()
            Text("\(model.preferences.detailedRetentionDays)-day history")
        }
        .font(.caption)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 14)
        .frame(height: 28)
    }

    private func openRules(_ ruleID: String? = nil) {
        if let ruleID { selectedRuleID = ruleID }
        showingRules = true
    }
}
