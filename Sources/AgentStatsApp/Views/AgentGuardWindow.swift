import SwiftUI
import AppKit
import AgentStatsCore

enum GuardWindowTab: String, CaseIterable {
    case incidents = "Incidents"
    case activity = "Activity Log"
}

struct GuardSessionLink: Equatable {
    let agent: AgentKind
    let sessionID: String
}

struct AgentGuardWindow: View {
    @ObservedObject var model: AgentStatsModel
    @State private var showingProtectConfirm = false
    @State private var showingRules = false
    @State private var selectedRuleID: String?
    @State private var activitySession: GuardSessionLink?

    var body: some View {
        VStack(spacing: 0) {
            protectionToolbar
            Divider()

            ZStack {
                IncidentsView(
                    model: model,
                    onShowRule: openRules,
                    onShowSession: { link in
                        activitySession = link
                        model.guardTab = .activity
                    }
                )
                .guardTabVisibility(model.guardTab == .incidents)

                ActivityLogView(model: model, sessionLink: $activitySession) { incidentID in
                    model.guardIncidentTarget = incidentID
                    model.guardTab = .incidents
                }
                .guardTabVisibility(model.guardTab == .activity)
            }

            Divider()
            statusBar
        }
        .frame(minWidth: 760, minHeight: 480)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear { model.refreshSecurityState() }
        .alert("Enable Protect Mode?", isPresented: $showingProtectConfirm) {
            Button("Enable Protect", role: .destructive) { model.setGuardMode(.protect) }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Protect mode can deny supported pre-execution tool requests that match enabled Block rules.")
        }
        .sheet(isPresented: $showingRules) {
            ProtectionRulesSheet(model: model, selectedRuleID: $selectedRuleID)
        }
        .sheet(item: $model.pendingStopPlan) { plan in
            StopConfirmationSheet(
                plan: plan,
                onConfirm: { model.executePendingStopPlan(forceKill: $0) },
                onCancel: { model.pendingStopPlan = nil }
            )
        }
    }

    private var hasEmergencyBlock: Bool {
        model.guardPolicy.hasEmergencyBlock
    }

    private var protectionToolbar: some View {
        let policy = model.guardPolicy
        return HStack(spacing: 12) {
            Image(systemName: hasEmergencyBlock ? "exclamationmark.shield" : "checkmark.shield")
                .font(.system(size: 25, weight: .light))
                .foregroundStyle(hasEmergencyBlock ? Color.orange : Color.secondary)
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
                Button(policy.isMonitoringPaused ? "Resume Monitoring" : "Pause Monitoring") {
                    model.setMonitoringPaused(!policy.isMonitoringPaused)
                }
                Button(policy.areNotificationsMuted ? "Unmute Notifications" : "Mute Notifications") {
                    model.setNotificationsMuted(!policy.areNotificationsMuted)
                }

                if policy.mode == .protect || hasEmergencyBlock {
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
                }

                Divider()
                Button("Emergency Stop All…", role: .destructive) {
                    model.prepareStopPlan(scope: .emergencyStopAll)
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
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private var protectionStatus: String {
        if hasEmergencyBlock { return "Emergency block requested" }
        if model.guardPolicy.isMonitoringPaused { return "Monitoring paused" }
        switch model.guardPolicy.mode {
        case .monitor: return "Monitoring active"
        case .warn: return "Warnings active"
        case .protect: return "Protect mode"
        }
    }

    private var protectionSummary: String {
        if hasEmergencyBlock || (model.guardPolicy.mode == .protect && !model.guardPolicy.isMonitoringPaused) {
            if !model.hookEnforcementAvailable { return "Hook enforcement unavailable" }
            if protectedAgents.isEmpty { return "No verified blocking hook configuration" }
            return "Blocking hooks configured · session unverified"
        }
        if model.guardPolicy.isMonitoringPaused { return "Guard rules are paused" }
        if !model.integrations.contains(where: { $0.hookStatus.isInstalled }) {
            return "Passive observation · no healthy hooks"
        }
        return model.guardPolicy.mode.summary
    }

    private var protectedAgents: [AgentKind] {
        model.configuredBlockingAgents.filter { !hasEmergencyBlock || model.guardPolicy.isNewToolsBlocked(for: $0) }
    }

    private var protectionCoverageHelp: String {
        guard (hasEmergencyBlock || model.guardPolicy.mode == .protect), !protectedAgents.isEmpty else {
            return protectionSummary
        }
        let agents = protectedAgents.map(\.displayName).joined(separator: ", ")
        return "Blocking hooks are configured for \(agents). Enforcement depends on the harness loading and honoring the hook."
    }

    private var statusBar: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(hasEmergencyBlock ? Color.orange : (model.guardPolicy.isMonitoringPaused ? Color.secondary : Color.green))
                .frame(width: 6, height: 6)
                .accessibilityHidden(true)
            Text(model.guardPolicy.isMonitoringPaused ? "Monitoring paused" : "Local monitoring")
            if hasEmergencyBlock {
                Text("· Emergency block requested")
            }
            if model.guardPolicy.areNotificationsMuted {
                Text("· Notifications muted")
            }
            if hasEmergencyBlock {
                Button("Clear Emergency Block") { model.clearEmergencyBlock(agent: nil) }
                    .buttonStyle(.link)
            }
            if let error = model.lastStopResult?.blockErrorMessage
                ?? (hasEmergencyBlock ? model.lastStopResult?.blockCoverageMessage : nil)
                ?? model.lastErrorMessage {
                Text(error)
                    .lineLimit(1)
                    .foregroundStyle(.red)
                    .help(error)
            }
            Spacer()
            Text("7-day history")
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

private extension View {
    func guardTabVisibility(_ isVisible: Bool) -> some View {
        opacity(isVisible ? 1 : 0)
            .disabled(!isVisible)
            .allowsHitTesting(isVisible)
            .accessibilityHidden(!isVisible)
    }
}
