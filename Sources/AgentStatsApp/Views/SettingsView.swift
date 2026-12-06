import SwiftUI
import AppKit
import AgentStatsCore

struct SettingsView: View {
    @ObservedObject var model: AgentStatsModel
    @ObservedObject var preferences: ActivityPreferences
    let onClose: () -> Void

    @Environment(\.openWindow) private var openWindow
    @State private var launchAtLogin: Bool = false
    @State private var copiedPrefs = false
    @State private var refreshed = false
    @State private var showingProtectConfirm = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Header
            HStack {
                Button {
                    onClose()
                } label: {
                    Label("Back", systemImage: "chevron.left")
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(.plain)

                Spacer()
                Text("Settings")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Button(refreshed ? "Refreshed" : "Refresh") {
                    model.refreshStatus()
                    refreshed = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                        refreshed = false
                    }
                }
                .buttonStyle(.link)
                .font(.caption)
                .foregroundStyle(refreshed ? Color.green : Color.accentColor)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(WindowDragRegion())

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    monitoringHealthSection
                    Divider()
                    agentGuardSection
                    Divider()
                    integrationsSection
                    Divider()
                    generalSection
                    Divider()
                    activityPreferencesSection
                }
                .padding(14)
            }
            .scrollIndicators(.never)
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            HStack(spacing: 8) {
                if let appIcon = AppDelegate.resolvedAppIcon() {
                    Image(nsImage: appIcon)
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 22, height: 22)
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                }
                VStack(alignment: .leading, spacing: 0) {
                    Text("AgentStats")
                        .font(.caption.weight(.semibold))
                    if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
                        Text("v\(version)")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 3) {
                    Button("Quit AgentStats", role: .destructive) {
                        AppDelegate.quitExplicitly()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Text("Quitting pauses Guard blocking until relaunch.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .onAppear {
            launchAtLogin = preferences.isLaunchAtLoginEnabled
            model.refreshIntegrations()
            model.refreshSecurityState()
        }
        .alert("Enable Protect Mode?", isPresented: $showingProtectConfirm) {
            Button("Enable Protect", role: .destructive) {
                model.setGuardMode(.protect)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Protect mode blocks supported pre-execution tool requests that match enabled Block rules. Monitor and Warn modes never interfere with agent execution.")
        }
    }

    private var agentGuardSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("AGENT GUARD")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .tracking(0.6)
                Spacer()
                Button("Open Agent Guard") {
                    model.guardTab = .incidents
                    openWindow(id: "agent-guard")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.link)
                .font(.caption2)
            }

            HStack {
                Text("Guard mode")
                    .font(.caption)
                Spacer()
                Picker("Guard mode", selection: Binding(
                    get: { model.guardPolicy.mode },
                    set: { next in
                        if next == .protect && model.guardPolicy.mode != .protect {
                            showingProtectConfirm = true
                        } else {
                            model.setGuardMode(next)
                        }
                    }
                )) {
                    ForEach(GuardMode.allCases, id: \.self) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .labelsHidden()
                .frame(width: 110)
            }

            Toggle("Pause security monitoring", isOn: Binding(
                get: { model.guardPolicy.isMonitoringPaused },
                set: { model.setMonitoringPaused($0) }
            ))
            .font(.caption)

            Toggle("Mute alert notifications", isOn: Binding(
                get: { model.guardPolicy.areNotificationsMuted },
                set: { model.setNotificationsMuted($0) }
            ))
            .font(.caption)
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.035))
        )
    }

    private var monitoringHealthSection: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text("MONITORING HEALTH")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .tracking(0.6)

            ForEach(model.healthSummaries) { summary in
                HStack(spacing: 8) {
                    healthIcon(summary.badge)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(summary.agent.displayName)
                            .font(.caption.weight(.semibold))
                        Text(healthSubtitle(summary))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(summary.badge == .disconnected ? 1 : nil)
                    }
                    Spacer()
                    Text(summary.badge == .disconnected ? "Repair" : summary.badge.rawValue)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(healthColor(summary.badge))
                        .help(summary.hookStatus.displayText)
                }
                .padding(.vertical, 2)
            }

            Divider().opacity(0.5)

            HStack {
                Text("Collector status")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(model.snapshot.parseErrorsCount == 0 && model.snapshot.droppedEventsCount == 0 ? "Healthy" : "Degraded")
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(model.snapshot.parseErrorsCount == 0 && model.snapshot.droppedEventsCount == 0 ? Color.green : Color.orange)
            }
            HStack {
                Text("Dropped events")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(model.snapshot.droppedEventsCount)")
                    .font(.caption2.monospacedDigit())
            }
            HStack {
                Text("Parse errors")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(model.snapshot.parseErrorsCount)")
                    .font(.caption2.monospacedDigit())
            }
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.035))
        )
    }

    private func healthSubtitle(_ summary: AgentHealthSummary) -> String {
        switch summary.hookStatus {
        case .needsRepair(let reason):
            return reason
        case .installed:
            if let lastHook = summary.lastHookEventAt {
                return "Last hook \(FormatHelpers.relativeTime(from: lastHook, to: model.nowTick))"
            }
            return "Waiting for a session hook"
        case .notInstalled:
            if summary.agent == .codex && (summary.isProcessRunning || summary.lastEventSource == .sessionLog) {
                return "Hooks off · Session logs and macOS"
            }
            if summary.isProcessRunning {
                return "Hooks off · macOS observation"
            }
            return "Hooks off"
        }
    }

    private func healthColor(_ badge: IntegrationHealthBadge) -> Color {
        switch badge {
        case .hooksConnected: return .green
        case .partialCoverage, .ready, .hooksInstalled, .disconnected: return .secondary
        }
    }

    @ViewBuilder
    private func healthIcon(_ badge: IntegrationHealthBadge) -> some View {
        switch badge {
        case .hooksConnected:
            Image(systemName: "checkmark.circle")
                .font(.caption)
                .foregroundStyle(.green)
        case .partialCoverage, .ready, .hooksInstalled:
            Circle()
                .fill(Color.secondary.opacity(0.5))
                .frame(width: 9, height: 9)
                .padding(.horizontal, 2)
        case .disconnected:
            Image(systemName: "exclamationmark.circle")
                .font(.system(size: 9))
                .foregroundStyle(.orange)
        }
    }

    private var integrationsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("AGENT HOOK INTEGRATIONS")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .tracking(0.6)
                Spacer()
                if !preferences.suspendedHookAgents.isEmpty || model.integrations.contains(where: { $0.hookStatus != .notInstalled }) {
                    Button("Remove All") {
                        model.disableAllIntegrations()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                    .foregroundStyle(.red)
                }
            }

            if let error = model.hookErrorMessage ?? model.lastErrorMessage {
                Text(error)
                    .font(.caption2)
                    .foregroundStyle(.red)
            }

            ForEach(model.integrations) { integration in
                HStack(alignment: .center, spacing: 8) {
                    AgentBadgeIcon(agent: integration.agent)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(integration.agent.displayName)
                                .font(.caption.weight(.semibold))
                            statusPill(integration.hookStatus)
                        }
                        Text(SecretRedactor.shortenPath(integration.configPath))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        if let coverage = HarnessDecisionEncoder.coverageMatrix.first(where: { $0.agent == integration.agent }) {
                            Text(integration.hookStatus == .notInstalled
                                ? (coverage.hasSessionLogFallback ? "Session logs and macOS observation" : "macOS observation remains active")
                                : coverage.coverageSummary)
                                .font(.system(size: 9))
                                .foregroundStyle(.secondary.opacity(0.85))
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                    }

                    Spacer()

                    switch integration.hookStatus {
                    case .installed:
                        Button("Disable Hooks") {
                            model.toggleIntegration(integration.agent, enable: false)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help(integration.agent == .codex
                            ? "Stops hooks and hook-based blocking. Codex session logs and macOS observation continue."
                            : "Stops hooks and hook-based blocking. macOS observation continues.")
                    case .notInstalled:
                        Button("Enable Hooks") {
                            model.toggleIntegration(integration.agent, enable: true)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    case .needsRepair:
                        HStack(spacing: 4) {
                            Button("Remove") {
                                model.toggleIntegration(integration.agent, enable: false)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            Button("Repair") {
                                model.toggleIntegration(integration.agent, enable: true)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
                .padding(8)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color.primary.opacity(0.035))
                )
            }
        }
    }

    private var generalSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("GENERAL")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .tracking(0.6)

            Toggle("Launch AgentStats at login", isOn: Binding(
                get: { launchAtLogin },
                set: { next in
                    do {
                        try preferences.setLaunchAtLogin(next)
                        launchAtLogin = next
                    } catch {
                        model.lastErrorMessage = error.localizedDescription
                    }
                }
            ))
            .font(.caption)

            HStack {
                Button("Reset Live Activity") {
                    model.clearToday()
                }
                .controlSize(.small)
                .help("Resets the live activity buffer until relaunch. Saved history stays in Activity Log.")
                Spacer()
            }
        }
    }

    private var activityPreferencesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("ACTIVITY PREFERENCES")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .tracking(0.6)
                Spacer()
                Button(copiedPrefs ? "Copied" : "Copy preferences") {
                    model.copyToPasteboard(preferences.exportPreferencesText())
                    copiedPrefs = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copiedPrefs = false
                    }
                }
                .buttonStyle(.link)
                .font(.caption2)
            }

            HStack {
                Text("Recent activity limit")
                    .font(.caption)
                Spacer()
                Picker("Limit", selection: $preferences.recentLimit) {
                    ForEach(ActivityLimit.allCases) { limit in
                        Text("\(limit.rawValue)").tag(limit)
                    }
                }
                .labelsHidden()
                .frame(width: 90)
            }

            HStack {
                Text("Default sorting")
                    .font(.caption)
                Spacer()
                Picker("Sort", selection: $preferences.sortOrder) {
                    ForEach(ActivitySortOrder.allCases) { sort in
                        Text(sort.label).tag(sort)
                    }
                }
                .labelsHidden()
                .frame(width: 150)
            }

            HStack {
                Text("Group activities by")
                    .font(.caption)
                Spacer()
                Picker("Group", selection: $preferences.groupBy) {
                    ForEach(ActivityGroupBy.allCases) { group in
                        Text(group.label).tag(group)
                    }
                }
                .labelsHidden()
                .frame(width: 150)
            }

            Text("Visible information")
                .font(.caption.weight(.medium))
                .padding(.top, 4)

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), alignment: .leading),
                    GridItem(.flexible(), alignment: .leading)
                ],
                spacing: 6
            ) {
                ForEach(VisibleEventField.allCases) { field in
                    Toggle(field.rawValue, isOn: Binding(
                        get: { preferences.isVisible(field) },
                        set: { _ in preferences.toggleField(field) }
                    ))
                    .toggleStyle(.checkbox)
                    .font(.caption2)
                }
            }
        }
    }

    private func statusPill(_ status: IntegrationInstallStatus) -> some View {
        let color: Color
        switch status {
        case .installed: color = .green
        case .notInstalled: color = .secondary
        case .needsRepair: color = .secondary
        }
        let label: String
        if case .needsRepair = status {
            label = "Repair needed"
        } else {
            label = status.displayText
        }
        return Text(label)
            .font(.system(size: 10, weight: .medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.14)))
            .help(status.displayText)
            .accessibilityLabel(status.displayText)
    }
}
