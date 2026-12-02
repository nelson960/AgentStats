import SwiftUI
import AppKit
import AgentStatsCore

struct SettingsView: View {
    @ObservedObject var model: AgentStatsModel
    @ObservedObject var preferences: ActivityPreferences
    let onClose: () -> Void

    @State private var launchAtLogin: Bool = false
    @State private var copiedPrefs = false
    @State private var refreshed = false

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
                    integrationsSection
                    Divider()
                    generalSection
                    Divider()
                    activityPreferencesSection
                }
                .padding(14)
                .background(HideScrollbarsHelper())
            }
            .scrollIndicators(.hidden)
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            HStack {
                Spacer()
                Button("Quit AgentStats", role: .destructive) {
                    NSApplication.shared.terminate(nil)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                Spacer()
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .onAppear {
            launchAtLogin = preferences.isLaunchAtLoginEnabled
            model.refreshIntegrations()
        }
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
                    }
                    Spacer()
                    Text(summary.badge.rawValue)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(healthColor(summary.badge))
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
        if let lastEvent = summary.lastEventAt {
            return "Last event \(FormatHelpers.relativeTime(from: lastEvent, to: model.nowTick))"
        }
        if summary.isProcessRunning && summary.badge == .partialCoverage {
            return summary.agent == .codex
                ? "Process detected · Session log monitoring"
                : "Process detected · Hooks not installed"
        }
        return "Waiting for a new session"
    }

    private func healthColor(_ badge: IntegrationHealthBadge) -> Color {
        switch badge {
        case .hooksConnected: return .green
        case .partialCoverage: return .orange
        case .ready: return .secondary
        case .disconnected: return .red
        }
    }

    @ViewBuilder
    private func healthIcon(_ badge: IntegrationHealthBadge) -> some View {
        switch badge {
        case .hooksConnected:
            Image(systemName: "checkmark.circle")
                .font(.caption)
                .foregroundStyle(.green)
        case .partialCoverage:
            Image(systemName: "exclamationmark.circle")
                .font(.caption)
                .foregroundStyle(.orange)
        case .ready:
            Circle()
                .fill(Color.secondary.opacity(0.5))
                .frame(width: 9, height: 9)
                .padding(.horizontal, 2)
        case .disconnected:
            Image(systemName: "xmark.circle")
                .font(.caption)
                .foregroundStyle(.red)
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
                if model.integrations.contains(where: { $0.hookStatus != .notInstalled }) {
                    Button("Remove All") {
                        model.disableAllIntegrations()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                    .foregroundStyle(.red)
                }
            }

            if let error = model.lastErrorMessage {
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
                    }

                    Spacer()

                    switch integration.hookStatus {
                    case .installed:
                        Button("Disable") {
                            model.toggleIntegration(integration.agent, enable: false)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    case .notInstalled:
                        Button("Enable") {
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
                            .buttonStyle(.borderedProminent)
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

            Toggle("Show 60-second activity graph", isOn: $preferences.showActivityGraph)
                .font(.caption)

            Toggle("Show CPU & memory per agent", isOn: $preferences.showCPURAM)
                .font(.caption)

            HStack {
                Text("Popup height: \(Int(preferences.maxPopupHeight)) pt")
                    .font(.caption)
                Spacer()
                Slider(value: $preferences.maxPopupHeight, in: 460...1040, step: 20)
                    .frame(width: 140)
            }

            HStack {
                Button("Clear Today's Buffer", role: .destructive) {
                    model.clearToday()
                }
                .controlSize(.small)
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
        case .needsRepair: color = .orange
        }
        return Text(status.displayText)
            .font(.system(size: 10, weight: .medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}
