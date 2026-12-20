import SwiftUI
import AppKit
import AgentStatsCore

struct SettingsView: View {
    @ObservedObject var model: AgentStatsModel
    @ObservedObject var preferences: ActivityPreferences
    let onClose: () -> Void

    @Environment(\.openWindow) private var openWindow
    @State private var launchAtLogin: Bool = false
    @State private var refreshed = false
    @State private var showingProtectConfirm = false
    @State private var showVisibleDetails = false
    @State private var showDeveloperControls = false
    @State private var isOptionHeld = false
    @State private var flagsMonitor: Any?
    @State private var setupPollTimer: Timer?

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
                if showDeveloperControls {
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
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(WindowDragRegion())

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    integrationsAndHealthSection
                    Divider()
                    agentGuardSection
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
                Button {
                    AppDelegate.showAboutPanel(appearance: preferences.appearance)
                } label: {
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
                            Text(FormatHelpers.displayVersion)
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("About AgentStats")
                .accessibilityLabel("About AgentStats")
                Spacer()
                VStack(alignment: .trailing, spacing: 3) {
                    Button("Quit AgentStats", role: .destructive) {
                        AppDelegate.quitExplicitly()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    Text(quitCaption)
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
            model.extensionController.refreshStatus()
            startSetupMonitoring()
            installModifierMonitor()
        }
        .onDisappear {
            stopSetupMonitoring()
            removeModifierMonitor()
        }
        .alert("Enable Protect Mode?", isPresented: $showingProtectConfirm) {
            Button("Enable Protect", role: .destructive) {
                model.setGuardMode(.protect)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Protect blocks supported pre-execution requests. If Endpoint Security is enabled, macOS can also enforce core file and process protection while AgentStats is closed.")
        }
    }

    private func startSetupMonitoring() {
        stopSetupMonitoring()
        setupPollTimer = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { _ in
            Task { @MainActor in
                let statuses = [model.extensionController.endpointSecurityStatus, model.extensionController.networkFilterStatus]
                if showDeveloperControls || statuses.contains(.checking) || statuses.contains(.awaitingApproval) || statuses.contains(.accessRequired) {
                    model.extensionController.refreshStatus()
                    model.refreshIntegrations()
                }
            }
        }
    }

    private func stopSetupMonitoring() {
        setupPollTimer?.invalidate()
        setupPollTimer = nil
    }

    private func installModifierMonitor() {
        removeModifierMonitor()
        isOptionHeld = NSEvent.modifierFlags.contains(.option)
        flagsMonitor = NSEvent.addLocalMonitorForEvents(matching: .flagsChanged) { event in
            isOptionHeld = event.modifierFlags.contains(.option)
            return event
        }
    }

    private func removeModifierMonitor() {
        if let flagsMonitor {
            NSEvent.removeMonitor(flagsMonitor)
            self.flagsMonitor = nil
        }
    }

    private var integrationsAndHealthSection: some View {
        let collectorHealthy = model.snapshot.parseErrorsCount == 0 && model.snapshot.droppedEventsCount == 0
        let healthMap = Dictionary(uniqueKeysWithValues: model.healthSummaries.map { ($0.agent, $0) })
        let hasInstalledHooks = model.integrations.contains { $0.hookStatus != .notInstalled }
        let hasUnconfiguredDetected = model.integrations.contains { $0.isInstalledOnSystem && $0.hookStatus == .notInstalled }

        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("AGENT INTEGRATIONS")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .tracking(0.6)
                Spacer()
                if hasUnconfiguredDetected {
                    Button("Enable All") {
                        model.enableAllDetectedIntegrations()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                } else if !preferences.suspendedHookAgents.isEmpty || hasInstalledHooks {
                    Button("Disable All") {
                        model.disableAllIntegrations()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
            }

            ForEach(Array(Set([model.hookErrorMessage, model.lastErrorMessage].compactMap { $0 })).sorted(), id: \.self) { error in
                Text(error)
                    .font(.caption2)
                    .foregroundStyle(.red)
            }

            ForEach(model.integrations) { integration in
                let summary = healthMap[integration.agent]

                HStack(alignment: .center, spacing: 8) {
                    AgentBadgeIcon(agent: integration.agent)

                    VStack(alignment: .leading, spacing: 2) {
                        Text(integration.agent.displayName)
                            .font(.caption.weight(.semibold))

                        HStack(spacing: 4) {
                            Circle()
                                .fill(connectivityColor(integration.hookStatus, agent: integration.agent, summary: summary))
                                .frame(width: 5, height: 5)
                            Text(connectivityText(integration.hookStatus, agent: integration.agent, summary: summary))
                                .lineLimit(1)
                        }
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    }

                    Spacer()

                    if case .needsRepair = integration.hookStatus {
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
                    } else {
                        Toggle(integration.agent.displayName, isOn: Binding(
                            get: { integration.hookStatus.isInstalled },
                            set: { enable in
                                model.toggleIntegration(integration.agent, enable: enable)
                            }
                        ))
                        .toggleStyle(.switch)
                        .controlSize(.mini)
                        .labelsHidden()
                        .help(integrationHelpText(integration))
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(Color.primary.opacity(0.035))
                )
                .help(SecretRedactor.shortenPath(integration.configPath))
            }

            if !collectorHealthy {
                HStack(spacing: 6) {
                    Circle()
                        .fill(Color.orange)
                        .frame(width: 5, height: 5)
                    Text("Collector degraded: \(model.snapshot.droppedEventsCount) dropped · \(model.snapshot.parseErrorsCount) parse errors")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
                .padding(.horizontal, 4)
            }
        }
    }

    private func integrationHelpText(_ integration: DiscoveredIntegration) -> String {
        return "Manages hooks in \(SecretRedactor.shortenPath(integration.configPath)) and app-level monitoring for this agent. Enabled macOS protection can still enforce system rules."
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
                    model.guardTab = model.unresolvedAlertCount > 0 ? .incidents : .sessions
                    openWindow(id: "agent-guard")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.link)
                .font(.caption2)
            }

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
            .pickerStyle(.segmented)
            .labelsHidden()

            Text(model.guardPolicy.mode.summary)
                .font(.caption2)
                .foregroundStyle(.secondary)

            if model.guardPolicy.mode == .protect && model.guardPolicy.isProtectionPaused {
                HStack(spacing: 6) {
                    Image(systemName: "pause.circle.fill")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                    Text("Protect rule blocking is paused.")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                    Spacer()
                    Button("Resume") {
                        model.setProtectionPaused(false)
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
            }

            if model.guardPolicy.hasSessionRestrictions {
                Text("Session restrictions are configured independently of Guard mode.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            if let warningText = protectCoverageWarningText {
                Text(warningText)
                    .font(.system(size: 10))
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider().opacity(0.4)
            osExtensionsSection(extensions: model.extensionController)
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(Color.primary.opacity(0.035))
        )
    }

    @ViewBuilder
    private func osExtensionsSection(extensions: SystemExtensionController) -> some View {
        OSExtensionsStatusRow(
            controller: extensions,
            unackedDrops: model.unacknowledgedOSDropCounts,
            onDismissDrops: { model.acknowledgeOSDropWarnings() },
            showDeveloperControls: $showDeveloperControls,
            isOptionHeld: isOptionHeld
        )
    }

    private var protectCoverageWarningText: String? {
        guard model.guardPolicy.globalProtectionActive, !model.coverageTruth.osEnforcementAvailable else {
            return nil
        }
        if model.extensionController.isEndpointSecurityActive && model.extensionController.esSnapshot?.authorizationActive == true {
            let scope = model.extensionController.esSnapshot?.processAuthorizationActive == true ? "core file and process protection" : "core file protection"
            if model.networkDestinationBlockingActive { return "macOS \(scope) and destination blocking are active." }
            return model.configuredBlockingAgents.isEmpty ? "macOS \(scope) is active. Enable hooks for supported tool blocking." : "macOS \(scope) and supported hook blocking are active."
        }
        if model.networkDestinationBlockingActive { return "macOS destination blocking is active. Enable hooks for supported tool blocking." }
        if model.configuredBlockingAgents.isEmpty {
            return "No blocking hooks are active. Enable hooks above to enforce rules before tool execution."
        }
        return nil
    }

    private var quitCaption: String {
        let extensions = model.extensionController
        if (extensions.isEndpointSecurityActive && extensions.esSnapshot?.authorizationActive == true) ||
            (extensions.isNetworkFilterActive && extensions.neSnapshot?.destinationBlockingActive == true) {
            return "Quitting stops app monitoring and hooks. macOS blocking continues."
        }
        if extensions.isEndpointSecurityActive || extensions.isNetworkFilterActive {
            return "Quitting stops app monitoring and hooks. macOS observation continues."
        }
        if extensions.endpointSecurityStatus == .off && extensions.networkFilterStatus == .off {
            return "Quitting stops monitoring and hook blocking until relaunch."
        }
        return "Quitting stops app monitoring and hooks. Enabled extensions may continue."
    }

    private var generalSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("GENERAL")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .tracking(0.6)

            HStack {
                Text("Appearance")
                    .font(.caption)
                Spacer()
                Picker("Appearance", selection: $preferences.appearance) {
                    ForEach(AppAppearance.allCases) { option in
                        Text(option.label).tag(option)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 175)
            }

            HStack {
                Text("History retention")
                    .font(.caption)
                Spacer()
                Picker("History retention", selection: $preferences.detailedRetentionDays) {
                    Text("30 days").tag(30)
                    Text("60 days").tag(60)
                }
                .labelsHidden()
                .frame(width: 105)
            }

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
        }
    }

    private var activityPreferencesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("ACTIVITY PREFERENCES")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
                .tracking(0.6)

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

            DisclosureGroup("Visible details", isExpanded: $showVisibleDetails) {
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
                .padding(.top, 4)
            }
            .font(.caption.weight(.medium))
        }
    }

    private func connectivityColor(_ status: IntegrationInstallStatus, agent: AgentKind, summary: AgentHealthSummary?) -> Color {
        switch status {
        case .installed:
            if summary?.lastHookEventAt != nil { return .green }
            if agent == .codex && (model.codexHookReadiness == .needsTrustApproval || model.codexHookReadiness == .featureDisabledInCodex) {
                return .orange
            }
            return .blue
        case .notInstalled:
            return .secondary
        case .needsRepair:
            return .orange
        }
    }

    private func connectivityText(_ status: IntegrationInstallStatus, agent: AgentKind, summary: AgentHealthSummary?) -> String {
        let passiveSources = [
            summary?.sessionLogAvailable == true ? "Logs" : nil,
            model.extensionController.isEndpointSecurityActive ? "ES" : nil,
            model.extensionController.isNetworkFilterActive ? "Network" : nil
        ].compactMap { $0 }
        let suffix = passiveSources.isEmpty ? "" : " · " + passiveSources.joined(separator: " · ")

        switch status {
        case .installed:
            if let lastHook = summary?.lastHookEventAt {
                return "Active (\(FormatHelpers.relativeTime(from: lastHook, to: model.nowTick)))\(suffix)"
            }
            if agent == .codex {
                switch model.codexHookReadiness {
                case .featureDisabledInCodex:
                    return "Enable hooks in Codex settings\(suffix)"
                case .needsTrustApproval:
                    return "Approve hooks inside Codex\(suffix)"
                case .ready:
                    return "Ready\(suffix)"
                case .unavailable:
                    return "Hook readiness unavailable\(suffix)"
                }
            }
            return "Ready\(suffix)"
        case .notInstalled:
            return passiveSources.isEmpty ? "Hooks off" : "Hooks off" + suffix
        case .needsRepair(let reason):
            return reason + suffix
        }
    }
}

private struct OSExtensionsStatusRow: View {
    @ObservedObject var controller: SystemExtensionController
    let unackedDrops: (seqDrops: UInt64, deltaDrops: UInt64)
    let onDismissDrops: () -> Void
    @Binding var showDeveloperControls: Bool
    let isOptionHeld: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 5) {
                Text("macOS Observation")
                    .font(.caption.weight(.semibold))
                    .contentShape(Rectangle())
                    .onTapGesture {
                        if NSEvent.modifierFlags.contains(.option) { showDeveloperControls.toggle() }
                    }
                    .help("Option-click for developer diagnostics")
                Text("Optional")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                if isOptionHeld || showDeveloperControls {
                    Button(showDeveloperControls ? "Hide Dev" : "Dev") {
                        showDeveloperControls.toggle()
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
            }

            observationRow(name: "Endpoint Security", status: controller.endpointSecurityStatus,
                           phase: controller.esActivationPhase,
                           unavailableDetail: controller.esActivationPhase == .failed ? controller.esActivationNote : controller.esXPCError ?? controller.esSnapshot?.statusDetail,
                           description: "Observe agent file and process activity.", isEndpointSecurity: true)
            observationRow(name: "Network Filter", status: controller.networkFilterStatus,
                           phase: controller.neActivationPhase,
                           unavailableDetail: controller.neActivationPhase == .failed ? controller.neActivationNote : controller.neXPCError ?? controller.neSnapshot?.statusDetail ?? controller.neManagerStatusDetail,
                           description: "Observe agent network destinations and transfer sizes. Managed in Network settings.", isEndpointSecurity: false)

            if !controller.isRunningFromApplications {
                Text("Move AgentStats to Applications to enable macOS observation.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if controller.pendingExtensionCleanupCount > 0 {
                Text("Extension registrations await cleanup on restart (\(controller.pendingExtensionCleanupCount)).")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if unackedDrops.seqDrops > 0 || unackedDrops.deltaDrops > 0 {
                HStack(spacing: 6) {
                    Text("Event drops detected · ES seq \(unackedDrops.seqDrops) · ring buffer \(unackedDrops.deltaDrops)")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                    Spacer(minLength: 4)
                    Button("Dismiss", action: onDismissDrops)
                        .buttonStyle(.link)
                        .font(.caption2)
                }
            }
            if showDeveloperControls {
                Divider().opacity(0.3)
                developerDiagnosticsView
            }
        }
    }

    private func observationRow(name: String, status: OSObservationStatus, phase: SystemExtensionActivationPhase,
                                unavailableDetail: String?, description: String, isEndpointSecurity: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(name)
                    .font(.caption.weight(.medium))
                Spacer(minLength: 4)
                Circle()
                    .fill(statusColor(status))
                    .frame(width: 6, height: 6)
                Text(status.rawValue)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(statusColor(status))
                if controller.isRunningFromApplications {
                    observationAction(status: status, phase: phase, isEndpointSecurity: isEndpointSecurity)
                }
            }
            Text(description)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if status == .accessRequired {
                Text("Allow access for AgentStats Endpoint Security. macOS may require Full Disk Access, which grants broad access to your data.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else if status == .restartRequired {
                Text("Restart your Mac to finish updating this extension, then enable it again if needed.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else if status == .unavailable, let unavailableDetail {
                Text(unavailableDetail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func statusColor(_ status: OSObservationStatus) -> Color {
        switch status {
        case .active: return .green
        case .awaitingApproval, .accessRequired, .restartRequired, .unavailable: return .orange
        case .off, .checking: return .secondary
        }
    }

    @ViewBuilder
    private func observationAction(status: OSObservationStatus, phase: SystemExtensionActivationPhase, isEndpointSecurity: Bool) -> some View {
        switch status {
        case .active:
            if isEndpointSecurity {
                Menu("Manage") {
                    Button("Extensions") { controller.openExtensionsSettings() }
                    Button("Privacy & Security") { controller.openFullDiskAccessSettings() }
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .font(.caption2)
            } else {
                Menu("Manage") {
                    Button("Network Filter Settings") { controller.openNetworkSettings() }
                    Button("Extension Approval") { controller.openExtensionsSettings() }
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .font(.caption2)
            }
        case .off:
            Button(phase == .notInstalled || phase == .enabled ? "Enable" : "Manage") {
                if isEndpointSecurity { controller.activateEndpointSecurityExtension() }
                else { controller.activateNetworkFilterExtension() }
            }
            .buttonStyle(.link)
            .font(.caption2)
        case .awaitingApproval:
            Button("Open Settings") { controller.openExtensionsSettings() }
                .buttonStyle(.link)
                .font(.caption2)
        case .accessRequired:
            Button("Allow Access") { controller.openFullDiskAccessSettings() }
                .buttonStyle(.link)
                .font(.caption2)
        case .unavailable:
            Button("Refresh") { controller.refreshStatus() }
            .buttonStyle(.link)
            .font(.caption2)
        case .checking, .restartRequired:
            EmptyView()
        }
    }

    @ViewBuilder
    private var developerDiagnosticsView: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("Developer Diagnostics")
                .font(.system(size: 9.5, weight: .semibold))
                .foregroundStyle(.secondary)

            HStack(alignment: .top, spacing: 6) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("ES · \(controller.esActivationPhase.rawValue)")
                        .font(.system(size: 9.5, weight: .medium))
                    Text(esDevDetail)
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if controller.esSnapshot != nil {
                    Button("Recheck") {
                        controller.recheckEndpointSecurityClient()
                    }
                    .controlSize(.mini)
                }
            }

            HStack(alignment: .top, spacing: 6) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("NE · \(controller.neActivationPhase.rawValue) · Filter \(controller.neManagerStateKnown ? (controller.neManagerEnabled ? "on" : "off") : "unknown")")
                        .font(.system(size: 9.5, weight: .medium))
                    Text(neDevDetail)
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
        }
    }

    private var esDevDetail: String {
        if let snap = controller.esSnapshot {
            let deltaDrops = controller.esDroppedDeltaCount
            let dropSuffix = deltaDrops > 0 ? ", delta \(deltaDrops)" : ""
            return "\(snap.statusDetail) · \(snap.totalEventsReceived) events (seq \(snap.sequenceDropCount)\(dropSuffix)) · \(snap.securityEventsObserved) sec · PID \(snap.extensionPID)"
        }
        return controller.esXPCError ?? controller.esActivationNote ?? "Not activated."
    }

    private var neDevDetail: String {
        if let snap = controller.neSnapshot {
            let deltaDrops = controller.neDroppedDeltaCount
            let dropSuffix = deltaDrops > 0 ? " · drops \(deltaDrops)" : ""
            return "\(snap.statusDetail) · \(snap.totalFlowsObserved) flows (host \(snap.flowsWithHostname)/no-host \(snap.flowsWithoutHostname)\(dropSuffix)) · PID \(snap.extensionPID)"
        }
        if let manager = controller.neManagerStatusDetail, let xpc = controller.neXPCError, controller.neManagerEnabled {
            return "\(manager) · XPC: \(xpc)"
        }
        return controller.neManagerStatusDetail ?? controller.neXPCError ?? controller.neActivationNote ?? "Not activated."
    }
}
