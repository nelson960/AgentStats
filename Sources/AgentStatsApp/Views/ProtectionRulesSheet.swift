import SwiftUI
import AppKit
import AgentStatsCore

struct ProtectionRulesSheet: View {
    @ObservedObject var model: AgentStatsModel
    @Binding var selectedRuleID: String?
    @Environment(\.dismiss) private var dismiss
    @State private var section: Section = .rules
    @State private var ruleSearch = ""
    @State private var newWorkspacePath = ""
    @State private var newDestinationHost = ""
    @State private var newDestinationPort = ""
    @State private var newDestinationNote = ""

    private enum Section: String, CaseIterable {
        case rules = "Rules"
        case workspaces = "Workspaces"
        case destinations = "Destinations"
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "shield")
                    .font(.title2)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Protection Rules").font(.headline)
                    Text("\(model.guardPolicy.mode.displayName) mode · Policy v\(model.guardPolicy.policyVersion)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Picker("Configuration section", selection: $section) {
                    ForEach(Section.allCases, id: \.self) { section in
                        Text(section.rawValue).tag(section)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 290)
            }
            .padding(16)

            Divider()
            switch section {
            case .rules:
                rulesView
            case .workspaces:
                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        workspacesView
                        Divider()
                        exceptionsView
                    }
                    .padding(16)
                }
            case .destinations:
                ScrollView {
                    destinationsView.padding(16)
                }
            }

            Divider()
            HStack {
                if let error = model.lastErrorMessage {
                    Text(error).font(.caption).foregroundStyle(.red)
                } else {
                    Text("Changes take effect as you edit.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .frame(minWidth: 670, idealWidth: 735, minHeight: 420, idealHeight: 480)
        .onChange(of: matchingRules.map(\.id), initial: true) { _, ids in
            if selectedRuleID.map(ids.contains) != true { selectedRuleID = ids.first }
        }
    }

    private var matchingRules: [GuardRule] {
        model.guardPolicy.rules.filter {
            ruleSearch.isEmpty || $0.name.localizedCaseInsensitiveContains(ruleSearch)
                || $0.description.localizedCaseInsensitiveContains(ruleSearch)
        }
    }

    private var rulesView: some View {
        GuardSplitView(fraction: 0.40, minimumLeading: 230, minimumTrailing: 340) {
            VStack(spacing: 4) {
                GuardSearchField(prompt: "Find a rule…", text: $ruleSearch)
                    .padding(.horizontal, 10)
                    .padding(.top, 10)
                List(matchingRules, selection: $selectedRuleID) { rule in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(rule.name)
                            .font(.subheadline.weight(.medium))
                        Text(rule.isEnabled ? rule.action.displayName : "Disabled")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .tag(rule.id)
                }
                .listStyle(.inset)
                .overlay {
                    if matchingRules.isEmpty {
                        Text("No matching rules").foregroundStyle(.secondary)
                    }
                }
            }
        } trailing: {
            if let selectedRuleID, let rule = model.guardPolicy.rule(withID: selectedRuleID) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        Text("\(rule.category.displayName) · \(rule.severity.displayName)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(rule.name).font(.title2.weight(.semibold))
                        Text(rule.description).foregroundStyle(.secondary)

                        Divider()
                        Toggle(
                            "Enabled",
                            isOn: Binding(
                                get: { rule.isEnabled },
                                set: { model.setRuleEnabled(id: rule.id, enabled: $0) }
                            ))
                        .disabled(rule.needsMCPPatterns)
                        if rule.needsMCPPatterns {
                            Text("This rule requires at least one MCP pattern.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Picker(
                            "Action",
                            selection: Binding(
                                get: { rule.action },
                                set: { model.setRuleAction(id: rule.id, action: $0) }
                            )
                        ) {
                            ForEach(RuleAction.allCases.filter { !rule.isObservationOnly || $0 != .block }, id: \.self) { action in
                                Text(action.displayName).tag(action)
                            }
                        }
                        .fixedSize()

                        if rule.bypassesWorkspaceTrust {
                            Label("Applies inside trusted workspaces", systemImage: "lock.shield")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if rule.isObservationOnly {
                            Text("Reports outbound connections observed by macOS.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else if rule.action == .block {
                            Text("Blocking applies in Protect mode through supported pre-tool hooks.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                }
                .id(rule.id)
            } else {
                Text("Select a rule").foregroundStyle(.secondary)
            }
        }
    }

    private var destinationPortText: String {
        newDestinationPort.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var isDestinationPortValid: Bool {
        destinationPortText.isEmpty || Int(destinationPortText).map { (1...65535).contains($0) } == true
    }

    private var workspacesView: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Approved Workspaces")
                .font(.subheadline.weight(.semibold))
            Text(
                """
                Approved roots suppress outside-workspace warnings. \
                Credential, persistence, and AgentStats protection rules still apply.
                """
            )
            .font(.caption)
            .foregroundStyle(.secondary)

            HStack {
                TextField("/path/to/workspace", text: $newWorkspacePath)
                    .textFieldStyle(.roundedBorder)
                Button("Choose…") {
                    let panel = NSOpenPanel()
                    panel.canChooseDirectories = true
                    panel.canChooseFiles = false
                    panel.allowsMultipleSelection = false
                    if panel.runModal() == .OK, let url = panel.url {
                        newWorkspacePath = url.path
                    }
                }
                Button("Add") {
                    model.addApprovedWorkspace(path: newWorkspacePath)
                    newWorkspacePath = ""
                }
                .disabled(newWorkspacePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            ForEach(model.guardPolicy.approvedWorkspaces) { ws in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(ws.label).font(.caption.weight(.medium))
                        Text(ws.path).font(.caption2.monospaced()).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Remove", role: .destructive) {
                        model.removeApprovedWorkspace(id: ws.id)
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
            }
        }
    }

    private var destinationsView: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Trusted Network Destinations")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Toggle(
                    "Warn on unseen public endpoints",
                    isOn: Binding(
                        get: { model.guardPolicy.notifyOnNewPublicEndpoint },
                        set: { enabled in model.updateGuardPolicy { $0.notifyOnNewPublicEndpoint = enabled } }
                    )
                )
                .font(.caption)
            }

            HStack {
                TextField("IP address or host", text: $newDestinationHost)
                    .textFieldStyle(.roundedBorder)
                TextField("Port (optional)", text: $newDestinationPort)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 110)
                TextField("Note", text: $newDestinationNote)
                    .textFieldStyle(.roundedBorder)
                Button("Add") {
                    let port = Int(destinationPortText)
                    model.addTrustedDestination(destination: newDestinationHost, port: port, note: newDestinationNote)
                    newDestinationHost = ""
                    newDestinationPort = ""
                    newDestinationNote = ""
                }
                .disabled(newDestinationHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !isDestinationPortValid)
            }

            if !isDestinationPortValid {
                Text("Enter a port from 1 to 65535, or leave it blank to trust all ports.")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            ForEach(model.guardPolicy.trustedDestinations) { dest in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(dest.port.map { "\(dest.destination):\($0)" } ?? dest.destination)
                            .font(.caption.weight(.medium).monospaced())
                        if !dest.note.isEmpty {
                            Text(dest.note).font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button("Remove", role: .destructive) {
                        model.removeTrustedDestination(id: dest.id)
                    }
                    .buttonStyle(.link)
                    .font(.caption2)
                }
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
            }
        }
    }

    private var exceptionsView: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Active Temporary Exceptions")
                .font(.subheadline.weight(.semibold))
            if model.activeExceptions.isEmpty {
                Text("No active scoped exceptions.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.activeExceptions) { exc in
                    let scope = exc.oneTimeUse ? "One-time" : "Session"
                    let agent = exc.agent?.displayName ?? "Any agent"
                    let expiry = FormatHelpers.relativeTime(from: model.nowTick, to: exc.expiresAt)
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(exc.resourcePath)
                                .font(.caption.weight(.medium).monospaced())
                            Text("\(scope) · \(agent) · Expires \(expiry)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Revoke", role: .destructive) {
                            model.removeException(id: exc.exceptionID)
                        }
                        .buttonStyle(.link)
                        .font(.caption2)
                    }
                    .padding(6)
                    .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.04)))
                }
            }
        }
    }
}
