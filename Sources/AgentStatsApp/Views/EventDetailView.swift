import SwiftUI
import AgentStatsCore

struct EventDetailView: View {
    let event: ToolEvent
    @ObservedObject var preferences: ActivityPreferences
    let onCopy: (String) -> Void
    var compact = false

    @State private var copied = false

    private var operation: String { event.formattedCommand?.rawRedactedCommand ?? event.summary }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider().opacity(0.5)

            if preferences.isVisible(.operation) && !operation.isEmpty,
               !compact || event.formattedCommand != nil {
                HStack(alignment: .top, spacing: 6) {
                    Text(operation)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    Button {
                        onCopy(copyPayload)
                        copied = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                            copied = false
                        }
                    } label: {
                        Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                            .font(.caption2)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
                }
            }

            if let args = event.argumentsSummary, !args.isEmpty, args != operation && args != event.summary,
               !compact || event.fileOperations?.isEmpty != false {
                detailRow(label: "Details", value: args)
            }

            if !compact && preferences.isVisible(.agentName) {
                detailRow(label: "Agent", value: event.agentName)
            }

            if !compact && preferences.isVisible(.toolName) {
                detailRow(label: "Tool", value: "\(event.toolName) (\(event.category.displayName))")
            }

            if !compact && preferences.isVisible(.status) {
                detailRow(label: "Status", value: event.securityBlocked ? "Blocked" : event.status.displayName)
            }

            if preferences.isVisible(.workingDirectory), let cwd = event.shortenedWorkingDirectory {
                detailRow(label: "Directory", value: cwd)
            }

            if !compact && preferences.isVisible(.duration), let duration = event.duration {
                detailRow(label: "Duration", value: FormatHelpers.durationPrecise(duration))
            }

            if preferences.isVisible(.exitCode), let exitCode = event.exitCode {
                detailRow(label: "Exit code", value: "\(exitCode)")
            }

            if preferences.isVisible(.errorMessage), let error = event.errorMessage, !error.isEmpty {
                detailRow(label: "Error", value: error, valueColor: .red)
            }

            if preferences.isVisible(.processID), let pid = event.processID {
                detailRow(label: "PID", value: "\(pid)")
            }

            if preferences.isVisible(.eventSource) {
                detailRow(label: "Source", value: event.provenanceDescription)
            }

            if !compact && preferences.isVisible(.sessionID) {
                detailRow(label: "Session", value: event.sessionID)
            }

            detailRow(label: "Timestamp", value: FormatHelpers.timestamp(event.timestamp))
        }
        .padding(.top, 4)
    }

    private func detailRow(label: String, value: String, valueColor: Color = .primary) -> some View {
        InspectorField(label, value, compact: true, valueColor: valueColor)
    }

    private var copyPayload: String {
        var lines: [String] = []
        lines.append("\(event.displayTitle): \(operation)")
        lines.append("Agent: \(event.agentName) · Tool: \(event.toolName)")
        if let cwd = event.shortenedWorkingDirectory {
            lines.append("Directory: \(cwd)")
        }
        if let duration = event.duration {
            lines.append("Duration: \(FormatHelpers.durationPrecise(duration))")
        }
        if let exitCode = event.exitCode {
            lines.append("Exit code: \(exitCode)")
        }
        if let err = event.errorMessage {
            lines.append("Error: \(err)")
        }
        return lines.joined(separator: "\n")
    }
}

struct ActivityOperationDetails: View {
    let item: ActivityHistoryItem

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            InspectorField("Tool", item.toolName)
            InspectorField("Source", item.recordKind == .userControl ? "AgentStats action" : item.source.displayLabel)
            if let model = item.model {
                InspectorField("Model", model.name)
                if let provider = model.provider { InspectorField("Provider", provider) }
                if let effort = model.effort { InspectorField("Reasoning effort", effort) }
            }
            if let duration = item.duration {
                InspectorField("Duration", FormatHelpers.durationPrecise(duration))
            }
            if let executable = item.executable { InspectorField("Executable", executable) }
            if let domain = item.domain { InspectorField("Domain", domain) }
            if let endpoint = item.endpoint {
                InspectorField("Endpoint", "\(endpoint) (\(item.destinationClass?.displayName ?? "Unknown"))")
            }
            if let error = item.errorMessage, !error.isEmpty { InspectorField("Error", error) }

            if !item.fileOperations.isEmpty {
                Text("Affected Files").font(.subheadline.weight(.semibold))
                ForEach(item.fileOperations) { operation in
                    InspectorField(operation.operation.displayVerb, operation.path)
                }
            }

            if let details = item.argumentsSummary, !details.isEmpty {
                Text("Sanitized Request").font(.subheadline.weight(.semibold))
                InspectorCode(value: details)
            } else if !item.summary.isEmpty, item.summary != item.title {
                InspectorCode(value: item.summary)
            }
        }
    }
}
