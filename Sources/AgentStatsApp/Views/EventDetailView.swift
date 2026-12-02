import SwiftUI
import AgentStatsCore

struct EventDetailView: View {
    let event: ToolEvent
    @ObservedObject var preferences: ActivityPreferences
    let onCopy: (String) -> Void

    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider().opacity(0.5)

            if preferences.isVisible(.operation) && !event.summary.isEmpty {
                HStack(alignment: .top, spacing: 6) {
                    Text(event.summary)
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

            if let args = event.argumentsSummary, !args.isEmpty, args != event.summary {
                detailRow(label: "Details", value: args)
            }

            if preferences.isVisible(.agentName) {
                detailRow(label: "Agent", value: event.agentName)
            }

            if preferences.isVisible(.toolName) {
                detailRow(label: "Tool", value: "\(event.toolName) (\(event.category.displayName))")
            }

            if preferences.isVisible(.status) {
                detailRow(label: "Status", value: event.status.displayName)
            }

            if preferences.isVisible(.workingDirectory), let cwd = event.shortenedWorkingDirectory {
                detailRow(label: "Directory", value: cwd)
            }

            if preferences.isVisible(.duration), let duration = event.duration {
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

            if preferences.isVisible(.sessionID) {
                detailRow(label: "Session", value: event.sessionID)
            }

            detailRow(label: "Timestamp", value: FormatHelpers.timestamp(event.timestamp))
        }
        .padding(.top, 4)
    }

    private func detailRow(label: String, value: String, valueColor: Color = .primary) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .frame(width: 66, alignment: .leading)
            Text(value)
                .font(.caption2)
                .foregroundStyle(valueColor)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var copyPayload: String {
        var lines: [String] = []
        lines.append("\(event.displayTitle): \(event.summary)")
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
