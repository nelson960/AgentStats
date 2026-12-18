import SwiftUI
import AgentStatsCore

struct EventDetailView: View {
    let event: ToolEvent
    @ObservedObject var preferences: ActivityPreferences
    var compact = false

    private var operation: String { event.formattedCommand?.rawRedactedCommand ?? event.summary }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Divider().opacity(0.5)

            if preferences.isVisible(.operation) && !operation.isEmpty,
               !compact || event.formattedCommand != nil {
                Text(operation)
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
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

            if let verification = event.verificationState {
                let suffix = event.supportingObservationCount > 0 ? " (\(event.supportingObservationCount) OS)" : ""
                if !compact || verification != .reportedOnly {
                    detailRow(
                        label: "Verification",
                        value: verification.displayName + suffix
                    )
                }
            } else if !compact {
                detailRow(label: "Verification", value: OperationVerificationState.reportedOnly.displayName)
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
}

struct ActivityOperationDetails: View {
    let item: ActivityHistoryItem

    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            InspectorField("Tool", item.toolName)
            InspectorField("Source", item.recordKind == .userControl ? "AgentStats action" : item.source.displayLabel(for: item.agent))
            if let verification = item.verificationState {
                let verifySuffix = item.supportingObservationCount > 0 ? " (\(item.supportingObservationCount) OS obs)" : ""
                InspectorField("Verification", verification.displayName + verifySuffix)
            }
            if item.agentConfidence != nil || item.sessionConfidence != nil {
                let agentLabel = item.agentConfidence?.displayName ?? "Standard"
                let sessionLabel = item.sessionConfidence?.displayName ?? "Reported"
                InspectorField("Attribution", "\(agentLabel) · \(sessionLabel)")
            }
            if let parentCall = item.parentToolCallID, !parentCall.isEmpty {
                InspectorField("Parent call", parentCall)
            }
            if let bytes = item.observedByteCount, bytes > 0 {
                InspectorField("Bytes", ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file))
            }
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
                    let boundaryTag = operation.isOutsideWorkspace ? " [Outside workspace]" : ""
                    InspectorField(operation.operation.displayVerb, operation.path + boundaryTag)
                }
            }

            let extraResources = item.resources.filter { $0.resourceKind != .file || item.fileOperations.isEmpty }
            if !extraResources.isEmpty {
                Text("Affected Resources").font(.subheadline.weight(.semibold))
                ForEach(extraResources) { res in
                    let tags = [
                        res.isOutsideWorkspace ? "Outside workspace" : nil,
                        res.destinationClass?.displayName
                    ].compactMap { $0 }.joined(separator: " · ")
                    let label = tags.isEmpty ? res.resourceKey : "\(res.resourceKey) (\(tags))"
                    InspectorField(res.resourceKind.displayName, label)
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
