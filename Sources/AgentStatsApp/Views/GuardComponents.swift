import SwiftUI
import AppKit
import AgentStatsCore

struct GuardTabs: View {
    @ObservedObject var model: AgentStatsModel

    var body: some View {
        HStack(spacing: 16) {
            ForEach(GuardWindowTab.allCases, id: \.self) { tab in
                let isSelected = model.guardTab == tab
                Button {
                    model.guardTab = tab
                } label: {
                    HStack(spacing: 5) {
                        Text(tab.rawValue)
                        if tab == .incidents && model.unresolvedAlertCount > 0 {
                            Text(model.unresolvedAlertCount, format: .number)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.orange)
                                .accessibilityLabel("\(model.unresolvedAlertCount) unresolved")
                        }
                    }
                    .font(.subheadline.weight(isSelected ? .semibold : .regular))
                    .foregroundStyle(isSelected ? .primary : .secondary)
                    .frame(height: 37)
                    .overlay(alignment: .bottom) {
                        if isSelected {
                            Rectangle().fill(Color.accentColor).frame(height: 2)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .fixedSize()
    }
}

struct GuardSearchField: View {
    let prompt: String
    @Binding var text: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField(prompt, text: $text)
                .textFieldStyle(.plain)
            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Label("Clear search", systemImage: "xmark.circle.fill")
                        .labelStyle(.iconOnly)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
        }
        .font(.subheadline)
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 6))
        .frame(minWidth: 100, maxWidth: 250)
    }
}

struct GuardScopeControls: View {
    @Binding var agent: AgentKind?
    @Binding var timeRange: InspectorTimeRange
    var enabledAgents: [AgentKind] = [.claudeCode, .codex, .antigravity]

    var body: some View {
        Picker("Agent", selection: $agent) {
            Text("All agents").tag(AgentKind?.none)
            ForEach(enabledAgents) { agent in
                Text(agent.displayName).tag(Optional(agent))
            }
            if let agent, !enabledAgents.contains(agent) { Text(agent.displayName + " · OS blocks").tag(Optional(agent)) }
        }
        .onChange(of: enabledAgents) { _, next in
            if let current = agent, !next.contains(current) {
                agent = nil
            }
        }
        Picker("Time range", selection: $timeRange) {
            ForEach(InspectorTimeRange.allCases) { range in
                Text(range.rawValue).tag(range)
            }
        }
    }
}

struct GuardSplitView<Leading: View, Trailing: View>: NSViewControllerRepresentable {
    let fraction: CGFloat
    let minimumLeading: CGFloat
    let minimumTrailing: CGFloat
    @ViewBuilder let leading: () -> Leading
    @ViewBuilder let trailing: () -> Trailing

    func makeNSViewController(context: Context) -> GuardSplitController {
        let controller = GuardSplitController(fraction: fraction)
        let first = NSHostingController(rootView: leading())
        let second = NSHostingController(rootView: trailing())
        first.sizingOptions = []
        second.sizingOptions = []

        let leadingItem = NSSplitViewItem(viewController: first)
        leadingItem.minimumThickness = minimumLeading
        leadingItem.preferredThicknessFraction = fraction
        let trailingItem = NSSplitViewItem(viewController: second)
        trailingItem.minimumThickness = minimumTrailing
        controller.addSplitViewItem(leadingItem)
        controller.addSplitViewItem(trailingItem)
        return controller
    }

    func updateNSViewController(_ controller: GuardSplitController, context: Context) {
        (controller.splitViewItems[0].viewController as? NSHostingController<Leading>)?.rootView = leading()
        (controller.splitViewItems[1].viewController as? NSHostingController<Trailing>)?.rootView = trailing()
    }
}

final class GuardSplitController: NSSplitViewController {
    private let fraction: CGFloat
    private var needsInitialPosition = true

    init(fraction: CGFloat) {
        self.fraction = fraction
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func viewDidLayout() {
        super.viewDidLayout()
        guard needsInitialPosition else { return }
        let width = splitView.bounds.width - splitView.dividerThickness
        let minimum = splitViewItems[0].minimumThickness
        let maximum = width - splitViewItems[1].minimumThickness
        guard maximum >= minimum else { return }
        needsInitialPosition = false
        splitView.setPosition(min(max(width * fraction, minimum), maximum), ofDividerAt: 0)
    }
}

struct GuardInspector<Content: View, Actions: View>: View {
    let id: String
    @ViewBuilder let content: () -> Content
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 14, content: content)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(18)
            }
            .id(id)
            Divider()
            HStack(spacing: 8, content: actions)
                .padding(.horizontal, 14)
                .frame(height: 40)
        }
        .background(.background)
    }
}

struct InspectorOutcome: View {
    let label: String
    let title: String
    let detail: String

    var body: some View {
        HStack(alignment: .lastTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(title)
                    .font(.subheadline.weight(.semibold))
            }
            Spacer(minLength: 8)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
    }
}

struct InspectorField: View {
    let label: String
    let value: String
    let compact: Bool
    let valueColor: Color

    init(_ label: String, _ value: String, compact: Bool = false, valueColor: Color = .primary) {
        self.label = label
        self.value = value
        self.compact = compact
        self.valueColor = valueColor
    }

    var body: some View {
        let selectableValue = Text(value).foregroundStyle(valueColor).textSelection(.enabled)
        if compact {
            HStack(alignment: .top, spacing: 8) {
                Text(label)
                    .foregroundStyle(.secondary)
                    .frame(width: 66, alignment: .leading)
                selectableValue.frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(.caption2)
        } else {
            LabeledContent(label) { selectableValue.multilineTextAlignment(.trailing) }
                .font(.caption)
        }
    }
}

struct InspectorCode: View {
    let value: String

    var body: some View {
        Text(value)
            .font(.system(.caption, design: .monospaced))
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
            .background(.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 5))
    }
}
