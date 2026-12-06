import SwiftUI
import AppKit
import AgentStatsCore

/// Brand marks for Claude Code, Codex, and Google Antigravity, loaded from bundled PNG icons
/// with crisp SwiftUI vector fallbacks.
struct AgentBrandMark: View {
    let agent: AgentKind
    let iconSize: CGFloat

    var body: some View {
        if let nsImage = BundledAgentIcons.image(for: agent) {
            Image(nsImage: nsImage)
                .resizable()
                .interpolation(.high)
                .antialiased(true)
                .aspectRatio(contentMode: .fit)
                .frame(width: iconSize, height: iconSize)
        } else {
            fallbackVector
        }
    }

    @ViewBuilder
    private var fallbackVector: some View {
        switch agent {
        case .claudeCode:
            ClaudeStarburstShape()
                .fill(Color(red: 0.85, green: 0.47, blue: 0.34))
                .frame(width: iconSize, height: iconSize)
        case .codex:
            CodexKnotShape()
                .stroke(
                    Color(red: 0.34, green: 0.44, blue: 0.98),
                    style: StrokeStyle(lineWidth: max(1.1, iconSize * 0.115), lineCap: .round, lineJoin: .round)
                )
                .frame(width: iconSize, height: iconSize)
        case .antigravity:
            AntigravityArchShape()
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.26, green: 0.52, blue: 0.96),
                            Color(red: 0.42, green: 0.39, blue: 0.98)
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
                .frame(width: iconSize, height: iconSize)
        case .other:
            Image(systemName: "cpu")
                .font(.system(size: iconSize * 0.85, weight: .semibold))
                .foregroundStyle(Color.secondary)
        }
    }
}

private enum BundledAgentIcons {
    private static let cache: [AgentKind: NSImage] = {
        var map: [AgentKind: NSImage] = [:]
        let names: [(AgentKind, String)] = [
            (.claudeCode, "claude"),
            (.codex, "codex"),
            (.antigravity, "antigravity")
        ]
        for (agent, name) in names {
            if let url = Bundle.main.url(forResource: name, withExtension: "png", subdirectory: "Icons"),
               let img = NSImage(contentsOf: url) {
                map[agent] = img
            }
        }
        return map
    }()

    static func image(for agent: AgentKind) -> NSImage? {
        cache[agent]
    }
}

/// Anthropic Claude radial starburst mark.
struct ClaudeStarburstShape: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let center = CGPoint(x: rect.midX, y: rect.midY)
        let radius = min(rect.width, rect.height) * 0.48
        let innerR = radius * 0.16

        // 12 spokes with subtle organic angle/length cadence matching Claude's asterisk mark
        let spokeSpecs: [(deg: Double, len: Double, halfWidth: Double)] = [
            (0,   0.95, 0.085),
            (30,  0.88, 0.080),
            (60,  0.98, 0.085),
            (90,  0.84, 0.080),
            (120, 0.96, 0.085),
            (150, 0.86, 0.080),
            (180, 0.94, 0.085),
            (210, 0.88, 0.080),
            (240, 0.98, 0.085),
            (270, 0.84, 0.080),
            (300, 0.96, 0.085),
            (330, 0.86, 0.080)
        ]

        path.addEllipse(in: CGRect(
            x: center.x - innerR * 1.4,
            y: center.y - innerR * 1.4,
            width: innerR * 2.8,
            height: innerR * 2.8
        ))

        for spec in spokeSpecs {
            let rad = spec.deg * .pi / 180.0
            let outerR = radius * spec.len
            let tipW = radius * spec.halfWidth
            let baseW = radius * (spec.halfWidth * 0.72)

            let cosA = cos(rad)
            let sinA = sin(rad)
            let perpX = -sinA
            let perpY = cosA

            let p1 = CGPoint(x: center.x + cosA * innerR + perpX * baseW, y: center.y + sinA * innerR + perpY * baseW)
            let p2 = CGPoint(x: center.x + cosA * outerR + perpX * tipW, y: center.y + sinA * outerR + perpY * tipW)
            let tip = CGPoint(x: center.x + cosA * (outerR + tipW * 0.8), y: center.y + sinA * (outerR + tipW * 0.8))
            let p3 = CGPoint(x: center.x + cosA * outerR - perpX * tipW, y: center.y + sinA * outerR - perpY * tipW)
            let p4 = CGPoint(x: center.x + cosA * innerR - perpX * baseW, y: center.y + sinA * innerR - perpY * baseW)

            path.move(to: p1)
            path.addLine(to: p2)
            path.addQuadCurve(to: p3, control: tip)
            path.addLine(to: p4)
            path.closeSubpath()
        }

        return path
    }
}

/// OpenAI 6-petal interwoven hexagonal knot mark.
struct CodexKnotShape: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let center = CGPoint(x: rect.midX, y: rect.midY)
        let r = min(rect.width, rect.height) * 0.43

        // 6 rounded hexagonal loops arranged around the center
        for i in 0..<6 {
            let angle = Double(i) * (.pi / 3.0) - (.pi / 6.0)
            let loopCenter = CGPoint(
                x: center.x + cos(angle) * r * 0.46,
                y: center.y + sin(angle) * r * 0.46
            )
            let loopW = r * 0.88
            let loopH = r * 0.56
            let loopRect = CGRect(
                x: -loopW / 2,
                y: -loopH / 2,
                width: loopW,
                height: loopH
            )
            let rounded = Path(roundedRect: loopRect, cornerRadius: loopH * 0.48)
            var transform = CGAffineTransform.identity
            transform = transform.translatedBy(x: loopCenter.x, y: loopCenter.y)
            transform = transform.rotated(by: angle + .pi / 2.0)
            path.addPath(rounded, transform: transform)
        }

        return path
    }
}

/// Google Antigravity symmetrical rounded arch with flared outward feet.
struct AntigravityArchShape: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        let w = rect.width
        let h = rect.height
        let x0 = rect.minX
        let y0 = rect.minY

        // Outer silhouette: narrow rounded apex curving smoothly into flared downward feet
        path.move(to: CGPoint(x: x0 + w * 0.50, y: y0 + h * 0.08))
        path.addCurve(
            to: CGPoint(x: x0 + w * 0.90, y: y0 + h * 0.86),
            control1: CGPoint(x: x0 + w * 0.68, y: y0 + h * 0.08),
            control2: CGPoint(x: x0 + w * 0.84, y: y0 + h * 0.52)
        )
        // Right flared foot bottom
        path.addQuadCurve(
            to: CGPoint(x: x0 + w * 0.72, y: y0 + h * 0.91),
            control: CGPoint(x: x0 + w * 0.84, y: y0 + h * 0.93)
        )
        // Inner arch curve up to center apex and down to left foot
        path.addCurve(
            to: CGPoint(x: x0 + w * 0.50, y: y0 + h * 0.42),
            control1: CGPoint(x: x0 + w * 0.65, y: y0 + h * 0.62),
            control2: CGPoint(x: x0 + w * 0.58, y: y0 + h * 0.42)
        )
        path.addCurve(
            to: CGPoint(x: x0 + w * 0.28, y: y0 + h * 0.91),
            control1: CGPoint(x: x0 + w * 0.42, y: y0 + h * 0.42),
            control2: CGPoint(x: x0 + w * 0.35, y: y0 + h * 0.62)
        )
        // Left flared foot bottom
        path.addQuadCurve(
            to: CGPoint(x: x0 + w * 0.10, y: y0 + h * 0.86),
            control: CGPoint(x: x0 + w * 0.16, y: y0 + h * 0.93)
        )
        // Left outer edge back to apex
        path.addCurve(
            to: CGPoint(x: x0 + w * 0.50, y: y0 + h * 0.08),
            control1: CGPoint(x: x0 + w * 0.16, y: y0 + h * 0.52),
            control2: CGPoint(x: x0 + w * 0.32, y: y0 + h * 0.08)
        )
        path.closeSubpath()

        return path
    }
}

struct AgentBadgeIcon: View {
    let agent: AgentKind
    var compact: Bool = false

    var body: some View {
        let size: CGFloat = compact ? 19 : 23
        let markSize: CGFloat = compact ? 13 : 16
        AgentBrandMark(agent: agent, iconSize: markSize)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: compact ? 5 : 6, style: .continuous)
                    .fill(tintColor.opacity(0.14))
            )
    }

    private var tintColor: Color {
        switch agent {
        case .claudeCode: return Color(red: 0.85, green: 0.47, blue: 0.34)
        case .codex: return Color(red: 0.34, green: 0.44, blue: 0.98)
        case .antigravity: return Color(red: 0.26, green: 0.52, blue: 0.96)
        case .other: return .gray
        }
    }
}
