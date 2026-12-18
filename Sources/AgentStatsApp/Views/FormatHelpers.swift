import Foundation
import AgentStatsCore

public enum InspectorTab: String, CaseIterable, Identifiable {
    case sessions = "Sessions"
    case tokens = "Tokens"
    case processes = "Processes"
    case files = "Disk"
    case network = "Network"
    case tools = "Tools"

    public var id: String { rawValue }
}

public enum GuardWindowTab: String, CaseIterable {
    case sessions = "Sessions"
    case incidents = "Incidents"
    case activity = "Activity Log"
}

public enum SessionDetailTab: String, CaseIterable {
    case overview = "Overview"
    case activity = "Activity"
    case usage = "Usage"
    case security = "Security"
}

public struct GuardSessionLink: Equatable {
    public let agent: AgentKind
    public let sessionID: String
    public var detailTab: SessionDetailTab = .overview
    public var eventID: String? = nil
    public var filterAgent: AgentKind? = nil
}

enum FormatHelpers {
    static var displayVersion: String {
        shortDisplayVersion
    }

    static var shortDisplayVersion: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.3.0"
        return "v\(short)"
    }

    static func cleanWorkspacePath(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        if trimmed.hasPrefix("file://"), let url = URL(string: trimmed), url.isFileURL, !url.path.isEmpty {
            return url.path
        }
        return trimmed
    }

    static func sessionTitle(for session: SessionRecord, workspaceFallback: String? = nil) -> String {
        let cleanWS = cleanWorkspacePath(session.workspacePath) ?? cleanWorkspacePath(workspaceFallback)
        let folder = cleanWS.flatMap { path -> String? in
            let leaf = URL(fileURLWithPath: path).lastPathComponent
            return (leaf.isEmpty || leaf == "/") ? nil : leaf
        }
        if session.isSubagent {
            if session.surface == .guardian {
                return folder.map { "Review · \($0)" } ?? "Review · \(session.agent.displayName)"
            }
            let suffix = String(session.sessionID.prefix(6))
            return folder.map { "Subagent · \($0) (#\(suffix))" } ?? "Subagent · \(session.agent.displayName) (#\(suffix))"
        }
        if let folder {
            return folder
        }
        if session.surface != .unknown {
            return "\(session.agent.displayName) · \(session.surface.displayName)"
        }
        return "\(session.agent.displayName) session"
    }

    static func durationSeconds(_ seconds: Int) -> String {
        let clamped = max(0, seconds)
        if clamped < 60 {
            return "\(clamped)s"
        }
        let mins = clamped / 60
        let rem = clamped % 60
        if mins < 60 {
            return "\(mins)m \(rem)s"
        }
        let hours = mins / 60
        let remMins = mins % 60
        if hours < 24 {
            return "\(hours)h \(remMins)m"
        }
        let days = hours / 24
        let remHours = hours % 24
        return "\(days)d \(remHours)h"
    }

    static func durationPrecise(_ seconds: Double) -> String {
        if seconds < 1.0 {
            return String(format: "%.0fms", seconds * 1000)
        }
        if seconds < 60.0 {
            return String(format: "%.1fs", seconds)
        }
        let mins = Int(seconds) / 60
        let rem = Int(seconds) % 60
        return "\(mins)m \(rem)s"
    }

    static func durationMs(_ ms: Int?) -> String {
        guard let ms else { return "—" }
        if ms < 1000 { return "\(ms)ms" }
        return durationPrecise(Double(ms) / 1000.0)
    }

    static func relativeTime(from date: Date, to now: Date) -> String {
        let delta = max(0, Int(now.timeIntervalSince(date)))
        if delta < 2 {
            return "Now"
        }
        if delta < 60 {
            return "\(delta)s ago"
        }
        let mins = delta / 60
        if mins < 60 {
            return "\(mins)m ago"
        }
        let hours = mins / 60
        if hours < 24 {
            return "\(hours)h ago"
        }
        let days = hours / 24
        return "\(days)d ago"
    }

    static func timestamp(_ date: Date) -> String {
        date.formatted(date: .omitted, time: .standard)
    }

    static func dateTimeShort(_ date: Date) -> String {
        date.formatted(date: .abbreviated, time: .shortened)
    }

    static func byteCount(_ bytes: UInt64, zero: String = "—") -> String {
        guard bytes > 0 else { return zero }
        let megabytes = Double(bytes) / (1024 * 1024)
        if megabytes >= 1024 { return String(format: "%.1f GB", megabytes / 1024) }
        return String(format: "%.0f MB", megabytes)
    }

    static func tokenCount(_ count: Int?, unavailable: String = "—") -> String {
        guard let count else { return unavailable }
        if count >= 1_000_000 {
            return String(format: "%.1fM", Double(count) / 1_000_000.0)
        }
        if count >= 1_000 {
            return String(format: "%.1fK", Double(count) / 1_000.0)
        }
        return "\(count)"
    }

    static func completenessLabel(_ completeness: TokenCompleteness) -> String {
        switch completeness {
        case .complete: return "Complete"
        case .partial: return "Partial"
        case .unavailable: return "Unavailable"
        }
    }
}

extension ToolCategory {
    var symbolName: String {
        switch self {
        case .shell: return "terminal"
        case .file: return "doc.text"
        case .web: return "globe"
        case .mcp: return "puzzlepiece.extension"
        case .browser: return "safari"
        case .computerUse: return "cursorarrow.click"
        case .screenCapture: return "camera.viewfinder"
        case .clipboard: return "doc.on.clipboard"
        case .automation: return "macwindow"
        case .remote: return "cloud"
        case .subagent: return "person.2"
        case .media: return "waveform"
        case .systemSecurity: return "lock.shield"
        case .other: return "wrench"
        }
    }
}
