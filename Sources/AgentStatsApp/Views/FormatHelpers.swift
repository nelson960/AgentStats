import Foundation

enum FormatHelpers {
    static func durationSeconds(_ seconds: Int) -> String {
        if seconds < 60 {
            return "\(seconds)s"
        }
        let mins = seconds / 60
        let rem = seconds % 60
        return "\(mins)m \(rem)s"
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
        return "\(hours)h ago"
    }

    static func timestamp(_ date: Date) -> String {
        date.formatted(date: .omitted, time: .standard)
    }

    static func byteCount(_ bytes: UInt64, zero: String = "—") -> String {
        guard bytes > 0 else { return zero }
        let megabytes = Double(bytes) / (1024 * 1024)
        if megabytes >= 1024 { return String(format: "%.1f GB", megabytes / 1024) }
        return String(format: "%.0f MB", megabytes)
    }
}
