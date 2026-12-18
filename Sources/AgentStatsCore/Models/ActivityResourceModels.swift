import Foundation
import Darwin

public enum FileOperationKind: String, Codable, CaseIterable, Sendable {
    case read
    case create
    case edit
    case rename
    case delete
    case search
    case execute
    case unknown

    public var displayVerb: String {
        switch self {
        case .read: return "Read"
        case .create: return "Created"
        case .edit: return "Modified"
        case .rename: return "Renamed"
        case .delete: return "Deleted"
        case .search: return "Searched"
        case .execute: return "Executed"
        case .unknown: return "Accessed"
        }
    }
}

public struct FileOperationRecord: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(operation.rawValue):\(path)" }
    public let path: String
    public let rawPath: String
    public let operation: FileOperationKind
    public let isOutsideWorkspace: Bool

    public init(
        path: String,
        rawPath: String? = nil,
        operation: FileOperationKind,
        isOutsideWorkspace: Bool = false
    ) {
        self.path = path
        self.rawPath = rawPath ?? path
        self.operation = operation
        self.isOutsideWorkspace = isOutsideWorkspace
    }

    public var fileName: String {
        let comp = URL(fileURLWithPath: path).lastPathComponent
        return comp.isEmpty ? path : comp
    }
}

public struct FormattedShellCommand: Codable, Equatable, Sendable {
    public let executable: String
    public let subcommand: String?
    public let scriptName: String?
    public let displaySummary: String
    public let strippedEnvPrefix: String?
    public let isComplexScript: Bool
    public let stepCount: Int
    public let targets: [String]
    public let rawRedactedCommand: String

    public init(
        executable: String,
        subcommand: String? = nil,
        scriptName: String? = nil,
        displaySummary: String,
        strippedEnvPrefix: String? = nil,
        isComplexScript: Bool = false,
        stepCount: Int = 1,
        targets: [String] = [],
        rawRedactedCommand: String
    ) {
        self.executable = executable
        self.subcommand = subcommand
        self.scriptName = scriptName
        self.displaySummary = displaySummary
        self.strippedEnvPrefix = strippedEnvPrefix
        self.isComplexScript = isComplexScript
        self.stepCount = stepCount
        self.targets = targets
        self.rawRedactedCommand = rawRedactedCommand
    }
}

public enum DestinationClass: String, Codable, CaseIterable, Sendable {
    case loopback
    case privateNetwork = "private"
    case linkLocal = "link_local"
    case publicInternet = "public"
    case unknown

    public var displayName: String {
        switch self {
        case .loopback: return "Loopback"
        case .privateNetwork: return "Private"
        case .linkLocal: return "Link-local"
        case .publicInternet: return "External"
        case .unknown: return "Unknown"
        }
    }
}

public enum ConnectionDirection: String, Codable, Sendable {
    case outbound
    case inbound
    case inboundListening = "inbound_listening"
    case unknown

    public var displayName: String {
        switch self {
        case .outbound: return "Outbound"
        case .inbound: return "Inbound"
        case .inboundListening: return "Listening"
        case .unknown: return "Unknown"
        }
    }
}

public enum SocketClassifier {
    /// Classifies an IPv4 or IPv6 address literal without DNS lookups or hostname guessing.
    public static func classifyIP(_ address: String) -> DestinationClass {
        let trimmed = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .unknown }

        // Strip IPv6 zone ID (e.g., fe80::1%en0)
        let bare = trimmed.split(separator: "%", maxSplits: 1).first.map(String.init) ?? trimmed

        var addr4 = in_addr()
        if inet_pton(AF_INET, bare, &addr4) == 1 {
            let ip = UInt32(bigEndian: addr4.s_addr)
            let b0 = (ip >> 24) & 0xff
            let b1 = (ip >> 16) & 0xff

            if b0 == 127 { return .loopback } // 127.0.0.0/8
            if b0 == 0 { return .loopback }   // 0.0.0.0 unspecified bind
            if b0 == 10 { return .privateNetwork } // 10.0.0.0/8
            if b0 == 172 && (16...31).contains(b1) { return .privateNetwork } // 172.16.0.0/12
            if b0 == 192 && b1 == 168 { return .privateNetwork } // 192.168.0.0/16
            if b0 == 100 && (64...127).contains(b1) { return .privateNetwork } // CGNAT 100.64.0.0/10
            if b0 == 169 && b1 == 254 { return .linkLocal } // 169.254.0.0/16
            return .publicInternet
        }

        var addr6 = in6_addr()
        if inet_pton(AF_INET6, bare, &addr6) == 1 {
            let bytes = withUnsafeBytes(of: &addr6) { Array($0) }
            guard bytes.count == 16 else { return .unknown }
            // ::1
            if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 {
                return .loopback
            }
            // :: unspecified bind
            if bytes.allSatisfy({ $0 == 0 }) {
                return .loopback
            }
            // IPv4-mapped ::ffff:a.b.c.d
            if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
                let v4 = "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
                return classifyIP(v4)
            }
            // fc00::/7 Unique Local Address
            if (bytes[0] & 0xfe) == 0xfc {
                return .privateNetwork
            }
            // fe80::/10 Link-Local
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 {
                return .linkLocal
            }
            return .publicInternet
        }

        return .unknown
    }
}
