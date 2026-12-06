import Foundation

public struct ReportedModel: Codable, Equatable, Sendable {
    public let name: String
    public let provider: String?
    public let effort: String?
    public let isAuxiliary: Bool

    public init?(_ name: String?, provider: String? = nil, effort: String? = nil, isAuxiliary: Bool = false) {
        func label(_ value: String?) -> String? {
            guard let value, !value.contains("://"), !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { return nil }
            let result = SecretRedactor.redact(value, maxLength: 120)
            return result.isEmpty || result.contains("[REDACTED]") ? nil : result
        }
        guard let name = label(name) else { return nil }
        self.name = name
        self.provider = label(provider)
        self.effort = label(effort)
        self.isAuxiliary = isAuxiliary
    }
}

public struct SessionModelActivity: Equatable, Identifiable, Sendable {
    public let sessionID: String
    public let model: ReportedModel
    public let workspace: String?
    public let timestamp: Date
    public let isSelection: Bool
    public var id: String { sessionID }
}
