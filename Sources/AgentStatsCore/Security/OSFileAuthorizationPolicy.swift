import Foundation

/// Compiles the initial OS enforcement scope outside Endpoint Security callbacks.
/// Only explicit, non-waivable paths can be enforced without session/exception attribution.
public struct OSFileAuthorizationPolicy: Sendable, Equatable {
    public struct Rule: Sendable, Equatable {
        public let id: String
        public let path: String
        public let subtree: Bool
        public let operations: Set<RuleOperation>
        public let agents: [AgentKind]?

        public func matches(path candidate: String, agent: AgentKind, operation: RuleOperation) -> Bool {
            guard agents?.contains(agent) ?? true else { return false }
            return matchesResource(path: candidate, operation: operation)
        }

        public func matchesResource(path candidate: String, operation: RuleOperation) -> Bool {
            guard operations.contains(operation) else { return false }
            return candidate == path || (subtree && candidate.hasPrefix(path + "/")) ||
                (operation == .delete && candidate != "/" && path.hasPrefix(candidate + "/"))
        }
    }

    public let version: Int
    public let rules: [Rule]
    private let forwarderWriteRoots: [String]

    public init(policy: GuardPolicySnapshot, homeDirectory: URL) {
        version = policy.policyVersion
        let support = homeDirectory.appendingPathComponent("Library/Application Support/AgentStats", isDirectory: true)
        forwarderWriteRoots = ["spool", "exceptions"].map { ProtectedPaths.canonicalize(support.appendingPathComponent($0).path, homeDirectory: homeDirectory) }
        guard policy.globalProtectionActive else {
            rules = []
            return
        }
        var compiled: [Rule] = []
        for rule in policy.rules where rule.isEnabled && rule.action == .block && rule.nonWaivable && rule.bypassesWorkspaceTrust {
            guard rule.scopedSessionID == nil, rule.scopedWorkspacePaths?.isEmpty ?? true,
                  rule.excludedPathPatterns?.isEmpty ?? true else { continue }
            let operations = Set(rule.operations).intersection([.read, .write, .delete, .execute, .process])
            guard !operations.isEmpty else { continue }
            for pattern in rule.pathPatterns {
                let subtree = pattern.hasSuffix("/**")
                let literal = subtree ? String(pattern.dropLast(3)) : pattern
                guard (literal.hasPrefix("/") || literal.hasPrefix("~/")),
                      !literal.contains("*"), !literal.contains("?") else { continue }
                let path = ProtectedPaths.canonicalize(literal, homeDirectory: homeDirectory)
                guard path.hasPrefix("/"), path != "/" else { continue }
                let lexical = URL(fileURLWithPath: ProtectedPaths.expandTilde(literal, homeDirectory: homeDirectory)).standardizedFileURL.path
                for candidate in Set([path, lexical]).sorted() where candidate != "/" {
                    compiled.append(Rule(id: rule.id, path: candidate, subtree: subtree, operations: operations, agents: rule.scopedAgents))
                }
            }
        }
        rules = compiled
    }

    public func allowsForwarderWrite(path: String, operation: RuleOperation) -> Bool {
        (operation == .write || operation == .delete) && forwarderWriteRoots.contains { path == $0 || path.hasPrefix($0 + "/") }
    }

    public func matchingRule(path: String, agent: AgentKind, operation: RuleOperation) -> Rule? {
        rules.first { $0.matches(path: path, agent: agent, operation: operation) }
    }

    public func matchingComponentProtectionRule(agent: AgentKind) -> Rule? {
        rules.first { $0.id == "agent-config-protection" && $0.operations.contains(.process) && ($0.agents?.contains(agent) ?? true) }
    }
}
