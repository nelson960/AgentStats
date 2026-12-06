import Foundation

/// Deterministic local rule engine implementing explicit 6-tier precedence:
/// 1. Emergency block-new-tools / Monitoring paused handling
/// 2. Explicit protected-path / credential / persistence / tampering rules (NEVER waived by workspace trust)
/// 3. Active scoped one-time / session exceptions
/// 4. Explicit enabled rule actions (Monitor / Warn / Block)
/// 5. Approved workspace relaxation (only waives generic boundary checks, never Tier 2)
/// 6. Pass-through default
public enum SecurityRuleEngine {
    public static func evaluate(
        context: SecurityEvaluationContext,
        policy: GuardPolicySnapshot,
        consumeException: ((String, String, RuleOperation) -> ScopedExceptionMatch?)? = nil
    ) -> (result: SecurityEvaluationResult, incident: SecurityIncident?) {
        // Tier 1a: Emergency "block new tools" overrides normal rules for supported pre-execution hooks.
        if policy.isNewToolsBlocked(for: context.agent), isPreExecutionHook(context.hookEvent) {
            let reason = "Emergency stop is active: blocking new tool execution"
            let resource = context.targetPaths.first ?? context.rawCommand ?? context.networkDestination ?? context.toolName
            let incident = SecurityIncident(
                ruleID: "emergency-block-new-tools",
                policyVersion: policy.policyVersion,
                agent: context.agent,
                sessionID: context.sessionID,
                severity: .critical,
                category: .agentConfiguration,
                evidenceQuality: .hookPayload,
                outcome: .denied,
                actionState: .blockedByEmergencyStop,
                operationLabel: operationDisplayLabel(context),
                sourceLabel: sourceDisplayLabel(context),
                title: "Blocked by emergency stop",
                summary: reason,
                resourceKey: resource,
                workspacePath: context.workspacePath,
                firstSeenAt: context.timestamp,
                lastSeenAt: context.timestamp,
                evidenceEventIDs: context.eventID.map { [$0] } ?? []
            )
            let result = SecurityEvaluationResult(
                responseAction: .deny(reason: reason, ruleID: "emergency-block-new-tools"),
                matchedRule: nil,
                matchedExceptionID: nil,
                precedenceTier: .monitoringPausedOrEmergency,
                severity: .critical,
                actionState: .blockedByEmergencyStop,
                outcome: .denied,
                evidenceQuality: .hookPayload,
                reason: reason,
                resourceKey: resource,
                operationLabel: operationDisplayLabel(context)
            )
            return (result, incident)
        }

        // Tier 1b: If monitoring is paused and emergency stop is off, do not emit monitoring warnings/blocks.
        if policy.isMonitoringPaused {
            let result = SecurityEvaluationResult(
                responseAction: .passThrough,
                matchedRule: nil,
                matchedExceptionID: nil,
                precedenceTier: .monitoringPausedOrEmergency,
                severity: nil,
                actionState: .monitored,
                outcome: .observed,
                evidenceQuality: .hookPayload,
                reason: "Monitoring paused",
                resourceKey: context.targetPaths.first,
                operationLabel: operationDisplayLabel(context)
            )
            return (result, nil)
        }

        let commandAnalysis = context.rawCommand.map {
            CommandRiskAnalyzer.analyze(rawCommand: $0, formattedCommand: context.formattedCommand, homeDirectory: context.homeDirectory)
        }

        // Combine direct file paths with any path references extracted from shell commands.
        var uniquePaths: Set<String> = []
        let candidatePaths = (context.targetPaths + (commandAnalysis?.referencedPaths ?? [])).filter {
            !$0.isEmpty && uniquePaths.insert($0).inserted
        }

        let effectiveOperation: RuleOperation = {
            if let analysis = commandAnalysis, context.operation == .execute {
                return analysis.inferredFileOperation
            }
            return context.operation
        }()

        // Find all matching enabled rules.
        let allMatches = matchingRules(
            context: context,
            candidatePaths: candidatePaths,
            effectiveOperation: effectiveOperation,
            commandAnalysis: commandAnalysis,
            policy: policy
        )

        let matches = allMatches.filter { match in
            guard match.rule.id == "outside-workspace-write", let path = match.resourceKey else { return true }
            return !isInsideApprovedWorkspace(path: path, context: context, policy: policy)
        }
        let enforcementActive = policy.mode == .protect && isPreExecutionHook(context.hookEvent)
        let blockingMatches = enforcementActive ? matches.filter { $0.rule.action == .block && !$0.rule.isObservationOnly } : []
        guard let topMatch = (blockingMatches.isEmpty ? matches : blockingMatches).sorted(by: { lhs, rhs in
            if lhs.rule.bypassesWorkspaceTrust != rhs.rule.bypassesWorkspaceTrust {
                return lhs.rule.bypassesWorkspaceTrust
            }
            if lhs.rule.severity != rhs.rule.severity {
                return lhs.rule.severity > rhs.rule.severity
            }
            return actionRank(lhs.rule.action) > actionRank(rhs.rule.action)
        }).first else {
            return (
                SecurityEvaluationResult(
                    responseAction: .passThrough,
                    matchedRule: nil,
                    matchedExceptionID: nil,
                    precedenceTier: .allowByDefault,
                    severity: nil,
                    actionState: .monitored,
                    outcome: isPreExecutionHook(context.hookEvent) ? .requested : .observed,
                    evidenceQuality: context.hookEvent == "SocketMonitor" ? .observed : .hookPayload,
                    reason: "No security rule matched",
                    resourceKey: candidatePaths.first ?? context.networkDestination,
                    operationLabel: operationDisplayLabel(context)
                ),
                nil
            )
        }

        let rule = topMatch.rule
        let matchedResource = topMatch.resourceKey

        let exceptionOperation = topMatch.exceptionOperation.flatMap { operation in
            !blockingMatches.isEmpty && context.sessionID?.isEmpty == false &&
                blockingMatches.allSatisfy {
                    $0.rule.id == rule.id && $0.resourceKey == matchedResource && $0.exceptionOperation == operation
                } ? operation : nil
        }
        if let operation = exceptionOperation, let resource = matchedResource,
           let exception = consumeException?(rule.id, resource, operation) {
            let incident = SecurityIncident(
                ruleID: rule.id,
                policyVersion: policy.policyVersion,
                agent: context.agent,
                sessionID: context.sessionID,
                severity: rule.severity,
                category: rule.category,
                evidenceQuality: .hookPayload,
                outcome: .requested,
                actionState: .allowedByException,
                operationLabel: operationDisplayLabel(operation),
                sourceLabel: sourceDisplayLabel(context),
                title: "\(rule.name) allowed by temporary exception",
                summary: "Exception \(exception.exceptionID) permitted \(matchedResource ?? rule.name)",
                resourceKey: matchedResource,
                workspacePath: context.workspacePath,
                firstSeenAt: context.timestamp,
                lastSeenAt: context.timestamp,
                status: .resolved,
                evidenceEventIDs: context.eventID.map { [$0] } ?? []
            )
            let result = SecurityEvaluationResult(
                responseAction: .passThrough,
                matchedRule: rule,
                matchedExceptionID: exception.exceptionID,
                precedenceTier: .scopedException,
                severity: rule.severity,
                actionState: .allowedByException,
                outcome: .requested,
                evidenceQuality: .hookPayload,
                reason: "Allowed by scoped exception",
                resourceKey: matchedResource,
                operationLabel: operationDisplayLabel(context)
            )
            return (result, incident)
        }

        let tier: RulePrecedenceTier = rule.bypassesWorkspaceTrust
            ? .protectedResourceOrTampering
            : .explicitRuleAction

        // Apply active GuardMode behavior.
        let shouldDeny = !blockingMatches.isEmpty
        let actionState: IncidentActionState
        let responseAction: HarnessResponseAction
        let outcome: IncidentOutcome

        if shouldDeny {
            actionState = .blockedByRule
            responseAction = .deny(
                reason: "AgentStats Guard blocked \(rule.name): \(matchedResource ?? context.toolName)",
                ruleID: rule.id
            )
            outcome = .denied
        } else if policy.mode == .warn || policy.mode == .protect {
            actionState = rule.action == .monitor ? .monitored : .warned
            responseAction = .passThrough
            outcome = isPreExecutionHook(context.hookEvent) ? .requested : .observed
        } else {
            // Monitor mode: record without interfering.
            actionState = .monitored
            responseAction = .passThrough
            outcome = isPreExecutionHook(context.hookEvent) ? .requested : .observed
        }

        let shouldEmitIncident = policy.mode != .monitor || rule.severity >= .warning
        let incident: SecurityIncident? = shouldEmitIncident ? SecurityIncident(
            ruleID: rule.id,
            policyVersion: policy.policyVersion,
            agent: context.agent,
            sessionID: context.sessionID,
            severity: rule.severity,
            category: rule.category,
            evidenceQuality: context.hookEvent == "SocketMonitor" ? .observed : .hookPayload,
            outcome: outcome,
            actionState: actionState,
            operationLabel: operationDisplayLabel(topMatch.exceptionOperation ?? context.operation),
            sourceLabel: sourceDisplayLabel(context),
            title: rule.name,
            summary: topMatch.detail,
            resourceKey: matchedResource,
            exceptionOperation: exceptionOperation,
            workspacePath: context.workspacePath,
            firstSeenAt: context.timestamp,
            lastSeenAt: context.timestamp,
            status: actionState == .monitored ? .acknowledged : .unresolved,
            evidenceEventIDs: context.eventID.map { [$0] } ?? []
        ) : nil

        let result = SecurityEvaluationResult(
            responseAction: responseAction,
            matchedRule: rule,
            matchedExceptionID: nil,
            precedenceTier: tier,
            severity: rule.severity,
            actionState: actionState,
            outcome: outcome,
            evidenceQuality: context.hookEvent == "SocketMonitor" ? .observed : .hookPayload,
            reason: topMatch.detail,
            resourceKey: matchedResource,
            operationLabel: operationDisplayLabel(context)
        )
        return (result, incident)
    }

    private struct MatchedRule {
        let rule: GuardRule
        let resourceKey: String?
        let detail: String
        var exceptionOperation: RuleOperation? = nil
    }

    private static func matchingRules(
        context: SecurityEvaluationContext,
        candidatePaths: [String],
        effectiveOperation: RuleOperation,
        commandAnalysis: CommandRiskAnalysis?,
        policy: GuardPolicySnapshot
    ) -> [MatchedRule] {
        var matches: [MatchedRule] = []

        var pathOperations: [String: Set<RuleOperation>] = [:]
        for path in candidatePaths {
            let canonical = ProtectedPaths.canonicalize(path, relativeTo: context.workspacePath, homeDirectory: context.homeDirectory)
            let operations = commandAnalysis?.operationsByPath[path] ?? [context.operation]
            pathOperations[canonical, default: []].formUnion(operations)
        }
        let canonicalPaths = pathOperations.keys.sorted()

        for rule in policy.rules where rule.isEnabled {
            let operationMatches = rule.operations.contains(context.operation) || rule.operations.contains(effectiveOperation)

            // 1. Explicit path pattern matching (with realpath/symlink canonicalization)
            if !rule.pathPatterns.isEmpty {
                for canonical in canonicalPaths {
                    let operations = Set(rule.operations).intersection(pathOperations[canonical] ?? [])
                    guard !operations.isEmpty else { continue }
                    if rule.pathPatterns.contains(where: { ProtectedPaths.matchesPattern(
                        $0, canonicalPath: canonical, homeDirectory: context.homeDirectory
                    ) }) {
                        if let excluded = rule.excludedPathPatterns,
                           !excluded.isEmpty,
                           ProtectedPaths.matchesAnyPattern(
                               path: canonical,
                               patterns: excluded,
                               relativeTo: nil,
                               homeDirectory: context.homeDirectory
                           )
                        {
                            continue
                        }
                        if rule.id == "personal-documents",
                           isInsideApprovedWorkspace(path: canonical, context: context, policy: policy)
                        {
                            continue
                        }
                        matches.append(MatchedRule(
                            rule: rule,
                            resourceKey: canonical,
                            detail: "\(rule.description) (\(canonical))",
                            exceptionOperation: operations.count == 1 ? operations.first : nil
                        ))
                    }
                }
            }

            // 2. Outside-workspace write/delete detection
            if rule.id == "outside-workspace-write", policy.enforceWorkspaceBoundary {
                for canonical in canonicalPaths {
                    let operations = (pathOperations[canonical] ?? []).intersection([.write, .delete])
                    guard !operations.isEmpty else { continue }
                    if isOutsideAllWorkspaces(path: canonical, context: context, policy: policy, exemptTemporaryPaths: rule.action != .block) {
                        matches.append(MatchedRule(
                            rule: rule,
                            resourceKey: canonical,
                            detail: "Write/delete outside active or approved workspace (\(canonical))",
                            exceptionOperation: operations.count == 1 ? operations.first : nil
                        ))
                    }
                }
            }

            // 3. Command risk findings
            if operationMatches, !rule.commandRiskIDs.isEmpty, let analysis = commandAnalysis {
                for finding in analysis.findings where rule.commandRiskIDs.contains(finding.riskID) {
                    let targets = finding.referencedPaths.isEmpty ? [context.rawCommand] : finding.referencedPaths.map(Optional.some)
                    for target in targets {
                        matches.append(MatchedRule(rule: rule, resourceKey: target, detail: finding.summary))
                    }
                }
            }

            // 4. MCP tool / server pattern
            if operationMatches, context.operation == .mcp, !rule.mcpPatterns.isEmpty {
                let candidate = [context.mcpServer, context.mcpTool].compactMap { $0 }.joined(separator: ":")
                if rule.mcpPatterns.contains(where: { pattern in
                    ProtectedPaths.matchesPattern(pattern, canonicalPath: candidate, homeDirectory: context.homeDirectory)
                        || candidate.lowercased().contains(pattern.lowercased())
                }) {
                    matches.append(MatchedRule(
                        rule: rule,
                        resourceKey: candidate,
                        detail: "MCP call matched rule pattern '\(candidate)'",
                        exceptionOperation: .mcp
                    ))
                }
            }

            // 5. Previously unseen public socket endpoint
            if operationMatches, rule.networkIndicators.contains("new-public-endpoint"),
               policy.notifyOnNewPublicEndpoint,
               context.isNewPublicEndpoint,
               let destination = context.networkDestination
            {
                let trusted = policy.trustedDestinations.contains {
                    $0.matches(address: destination, port: context.networkPort)
                }
                if !trusted {
                    let endpointLabel = context.networkPort.map { "\(destination):\($0)" } ?? destination
                    matches.append(MatchedRule(
                        rule: rule,
                        resourceKey: endpointLabel,
                        detail: "New public endpoint observed: \(endpointLabel)"
                    ))
                }
            }
        }

        return matches
    }

    private static func isInsideApprovedWorkspace(
        path: String,
        context: SecurityEvaluationContext,
        policy: GuardPolicySnapshot
    ) -> Bool {
        if let cwd = context.workspacePath, !cwd.isEmpty,
           ProtectedPaths.isPath(path, containedInRoot: cwd, homeDirectory: context.homeDirectory)
        {
            return true
        }
        return policy.approvedWorkspaces.contains { workspace in
            workspace.isEnabled && ProtectedPaths.isPath(path, containedInRoot: workspace.path, homeDirectory: context.homeDirectory)
        }
    }

    private static func isOutsideAllWorkspaces(
        path: String,
        context: SecurityEvaluationContext,
        policy: GuardPolicySnapshot,
        exemptTemporaryPaths: Bool
    ) -> Bool {
        // Scratch / temp directories used by standard tooling (build caches, /tmp) are not workspace violations.
        if exemptTemporaryPaths &&
            ["/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"].contains(where: path.hasPrefix) {
            return false
        }
        guard context.workspacePath != nil || !policy.approvedWorkspaces.isEmpty else {
            return false
        }
        return !isInsideApprovedWorkspace(path: path, context: context, policy: policy)
    }

    private static func isPreExecutionHook(_ hookEvent: String) -> Bool {
        HarnessDecisionEncoder.isPreToolHook(hookEvent)
    }

    private static func actionRank(_ action: RuleAction) -> Int {
        switch action {
        case .monitor: return 1
        case .warn: return 2
        case .block: return 3
        }
    }

    private static func operationDisplayLabel(_ context: SecurityEvaluationContext) -> String {
        operationDisplayLabel(context.operation)
    }

    private static func operationDisplayLabel(_ operation: RuleOperation) -> String {
        switch operation {
        case .read: return "File read"
        case .write: return "File modification"
        case .delete: return "File deletion"
        case .execute: return "Shell execution"
        case .network: return "Network activity"
        case .mcp: return "MCP tool call"
        case .process: return "Process activity"
        }
    }

    private static func sourceDisplayLabel(_ context: SecurityEvaluationContext) -> String {
        if context.hookEvent == "SocketMonitor" { return "Socket monitor" }
        if isPreExecutionHook(context.hookEvent) { return "Pre-tool hook" }
        return context.hookEvent
    }
}
