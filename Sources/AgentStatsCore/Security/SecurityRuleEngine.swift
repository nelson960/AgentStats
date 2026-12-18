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
        consumeException: ((String, String, RuleOperation) -> ScopedExceptionMatch?)? = nil,
        consumeExceptionsAtomic: (([(ruleID: String, resource: String, operation: RuleOperation)]) -> [ScopedExceptionMatch]?)? = nil
    ) -> (result: SecurityEvaluationResult, incident: SecurityIncident?) {
        // Tier 1a: Session lock overrides pauses and temporary exceptions for that session.
        if let sid = context.sessionID, policy.isSessionBlocked(sid), isPreExecutionHook(context.hookEvent) {
            let ruleID = "emergency-session-block"
            let reason = "Session is locked: blocking new tool execution"
            let resource = context.targetPaths.first ?? context.rawCommand ?? context.networkDestination ?? context.toolName
            let incident = SecurityIncident(
                ruleID: ruleID,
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
                title: "Blocked by session lock",
                summary: reason,
                resourceKey: resource,
                workspacePath: context.workspacePath,
                firstSeenAt: context.timestamp,
                lastSeenAt: context.timestamp,
                evidenceEventIDs: context.eventID.map { [$0] } ?? []
            )
            let result = SecurityEvaluationResult(
                responseAction: .deny(reason: reason, ruleID: ruleID),
                matchedRule: nil,
                matchedExceptionID: nil,
                precedenceTier: .monitoringPausedOrEmergency,
                severity: .critical,
                actionState: .blockedByEmergencyStop,
                outcome: .denied,
                evidenceQuality: .hookPayload,
                enforcementLayer: .harnessHook,
                reason: reason,
                resourceKey: resource,
                operationLabel: operationDisplayLabel(context)
            )
            return (result, incident)
        }

        let commandAnalysis = context.rawCommand.map {
            CommandRiskAnalyzer.analyze(rawCommand: $0, formattedCommand: context.formattedCommand, homeDirectory: context.homeDirectory)
        }

        let effectiveOperation: RuleOperation = {
            if let analysis = commandAnalysis, context.operation == .execute {
                return analysis.inferredFileOperation
            }
            return context.operation
        }()

        // Tier 1b: Session read-only restriction blocks mutations/executions before any temporary exception is evaluated.
        if let sid = context.sessionID, policy.isSessionReadOnly(sid), isPreExecutionHook(context.hookEvent),
           context.operation == .write || context.operation == .delete || context.operation == .mcp ||
           (context.operation == .execute && effectiveOperation != .read)
        {
            let reason = "Session is set to Read-Only: mutating or executing tools are blocked"
            let resource = context.targetPaths.first ?? context.rawCommand ?? context.toolName
            let incident = SecurityIncident(
                ruleID: "session-read-only",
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
                title: "Blocked by session read-only lock",
                summary: reason,
                resourceKey: resource,
                workspacePath: context.workspacePath,
                firstSeenAt: context.timestamp,
                lastSeenAt: context.timestamp,
                evidenceEventIDs: context.eventID.map { [$0] } ?? []
            )
            let result = SecurityEvaluationResult(
                responseAction: .deny(reason: reason, ruleID: "session-read-only"),
                matchedRule: nil,
                matchedExceptionID: nil,
                precedenceTier: .monitoringPausedOrEmergency,
                severity: .critical,
                actionState: .blockedByEmergencyStop,
                outcome: .denied,
                evidenceQuality: .hookPayload,
                enforcementLayer: .harnessHook,
                reason: reason,
                resourceKey: resource,
                operationLabel: operationDisplayLabel(context)
            )
            return (result, incident)
        }

        // Tier 1c: Monitoring pause suppresses passive observation only; active Protect enforcement stays active unless protection is also paused.
        let enforcementActive = policy.globalProtectionActive && isPreExecutionHook(context.hookEvent)
        if policy.isMonitoringPaused && !enforcementActive {
            let result = SecurityEvaluationResult(
                responseAction: .passThrough,
                matchedRule: nil,
                matchedExceptionID: nil,
                precedenceTier: .monitoringPausedOrEmergency,
                severity: nil,
                actionState: .monitored,
                outcome: .observed,
                evidenceQuality: .hookPayload,
                enforcementLayer: .harnessHook,
                reason: "Monitoring paused",
                resourceKey: context.targetPaths.first,
                operationLabel: operationDisplayLabel(context)
            )
            return (result, nil)
        }

        // Combine direct file paths with any path references extracted from shell commands.
        var uniquePaths: Set<String> = []
        let candidatePaths = (context.targetPaths + (commandAnalysis?.referencedPaths ?? [])).filter {
            !$0.isEmpty && uniquePaths.insert($0).inserted
        }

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
        let blockingMatches = enforcementActive ? matches.filter { $0.rule.action == .block && !$0.rule.isObservationOnly } : []
        guard let topMatch = (blockingMatches.isEmpty ? matches : blockingMatches).sorted(by: { lhs, rhs in
            if lhs.rule.nonWaivable != rhs.rule.nonWaivable {
                return lhs.rule.nonWaivable
            }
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
                    enforcementLayer: context.hookEvent == "SocketMonitor" ? .observedPostExecution : .harnessHook,
                    reason: "No security rule matched",
                    resourceKey: candidatePaths.first ?? context.networkDestination,
                    operationLabel: operationDisplayLabel(context)
                ),
                nil
            )
        }

        let rule = topMatch.rule
        let matchedResource = topMatch.resourceKey

        // All overlapping blocking rules must be satisfied before any exception is consumed,
        // and non-waivable rules can never be satisfied by temporary exceptions.
        let exceptionOperation = topMatch.exceptionOperation.flatMap { operation in
            !blockingMatches.isEmpty && !rule.nonWaivable && context.sessionID?.isEmpty == false &&
                blockingMatches.allSatisfy {
                    !$0.rule.nonWaivable && $0.rule.id == rule.id && $0.resourceKey == matchedResource && $0.exceptionOperation == operation
                } ? operation : nil
        }

        if !blockingMatches.isEmpty,
           context.sessionID?.isEmpty == false,
           blockingMatches.allSatisfy({ !$0.rule.nonWaivable && $0.exceptionOperation != nil && ($0.resourceKey?.isEmpty == false) })
        {
            var seenReqs: Set<String> = []
            var reqs: [(ruleID: String, resource: String, operation: RuleOperation)] = []
            for match in blockingMatches {
                guard let res = match.resourceKey, let op = match.exceptionOperation else { continue }
                let dedupeKey = "\(match.rule.id)|\(res)|\(op.rawValue)"
                if seenReqs.insert(dedupeKey).inserted {
                    reqs.append((ruleID: match.rule.id, resource: res, operation: op))
                }
            }

            let consumed: [ScopedExceptionMatch]?
            if let atomic = consumeExceptionsAtomic, !reqs.isEmpty {
                consumed = atomic(reqs)
            } else if reqs.count == 1, let single = reqs.first,
                      let match = consumeException?(single.ruleID, single.resource, single.operation) {
                consumed = [match]
            } else {
                consumed = nil
            }

            if let exceptions = consumed, let firstException = exceptions.first {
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
                    operationLabel: operationDisplayLabel(topMatch.exceptionOperation ?? context.operation),
                    sourceLabel: sourceDisplayLabel(context),
                    title: "\(rule.name) allowed by temporary exception",
                    summary: "Exception \(firstException.exceptionID) permitted \(matchedResource ?? rule.name)",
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
                    matchedExceptionID: firstException.exceptionID,
                    precedenceTier: .scopedException,
                    severity: rule.severity,
                    actionState: .allowedByException,
                    outcome: .requested,
                    evidenceQuality: .hookPayload,
                    enforcementLayer: .harnessHook,
                    reason: "Allowed by scoped exception",
                    resourceKey: matchedResource,
                    operationLabel: operationDisplayLabel(context)
                )
                return (result, incident)
            }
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
        } else if policy.mode == .protect {
            actionState = rule.action == .monitor ? .monitored : .warned
            responseAction = .passThrough
            outcome = isPreExecutionHook(context.hookEvent) ? .requested : .observed
        } else {
            // Monitor mode: record without interfering.
            actionState = .monitored
            responseAction = .passThrough
            outcome = isPreExecutionHook(context.hookEvent) ? .requested : .observed
        }

        let shouldEmitIncident = shouldDeny || (!policy.isMonitoringPaused && (policy.mode != .monitor || rule.severity >= .warning))
        let incident: SecurityIncident? = shouldEmitIncident ? SecurityIncident(
            ruleID: rule.id,
            policyVersion: policy.policyVersion,
            agent: context.agent,
            sessionID: context.sessionID,
            severity: rule.severity,
            category: rule.category,
            evidenceQuality: Self.isOSObservationSource(context.hookEvent) ? .observed : .hookPayload,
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
            evidenceQuality: Self.isOSObservationSource(context.hookEvent) ? .observed : .hookPayload,
            enforcementLayer: Self.isOSObservationSource(context.hookEvent) ? .observedPostExecution : .harnessHook,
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
            guard rule.appliesTo(
                agent: context.agent,
                sessionID: context.sessionID,
                workspacePath: context.workspacePath,
                targetPaths: canonicalPaths,
                homeDirectory: context.homeDirectory
            ) else {
                continue
            }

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
                    if isOutsideAllWorkspaces(
                        path: canonical,
                        operations: operations,
                        context: context,
                        policy: policy,
                        commandAnalysis: commandAnalysis,
                        exemptTemporaryPaths: rule.action != .block
                    ) {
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

            // 5. Previously unseen public socket endpoint OR explicit destination rules (network/shell URLs)
            let observedHosts = extractDestinationHosts(context: context)
            for (destination, port) in observedHosts {
                if let matchedRule = policy.trustedDestinations.first(where: {
                    $0.action == .block && $0.matches(address: destination, port: port)
                }) {
                    let endpointLabel = port.map { "\(destination):\($0)" } ?? destination
                    let synthetic = GuardRule(
                        id: "destination-block-\(matchedRule.id)",
                        packID: "network",
                        name: "Blocked network destination",
                        description: matchedRule.note.isEmpty ? "Explicit destination restriction" : matchedRule.note,
                        category: .network,
                        severity: .critical,
                        action: .block,
                        isEnabled: true,
                        bypassesWorkspaceTrust: true,
                        nonWaivable: true,
                        requiresUserPresenceForException: false,
                        isCustom: true,
                        operations: [.network, .execute],
                        pathPatterns: []
                    )
                    matches.append(MatchedRule(
                        rule: synthetic,
                        resourceKey: endpointLabel,
                        detail: "Network destination blocked by policy: \(endpointLabel)",
                        exceptionOperation: .network
                    ))
                }
            }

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

        // Also enforce destination block policies even if the "new-public-endpoint" rule was disabled.
        let hasDestRuleAlready = matches.contains { $0.rule.id.hasPrefix("destination-block-") }
        if !hasDestRuleAlready {
            for (destination, port) in extractDestinationHosts(context: context) {
                if let matchedRule = policy.trustedDestinations.first(where: {
                    $0.action == .block && $0.matches(address: destination, port: port)
                }) {
                    let endpointLabel = port.map { "\(destination):\($0)" } ?? destination
                    let synthetic = GuardRule(
                        id: "destination-block-\(matchedRule.id)",
                        packID: "network",
                        name: "Blocked network destination",
                        description: matchedRule.note.isEmpty ? "Explicit destination restriction" : matchedRule.note,
                        category: .network,
                        severity: .critical,
                        action: .block,
                        isEnabled: true,
                        bypassesWorkspaceTrust: true,
                        nonWaivable: true,
                        requiresUserPresenceForException: false,
                        isCustom: true,
                        operations: [.network, .execute],
                        pathPatterns: []
                    )
                    matches.append(MatchedRule(
                        rule: synthetic,
                        resourceKey: endpointLabel,
                        detail: "Network destination blocked by policy: \(endpointLabel)",
                        exceptionOperation: .network
                    ))
                }
            }
        }

        return matches
    }

    private static func extractDestinationHosts(context: SecurityEvaluationContext) -> [(host: String, port: Int?)] {
        var hosts: [(String, Int?)] = []
        var seen: Set<String> = []
        if let dest = context.networkDestination, !dest.isEmpty {
            let trimmed = dest.trimmingCharacters(in: .whitespacesAndNewlines)
            if seen.insert("\(trimmed)|\(context.networkPort ?? -1)").inserted {
                hosts.append((trimmed, context.networkPort))
            }
        }
        if let cmd = context.rawCommand, cmd.contains("://") {
            let tokens = cmd.components(separatedBy: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\"'();<>")))
            for token in tokens where token.contains("://") {
                if let url = URL(string: token), let host = url.host, !host.isEmpty {
                    let key = "\(host)|\(url.port ?? -1)"
                    if seen.insert(key).inserted {
                        hosts.append((host, url.port))
                    }
                }
            }
        }
        return hosts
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
        operations: Set<RuleOperation>,
        context: SecurityEvaluationContext,
        policy: GuardPolicySnapshot,
        commandAnalysis: CommandRiskAnalysis?,
        exemptTemporaryPaths: Bool
    ) -> Bool {
        let primaryOp: RuleOperation = operations.contains(.delete) ? .delete : .write
        if isBenignStdioSinkRedirection(path: path, operation: primaryOp, context: context, commandAnalysis: commandAnalysis) {
            return false
        }
        if isLegitimateAgentBookkeeping(path: path, operation: primaryOp, context: context, commandAnalysis: commandAnalysis) {
            return false
        }
        // Scratch / temp directories are waived only for non-blocking modes.
        if exemptTemporaryPaths && ["/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"].contains(where: path.hasPrefix) {
            return false
        }
        guard context.workspacePath != nil || !policy.approvedWorkspaces.isEmpty else {
            return false
        }
        return !isInsideApprovedWorkspace(path: path, context: context, policy: policy)
    }

    static func isBenignStdioSinkRedirection(
        path: String,
        operation: RuleOperation,
        context: SecurityEvaluationContext,
        commandAnalysis: CommandRiskAnalysis? = nil
    ) -> Bool {
        guard operation == .write,
              ["/dev/null", "/dev/stdout", "/dev/stderr"].contains(path) else {
            return false
        }
        if let analysis = commandAnalysis {
            let pathOps = analysis.operationsByPath[path] ?? []
            if pathOps.contains(.delete) { return false }
            if analysis.findings.contains(where: {
                ["destructive-delete", "chmod-world-writable", "privilege-escalation"].contains($0.riskID)
                    && $0.referencedPaths.contains(where: { $0.hasPrefix("/dev/") })
            }) {
                return false
            }
        }
        if let raw = context.rawCommand?.lowercased() {
            let unsafeVerbs = ["rm ", "unlink ", "chmod ", "chown ", "ln ", "mknod "]
            if unsafeVerbs.contains(where: raw.contains),
               ["/dev/null", "/dev/stdout", "/dev/stderr"].contains(where: raw.contains) {
                return false
            }
        }
        return true
    }

    /// Context-aware classification of an agent runtime writing its own conversation/session state,
    /// strictly enforcing agent ownership, non-destructive write operation, runtime identity, and config exclusion.
    static func isLegitimateAgentBookkeeping(
        path: String,
        operation: RuleOperation,
        context: SecurityEvaluationContext,
        commandAnalysis: CommandRiskAnalysis? = nil
    ) -> Bool {
        guard operation == .write else { return false }
        if commandAnalysis != nil && context.rawCommand != nil {
            // Shell commands from inside a turn modifying ~/.gemini / ~/.claude / ~/.codex are not internal runtime bookkeeping.
            return false
        }
        if context.hookEvent == "EndpointSecurity", let actor = context.actorExecutable?.lowercased() {
            let expectedActorTokens: [String] = switch context.agent {
            case .antigravity: ["antigravity", "language_server", ".gemini", "electron", "node"]
            case .claudeCode: ["claude", "node"]
            case .codex: ["codex", "chatgpt", "node"]
            case .other: []
            }
            guard !expectedActorTokens.isEmpty, expectedActorTokens.contains(where: actor.contains) else {
                return false
            }
        }

        let canonical = ProtectedPaths.canonicalize(path, homeDirectory: context.homeDirectory)
        let lower = canonical.lowercased()
        let protectedConfigTokens = [
            "/settings.json", "/hooks.json", "/mcp_config.json", "/config.json", "/config.toml",
            "/.claude.json", "/agents.md", "/claude.md", "/skills/", "/.rules", "/rules/"
        ]
        if protectedConfigTokens.contains(where: lower.contains) {
            return false
        }

        let home = ProtectedPaths.canonicalize(context.homeDirectory.path, homeDirectory: context.homeDirectory)
        switch context.agent {
        case .antigravity:
            let base = "\(home)/.gemini/antigravity/"
            let allowedPrefixes = [
                base + "conversations/",
                base + "brain/",
                base + "annotations/",
                base + "implicit/",
                base + "conversation_summaries.db"
            ]
            return allowedPrefixes.contains(where: canonical.hasPrefix)
        case .claudeCode:
            let base = "\(home)/.claude/"
            let allowedPrefixes = [
                base + "projects/",
                base + "todos/",
                base + "plans/",
                base + "session-env/",
                base + "shell-snapshots/",
                base + "file-history/",
                base + "debug/",
                base + "statsig/",
                base + "history.jsonl"
            ]
            return allowedPrefixes.contains(where: canonical.hasPrefix)
        case .codex:
            let base = "\(home)/.codex/"
            let allowedPrefixes = [
                base + "sessions/",
                base + "archived_sessions/",
                base + "log/",
                base + "sqlite/",
                base + "tmp/",
                base + "history.jsonl"
            ]
            return allowedPrefixes.contains(where: canonical.hasPrefix)
        case .other:
            return false
        }
    }

    private static func isOSObservationSource(_ hookEvent: String) -> Bool {
        hookEvent == "SocketMonitor" || hookEvent == "EndpointSecurity" || hookEvent == "NetworkFilter"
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
        if context.hookEvent == "EndpointSecurity" { return "Endpoint Security" }
        if context.hookEvent == "NetworkFilter" { return "Network Filter" }
        if isPreExecutionHook(context.hookEvent) { return "Pre-tool hook" }
        return context.hookEvent
    }
}
