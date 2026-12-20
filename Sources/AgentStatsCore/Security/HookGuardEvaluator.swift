import Foundation

public struct HookGuardOutcome: Sendable {
    public let responseAction: HarnessResponseAction
    public let annotatedEnvelope: HookEnvelope?
    public let shouldAppendToSpool: Bool

    public init(
        responseAction: HarnessResponseAction,
        annotatedEnvelope: HookEnvelope?,
        shouldAppendToSpool: Bool
    ) {
        self.responseAction = responseAction
        self.annotatedEnvelope = annotatedEnvelope
        self.shouldAppendToSpool = shouldAppendToSpool
    }
}

/// Evaluates incoming hook payloads in `event-forwarder` against versioned policy snapshots
/// and cross-process atomic exceptions, implementing separate protection failure vs monitoring handling.
public enum HookGuardEvaluator {
    public static func evaluateHook(
        agent: AgentKind,
        hookEventHint: String?,
        rawStdinData: Data,
        guardRootDirectory: URL = SecureStorage.defaultRootDirectory(),
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        observedProcessID: Int32? = nil,
        now: Date = Date(),
        requireLiveApp: Bool = true
    ) -> HookGuardOutcome {
        let isAppLive = requireLiveApp ? AppLivenessLock.isAppLive(in: guardRootDirectory) : true
        let policyStore = GuardPolicyStore(rootDirectory: guardRootDirectory)
        if policyStore.areHooksDisabled(for: agent) {
            return HookGuardOutcome(responseAction: .passThrough, annotatedEnvelope: nil, shouldAppendToSpool: false)
        }
        let markerURL = SecureStorage.guardProtectMarkerURL(root: guardRootDirectory)
        let protectMarkerExists = isAppLive && FileManager.default.fileExists(atPath: markerURL.path)

        let loadedPolicy = try? policyStore.loadValidated()
        if loadedPolicy == nil, protectMarkerExists,
           markerRequiresDenial(markerURL),
           HarnessDecisionEncoder.isPreToolHook(hookEventHint) {
            return failClosed(
                agent: agent, hookEvent: hookEventHint, now: now,
                rule: "guard-policy-corrupt", reason: "Guard policy snapshot is missing or invalid in fail-closed Protect mode"
            )
        }
        var policy = loadedPolicy ?? GuardPolicySnapshot.defaultPolicy()

        // Never block or interfere when the AgentStats app is not running (quit, force-quit, or crash).
        if !isAppLive {
            policy.mode = .monitor
            policy.blockedSessions = []
            policy.readOnlySessions = []
            policy.protectionFailMode = .failOpen
        }

        guard rawStdinData.count <= 262_144,
              let payload = try? JSONSerialization.jsonObject(with: rawStdinData) as? [String: Any],
              let normalizedRaw = EventNormalizer.normalize(agent: agent, hookEventHint: hookEventHint, json: payload, receivedAt: now),
              !HarnessDecisionEncoder.isPreToolHook(hookEventHint) || normalizedRaw.phase == .toolStart
        else {
            // Malformed hook payload failure handling depends on whether live Protect fail-closed is active.
            if isAppLive,
               policy.effectiveProtectionActive,
               policy.effectiveFailMode == .failClosed,
               HarnessDecisionEncoder.isPreToolHook(hookEventHint)
            {
                return failClosed(
                    agent: agent, hookEvent: hookEventHint, now: now,
                    rule: "guard-payload-unreadable", reason: "Unable to parse pre-tool hook payload in fail-closed Protect mode"
                )
            }
            return HookGuardOutcome(responseAction: .passThrough, annotatedEnvelope: nil, shouldAppendToSpool: false)
        }
        // Explicitly ignore any agent-supplied self-authorization claim (`approved`, `bypassGuard`, etc.);
        // authorization derives from the local policy and scoped exception store.
        let normalized = normalizedRaw.withObservedProcess(observedProcessID)

        var evalContext = SecurityEvaluationContext.from(envelope: normalized, homeDirectory: homeDirectory)
        // Extract full untruncated command or paths from raw JSON so long commands cannot push risky flags past truncation.
        do {
            let fullFields = extractRawHookFields(from: payload, agent: agent, toolName: evalContext.toolName)
            var mergedPaths = evalContext.targetPaths
            for p in fullFields.paths where !p.isEmpty && !mergedPaths.contains(p) {
                mergedPaths.append(p)
            }
            evalContext = SecurityEvaluationContext(
                agent: evalContext.agent,
                sessionID: evalContext.sessionID,
                hookEvent: evalContext.hookEvent,
                operation: evalContext.operation,
                toolName: evalContext.toolName,
                workspacePath: evalContext.workspacePath,
                targetPaths: mergedPaths,
                rawCommand: fullFields.command ?? evalContext.rawCommand,
                formattedCommand: evalContext.formattedCommand,
                mcpServer: evalContext.mcpServer,
                mcpTool: evalContext.mcpTool,
                networkDestination: evalContext.networkDestination,
                eventID: evalContext.eventID,
                timestamp: evalContext.timestamp,
                homeDirectory: homeDirectory
            )
        }

        let exceptionStore = ExceptionStore(rootDirectory: guardRootDirectory)
        let (finalResult, incident) = SecurityRuleEngine.evaluate(
            context: evalContext,
            policy: policy,
            consumeExceptionsAtomic: { requirements in
                exceptionStore.consumeMatchingExceptionsAtomic(
                    requirements,
                    agent: evalContext.agent,
                    sessionID: evalContext.sessionID,
                    workspacePath: evalContext.workspacePath,
                    homeDirectory: homeDirectory,
                    now: now
                )
            }
        )

        var decisionIncident = finalResult.isDenied || finalResult.matchedExceptionID != nil ? incident : nil
        if var value = decisionIncident {
            let resource = value.resourceKey.map { SecretRedactor.redact($0, maxLength: 1024) }
            if resource != value.resourceKey { value.exceptionOperation = nil }
            value.resourceKey = resource
            value.summary = SecretRedactor.redact(value.summary, maxLength: 1024)
            decisionIncident = value
        }
        let denialReason: String?
        if case .deny(let reason, _) = finalResult.responseAction {
            denialReason = SecretRedactor.redact(reason, maxLength: 180)
        } else {
            denialReason = nil
        }
        let annotated: HookEnvelope
        if let decisionIncident {
            annotated = normalized.withSecurityAnnotation(
                denialReason: denialReason,
                isDenied: finalResult.isDenied,
                incident: decisionIncident
            )
        } else {
            annotated = normalized
        }

        let shouldSpool = isAppLive && (!policy.isMonitoringPaused || finalResult.isDenied)
        return HookGuardOutcome(
            responseAction: finalResult.responseAction,
            annotatedEnvelope: annotated,
            shouldAppendToSpool: shouldSpool
        )
    }

    private static func failClosed(agent: AgentKind, hookEvent: String?, now: Date, rule: String, reason: String) -> HookGuardOutcome {
        let envelope = HookEnvelope(
            receivedAt: now, agent: agent, hookEvent: hookEvent ?? "PreToolUse", phase: .toolStart,
            sessionID: "guard", toolName: "Guard", activeTitle: "Checking hook request",
            completedTitle: "Guard declined hook request", summary: reason, errorMessage: reason,
            isInterrupt: true, securityBlocked: true, securityRuleID: rule, securityIncidentID: UUID().uuidString
        )
        return HookGuardOutcome(responseAction: .deny(reason: reason, ruleID: rule),
                                annotatedEnvelope: envelope, shouldAppendToSpool: true)
    }

    private static func markerRequiresDenial(_ markerURL: URL) -> Bool {
        guard let data = try? SecureStorage.readUserFile(markerURL, maximumBytes: 4096),
              let text = String(data: data, encoding: .utf8) else { return true }
        let fields = text.split(separator: "\n")
        return !fields.contains("failMode=fail_open")
    }

    private static func extractRawHookFields(
        from obj: [String: Any], agent: AgentKind, toolName: String
    ) -> (command: String?, paths: [String]) {
        let toolInput = AdapterHelpers.hookToolInput(obj, agent: agent, toolName: toolName, forGuard: true)
        let command = AdapterHelpers.commandValue(toolInput) ?? (obj["command"] as? String)

        var paths: [String] = []
        for key in ["file_path", "path", "TargetFile", "AbsolutePath", "target_file", "destination_path"] {
            if let p = (toolInput[key] as? String) ?? (obj[key] as? String), !p.isEmpty {
                paths.append(p)
            }
        }
        return (command, paths)
    }
}
