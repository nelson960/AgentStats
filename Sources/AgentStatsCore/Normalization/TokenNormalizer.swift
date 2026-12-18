import Foundation

/// Persisted raw cumulative Codex `total_token_usage` snapshot used for delta/reset/fork accounting.
public struct CodexRawTokenTotals: Codable, Equatable, Sendable {
    public let inputTokens: Int
    public let cachedInputTokens: Int?
    public let cacheWriteInputTokens: Int?
    public let outputTokens: Int
    public let reasoningOutputTokens: Int?
    public let totalTokens: Int

    public init(
        inputTokens: Int,
        cachedInputTokens: Int? = nil,
        cacheWriteInputTokens: Int? = nil,
        outputTokens: Int,
        reasoningOutputTokens: Int? = nil,
        totalTokens: Int
    ) {
        self.inputTokens = inputTokens
        self.cachedInputTokens = cachedInputTokens
        self.cacheWriteInputTokens = cacheWriteInputTokens
        self.outputTokens = outputTokens
        self.reasoningOutputTokens = reasoningOutputTokens
        self.totalTokens = totalTokens
    }
}

public struct CodexWatermarkContext: Codable, Equatable, Sendable {
    public var sessionID: String
    public var cwd: String?
    public var modelProvider: String?
    public var isAuxiliary: Bool
    public var parentSessionID: String?
    public var forkedFromSessionID: String?
    public var surface: SessionSurface
    public var turnID: String?
    public var turnStartedAt: Date?
    public var modelName: String?
    public var modelEffort: String?

    public init(
        sessionID: String,
        cwd: String? = nil,
        modelProvider: String? = nil,
        isAuxiliary: Bool = false,
        parentSessionID: String? = nil,
        forkedFromSessionID: String? = nil,
        surface: SessionSurface = .unknown,
        turnID: String? = nil,
        turnStartedAt: Date? = nil,
        modelName: String? = nil,
        modelEffort: String? = nil
    ) {
        self.sessionID = sessionID
        self.cwd = cwd
        self.modelProvider = modelProvider
        self.isAuxiliary = isAuxiliary
        self.parentSessionID = parentSessionID
        self.forkedFromSessionID = forkedFromSessionID
        self.surface = surface
        self.turnID = turnID
        self.turnStartedAt = turnStartedAt
        self.modelName = modelName
        self.modelEffort = modelEffort
    }
}

/// Incremental file tail watermark stored in SQLite (`token_watermarks`) for O(appended bytes) tailing.
public struct TokenFileWatermark: Codable, Equatable, Sendable {
    public let filePath: String
    public var inode: UInt64
    public var byteOffset: UInt64
    public var lastCodexTotals: CodexRawTokenTotals?
    public var activeTurnID: String?
    public var activeTurnStartedAt: Date?
    public var forkBaselineHandled: Bool
    public var codexContext: CodexWatermarkContext?

    public init(
        filePath: String,
        inode: UInt64 = 0,
        byteOffset: UInt64 = 0,
        lastCodexTotals: CodexRawTokenTotals? = nil,
        activeTurnID: String? = nil,
        activeTurnStartedAt: Date? = nil,
        forkBaselineHandled: Bool = false,
        codexContext: CodexWatermarkContext? = nil
    ) {
        self.filePath = filePath
        self.inode = inode
        self.byteOffset = byteOffset
        self.lastCodexTotals = lastCodexTotals
        self.activeTurnID = activeTurnID
        self.activeTurnStartedAt = activeTurnStartedAt
        self.forkBaselineHandled = forkBaselineHandled
        self.codexContext = codexContext
    }

    private enum CodingKeys: String, CodingKey {
        case filePath, inode, byteOffset, lastCodexTotals, activeTurnID, activeTurnStartedAt, forkBaselineHandled, codexContext
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.filePath = try c.decode(String.self, forKey: .filePath)
        self.inode = try c.decodeIfPresent(UInt64.self, forKey: .inode) ?? 0
        self.byteOffset = try c.decodeIfPresent(UInt64.self, forKey: .byteOffset) ?? 0
        self.lastCodexTotals = try c.decodeIfPresent(CodexRawTokenTotals.self, forKey: .lastCodexTotals)
        self.activeTurnID = try c.decodeIfPresent(String.self, forKey: .activeTurnID)
        self.activeTurnStartedAt = try c.decodeIfPresent(Date.self, forKey: .activeTurnStartedAt)
        self.forkBaselineHandled = try c.decodeIfPresent(Bool.self, forKey: .forkBaselineHandled) ?? false
        self.codexContext = try c.decodeIfPresent(CodexWatermarkContext.self, forKey: .codexContext)
    }
}

/// Normalized, metadata-only observation of one model invocation and optional token usage.
/// Never carries prompt/assistant prose or monetary pricing.
public struct ParsedTokenObservation: Equatable, Sendable {
    public let agent: AgentKind
    public let sessionID: String
    public let rootSessionID: String
    public let parentSessionID: String?
    public let isSubagent: Bool
    public let forkedFromSessionID: String?
    public let surface: SessionSurface
    public let workspacePath: String?
    public let turnID: String?
    public let turnStartedAt: Date?
    public let invocationID: String
    public let dedupKey: String
    public let modelName: String?
    public let provider: String?
    public let reasoningEffort: String?
    public let startedAt: Date
    public let completedAt: Date
    public let durationMs: Double?
    public let usage: TokenUsageRecord
    public let attributionScope: TokenAttributionScope
    public let toolCallCount: Int

    public init(
        agent: AgentKind,
        sessionID: String,
        rootSessionID: String? = nil,
        parentSessionID: String? = nil,
        isSubagent: Bool = false,
        forkedFromSessionID: String? = nil,
        surface: SessionSurface = .unknown,
        workspacePath: String? = nil,
        turnID: String? = nil,
        turnStartedAt: Date? = nil,
        invocationID: String,
        dedupKey: String? = nil,
        modelName: String? = nil,
        provider: String? = nil,
        reasoningEffort: String? = nil,
        startedAt: Date,
        completedAt: Date,
        durationMs: Double? = nil,
        usage: TokenUsageRecord,
        attributionScope: TokenAttributionScope,
        toolCallCount: Int = 0
    ) {
        self.agent = agent
        self.sessionID = sessionID
        self.rootSessionID = rootSessionID ?? parentSessionID ?? sessionID
        self.parentSessionID = parentSessionID
        self.isSubagent = isSubagent
        self.forkedFromSessionID = forkedFromSessionID
        self.surface = surface
        self.workspacePath = workspacePath
        self.turnID = turnID
        self.turnStartedAt = turnStartedAt
        self.invocationID = invocationID
        self.dedupKey = dedupKey ?? "\(agent.rawValue)|\(sessionID)|\(invocationID)"
        self.modelName = modelName
        self.provider = provider
        self.reasoningEffort = reasoningEffort
        self.startedAt = startedAt
        self.completedAt = completedAt
        self.durationMs = durationMs
        self.usage = usage
        self.attributionScope = attributionScope
        self.toolCallCount = toolCallCount
    }
}

/// Provider-faithful normalizer converting raw session/transcript metadata rows into
/// `TokenUsageRecord` and `ParsedTokenObservation` without prompt leakage or double-counting.
public enum TokenNormalizer {
    // MARK: - Claude Code JSONL (`~/.claude/projects/*/*.jsonl` & `subagents/*.jsonl`)

    public static func parseClaudeJSONLLine(
        _ line: String,
        fallbackSessionID: String,
        watermark: inout TokenFileWatermark
    ) -> ParsedTokenObservation? {
        guard let data = line.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }

        let entryType = (json["type"] as? String)?.lowercased()
        let ts = AdapterHelpers.parseISO8601(json["timestamp"] as? String) ?? Date()

        if entryType == "user" {
            if let promptID = json["promptId"] as? String ?? json["uuid"] as? String {
                watermark.activeTurnID = promptID
                watermark.activeTurnStartedAt = ts
            }
            return nil
        }

        guard entryType == "assistant", let message = json["message"] as? [String: Any] else {
            return nil
        }

        let rootSession = (json["sessionId"] as? String) ?? (json["session_id"] as? String) ?? fallbackSessionID
        let isSidechain = (json["isSidechain"] as? Bool) ?? (json["is_sidechain"] as? Bool) ?? false
        let subagentID = json["agentId"] as? String
        let sessionID: String
        let parentSessionID: String?
        if isSidechain {
            let suffix = subagentID ?? fallbackSessionID
            sessionID = suffix == rootSession ? "\(rootSession)-sidechain" : suffix
            parentSessionID = rootSession
        } else {
            sessionID = rootSession
            parentSessionID = nil
        }

        let modelName = (message["model"] as? String).flatMap { $0 == "<synthetic>" ? nil : $0 }
        let requestRef = (json["requestRef"] as? String) ?? (json["requestId"] as? String)
        let messageID = message["id"] as? String
        let uuid = json["uuid"] as? String
        let invocationID = [requestRef, messageID].compactMap { $0 }.joined(separator: ":")
        let resolvedInvID = invocationID.isEmpty ? (uuid ?? UUID().uuidString) : invocationID

        let contentBlocks = message["content"] as? [[String: Any]] ?? []
        let toolUseCount = contentBlocks.reduce(into: 0) { count, block in
            if (block["type"] as? String) == "tool_use" { count += 1 }
        }
        let scope: TokenAttributionScope = switch toolUseCount {
        case 0: .conversationTurn
        case 1: .singleTool
        default: .turnBatch(toolCount: toolUseCount)
        }

        let usageDict = message["usage"] as? [String: Any]
        let usage = normalizeClaudeUsage(usageDict)

        let surface: SessionSurface = isSidechain
            ? .subagent
            : SessionSurface.fromRawMetadata(json["entrypoint"] as? String, isSubagent: false)
        let effort = (json["perTurnEffort"] as? String) ?? (json["effort"] as? String)
        let thinkingMs = json["thinkingDurationMs"] as? Double ?? (json["thinkingDurationMs"] as? Int).map(Double.init)

        let start = watermark.activeTurnStartedAt ?? ts
        let resolvedStart = (ts >= start && ts.timeIntervalSince(start) <= 1800) ? start : ts

        return ParsedTokenObservation(
            agent: .claudeCode,
            sessionID: sessionID,
            rootSessionID: rootSession,
            parentSessionID: parentSessionID,
            isSubagent: isSidechain,
            surface: surface,
            workspacePath: AdapterHelpers.normalizePath(json["cwd"] as? String),
            turnID: watermark.activeTurnID,
            turnStartedAt: watermark.activeTurnStartedAt,
            invocationID: resolvedInvID,
            dedupKey: "cl|\(sessionID)|\(requestRef ?? "")|\(messageID ?? resolvedInvID)",
            modelName: modelName,
            provider: "anthropic",
            reasoningEffort: effort,
            startedAt: resolvedStart,
            completedAt: ts,
            durationMs: thinkingMs,
            usage: usage,
            attributionScope: scope,
            toolCallCount: toolUseCount
        )
    }

    public static func normalizeClaudeUsage(_ usage: [String: Any]?) -> TokenUsageRecord {
        guard let usage else { return TokenUsageRecord(completeness: .unavailable) }
        let inputNonCached = intValue(usage["input_tokens"])
        let cachedInput = intValue(usage["cache_read_input_tokens"])
        let cacheCreate = intValue(usage["cache_creation_input_tokens"])
        let outTotal = intValue(usage["output_tokens"])
        let outDetails = usage["output_tokens_details"] as? [String: Any]
        let thinkingTokens = intValue(outDetails?["thinking_tokens"])

        guard inputNonCached != nil || cachedInput != nil || cacheCreate != nil || outTotal != nil || thinkingTokens != nil else {
            return TokenUsageRecord(completeness: .unavailable)
        }

        let outVisible: Int? = {
            guard let outTotal else { return nil }
            if let thinkingTokens { return max(0, outTotal - thinkingTokens) }
            return outTotal
        }()

        let complete = inputNonCached != nil && cachedInput != nil && cacheCreate != nil &&
            outTotal != nil && thinkingTokens != nil
        return TokenUsageRecord(
            inputNonCached: inputNonCached,
            cachedInput: cachedInput,
            cacheCreationInput: cacheCreate,
            outputVisible: outVisible,
            reasoningOutput: thinkingTokens,
            totalOutput: outTotal,
            completeness: complete ? .complete : .partial
        )
    }

    // MARK: - Codex JSONL (`token_count` events)

    public static func parseCodexTokenCount(
        payload: [String: Any],
        timestamp: Date,
        context: CodexAdapter.SessionLogContext,
        watermark: inout TokenFileWatermark,
        toolCallCountInTurn: Int = 0
    ) -> ParsedTokenObservation? {
        guard let info = payload["info"] as? [String: Any] else {
            return nil
        }

        let totDict = info["total_token_usage"] as? [String: Any]
        let lastDict = info["last_token_usage"] as? [String: Any]
        let currTotal = parseCodexRawTotals(totDict)
        let lastUsage = parseCodexRawTotals(lastDict)
        let includesReasoning = (info["last_usage_includes_reasoning"] as? Bool) ?? true
        let contextWindow = intValue(info["model_context_window"])

        let delta: CodexRawTokenTotals?
        if let currTotal {
            if let prev = watermark.lastCodexTotals {
                if currTotal == prev {
                    return nil
                }
                if currTotal.totalTokens < prev.totalTokens || currTotal.inputTokens < prev.inputTokens {
                    delta = lastUsage ?? currTotal
                } else {
                    delta = CodexRawTokenTotals(
                        inputTokens: max(0, currTotal.inputTokens - prev.inputTokens),
                        cachedInputTokens: subtractNullable(currTotal.cachedInputTokens, prev.cachedInputTokens),
                        cacheWriteInputTokens: subtractNullable(currTotal.cacheWriteInputTokens, prev.cacheWriteInputTokens),
                        outputTokens: max(0, currTotal.outputTokens - prev.outputTokens),
                        reasoningOutputTokens: subtractNullable(currTotal.reasoningOutputTokens, prev.reasoningOutputTokens),
                        totalTokens: max(0, currTotal.totalTokens - prev.totalTokens)
                    )
                }
            } else if context.forkedFromSessionID != nil && !watermark.forkBaselineHandled {
                watermark.forkBaselineHandled = true
                delta = lastUsage
            } else {
                delta = lastUsage ?? currTotal
            }
            watermark.lastCodexTotals = currTotal
        } else {
            delta = lastUsage
        }

        guard let delta else {
            guard totDict == nil && lastDict == nil else { return nil }
            return ParsedTokenObservation(
                agent: .codex,
                sessionID: context.sessionID,
                parentSessionID: context.parentSessionID,
                isSubagent: context.parentSessionID != nil || context.surface == .subagent,
                forkedFromSessionID: context.forkedFromSessionID,
                surface: context.surface,
                workspacePath: AdapterHelpers.normalizePath(context.cwd),
                turnID: context.turnID,
                invocationID: "cx-tok-\(Int64((timestamp.timeIntervalSince1970 * 1000).rounded()))",
                modelName: context.turnModel?.name,
                provider: context.modelProvider ?? "openai",
                reasoningEffort: context.turnModel?.effort,
                startedAt: timestamp,
                completedAt: timestamp,
                usage: TokenUsageRecord(contextWindowTokens: contextWindow, completeness: .unavailable),
                attributionScope: .unattributed,
                toolCallCount: 0
            )
        }

        if delta.totalTokens == 0 && delta.inputTokens == 0 && delta.outputTokens == 0 {
            return nil
        }

        let inputNonCached = max(0, delta.inputTokens - (delta.cachedInputTokens ?? 0))
        let totalOut: Int
        let visibleOut: Int?
        let reasoningOut = delta.reasoningOutputTokens
        if includesReasoning {
            totalOut = delta.outputTokens
            visibleOut = reasoningOut.map { max(0, totalOut - $0) }
        } else {
            visibleOut = delta.outputTokens
            totalOut = delta.outputTokens + (reasoningOut ?? 0)
        }

        let complete = delta.cachedInputTokens != nil && delta.cacheWriteInputTokens != nil && reasoningOut != nil
        let usage = TokenUsageRecord(
            inputNonCached: inputNonCached,
            cachedInput: delta.cachedInputTokens,
            cacheCreationInput: delta.cacheWriteInputTokens,
            outputVisible: visibleOut,
            reasoningOutput: reasoningOut,
            totalOutput: totalOut,
            contextWindowTokens: contextWindow,
            completeness: complete ? .complete : .partial
        )

        let invID = context.turnID.map { "\($0)-\(delta.totalTokens)-\(Int64((timestamp.timeIntervalSince1970 * 1000).rounded()))" }
            ?? "cx-tok-\(Int64((timestamp.timeIntervalSince1970 * 1000).rounded()))"
        let dedup = "cx|\(context.sessionID)|\(Int64((timestamp.timeIntervalSince1970 * 1000).rounded()))|\(currTotal?.totalTokens ?? delta.totalTokens)"
        let scope: TokenAttributionScope = switch toolCallCountInTurn {
        case 0: .conversationTurn
        case 1: .singleTool
        default: .turnBatch(toolCount: toolCallCountInTurn)
        }

        let turnChanged = context.turnID != nil && watermark.activeTurnID != context.turnID
        let baselineStart = turnChanged
            ? (context.turnStartedAt ?? timestamp)
            : (watermark.activeTurnStartedAt ?? context.turnStartedAt ?? timestamp)
        let resolvedStart = (timestamp >= baselineStart && timestamp.timeIntervalSince(baselineStart) <= 1800)
            ? baselineStart
            : timestamp
        if let turnID = context.turnID { watermark.activeTurnID = turnID }
        watermark.activeTurnStartedAt = timestamp

        return ParsedTokenObservation(
            agent: .codex,
            sessionID: context.sessionID,
            parentSessionID: context.parentSessionID,
            isSubagent: context.parentSessionID != nil || context.surface == .subagent,
            forkedFromSessionID: context.forkedFromSessionID,
            surface: context.surface,
            workspacePath: AdapterHelpers.normalizePath(context.cwd),
            turnID: context.turnID,
            invocationID: invID,
            dedupKey: dedup,
            modelName: context.turnModel?.name,
            provider: context.modelProvider ?? "openai",
            reasoningEffort: context.turnModel?.effort,
            startedAt: resolvedStart,
            completedAt: timestamp,
            usage: usage,
            attributionScope: scope,
            toolCallCount: toolCallCountInTurn
        )
    }

    // MARK: - Antigravity JSONL (`~/.gemini/antigravity/brain/*/.system_generated/logs/transcript.jsonl`)

    public static func parseAntigravityJSONLLine(
        _ line: String,
        conversationID: String,
        parentConversationID: String? = nil,
        watermark: inout TokenFileWatermark
    ) -> ParsedTokenObservation? {
        guard let data = line.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }

        let rowType = (json["type"] as? String)?.uppercased()
        let ts = AdapterHelpers.parseISO8601(json["created_at"] as? String)
            ?? AdapterHelpers.parseISO8601(json["timestamp"] as? String)
            ?? Date()

        if rowType == "USER_INPUT" {
            let stepIdx = intValue(json["step_index"]) ?? 0
            watermark.activeTurnID = "turn-\(stepIdx)"
            watermark.activeTurnStartedAt = ts
            return nil
        }

        guard rowType == "PLANNER_RESPONSE" else {
            return nil
        }

        let stepIdx = intValue(json["step_index"])
        let invID = stepIdx.map { "step-\($0)" } ?? (json["response_id"] as? String) ?? UUID().uuidString
        let modelName = (json["model"] as? String) ?? (json["modelName"] as? String)
        let toolCalls = json["tool_calls"] as? [Any] ?? []
        let toolCount = toolCalls.count
        let scope: TokenAttributionScope = switch toolCount {
        case 0: .conversationTurn
        case 1: .singleTool
        default: .turnBatch(toolCount: toolCount)
        }

        let inNonCached = intValue(json["input_tokens"])
        let cacheRead = intValue(json["cache_read_tokens"])
        let outTotal = intValue(json["output_tokens"])
        let usage: TokenUsageRecord
        if inNonCached == nil && cacheRead == nil && outTotal == nil {
            usage = TokenUsageRecord(completeness: .unavailable)
        } else {
            usage = TokenUsageRecord(
                inputNonCached: inNonCached,
                cachedInput: cacheRead,
                cacheCreationInput: nil,
                outputVisible: outTotal,
                reasoningOutput: nil,
                totalOutput: outTotal,
                completeness: .partial
            )
        }

        let isSub = parentConversationID != nil
        let start = watermark.activeTurnStartedAt ?? ts
        let hasSaneDuration = watermark.activeTurnStartedAt != nil && ts >= start && ts.timeIntervalSince(start) <= 1800
        let resolvedStart = hasSaneDuration ? start : ts
        let durationMs = hasSaneDuration ? ts.timeIntervalSince(resolvedStart) * 1000.0 : nil
        // Advance watermark step timestamp so multi-step turns measure per-step intervals instead of hours.
        watermark.activeTurnStartedAt = ts

        return ParsedTokenObservation(
            agent: .antigravity,
            sessionID: conversationID,
            parentSessionID: parentConversationID,
            isSubagent: isSub,
            surface: isSub ? .subagent : .desktop,
            turnID: watermark.activeTurnID,
            turnStartedAt: watermark.activeTurnStartedAt,
            invocationID: invID,
            dedupKey: "ag|\(conversationID)|\(invID)",
            modelName: modelName,
            provider: "google",
            startedAt: resolvedStart,
            completedAt: ts,
            durationMs: durationMs,
            usage: usage,
            attributionScope: scope,
            toolCallCount: toolCount
        )
    }

    // MARK: - Helpers

    private static func parseCodexRawTotals(_ dict: [String: Any]?) -> CodexRawTokenTotals? {
        guard let dict,
              let input = intValue(dict["input_tokens"]),
              let output = intValue(dict["output_tokens"]) else {
            return nil
        }
        return CodexRawTokenTotals(
            inputTokens: input,
            cachedInputTokens: intValue(dict["cached_input_tokens"]),
            cacheWriteInputTokens: intValue(dict["cache_write_input_tokens"]),
            outputTokens: output,
            reasoningOutputTokens: intValue(dict["reasoning_output_tokens"]),
            totalTokens: intValue(dict["total_tokens"]) ?? (input + output)
        )
    }

    private static func subtractNullable(_ curr: Int?, _ prev: Int?) -> Int? {
        guard let curr else { return nil }
        return max(0, curr - (prev ?? 0))
    }

    private static func intValue(_ raw: Any?) -> Int? {
        if let v = raw as? Int { return v }
        if let v = raw as? Int64 { return Int(v) }
        if let v = raw as? NSNumber { return v.intValue }
        return nil
    }
}
