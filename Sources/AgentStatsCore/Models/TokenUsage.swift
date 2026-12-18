import Foundation

/// Indicates how completely token counters were reported for a session, turn, or invocation.
public enum TokenCompleteness: String, Codable, Equatable, Sendable {
    /// Every applicable bucket for the provider/tree reported numeric counts.
    case complete
    /// One or more applicable fields or descendant subagents reported unavailable (`nil`) counts.
    case partial
    /// No token counts were reported for this scope.
    case unavailable
}

/// Explicitly constrains token usage attribution to the granularity actually reported by the agent.
/// Never fabricate per-tool splits across multi-tool turns.
public enum TokenAttributionScope: Codable, Equatable, Sendable {
    case singleTool
    case turnBatch(toolCount: Int)
    case conversationTurn
    case unattributed
}

/// Provider-neutral, non-overlapping token usage container.
/// Unavailable metrics stay `nil` (never zero-coerced); monetary cost is never computed.
public struct TokenUsageRecord: Codable, Equatable, Sendable {
    public let inputNonCached: Int?
    public let cachedInput: Int?
    public let cacheCreationInput: Int?
    public let outputVisible: Int?
    public let reasoningOutput: Int?
    public let totalOutput: Int?
    public let contextWindowTokens: Int?
    public let completeness: TokenCompleteness

    public init(
        inputNonCached: Int? = nil,
        cachedInput: Int? = nil,
        cacheCreationInput: Int? = nil,
        outputVisible: Int? = nil,
        reasoningOutput: Int? = nil,
        totalOutput: Int? = nil,
        contextWindowTokens: Int? = nil,
        completeness: TokenCompleteness? = nil
    ) {
        self.inputNonCached = inputNonCached.map { max(0, $0) }
        self.cachedInput = cachedInput.map { max(0, $0) }
        self.cacheCreationInput = cacheCreationInput.map { max(0, $0) }
        self.outputVisible = outputVisible.map { max(0, $0) }
        self.reasoningOutput = reasoningOutput.map { max(0, $0) }
        if let totalOutput {
            self.totalOutput = max(0, totalOutput)
        } else {
            self.totalOutput = Self.sumNullable(self.outputVisible, self.reasoningOutput)
        }
        self.contextWindowTokens = contextWindowTokens.map { max(0, $0) }
        self.completeness = completeness ?? Self.inferCompleteness(
            inputNonCached: self.inputNonCached,
            cachedInput: self.cachedInput,
            cacheCreationInput: self.cacheCreationInput,
            outputVisible: self.outputVisible,
            reasoningOutput: self.reasoningOutput,
            totalOutput: self.totalOutput
        )
    }

    /// Total known input + output tokens, returning `nil` if all buckets are unavailable.
    public var knownTotalTokens: Int? {
        let totalIn = Self.sumNullable(Self.sumNullable(inputNonCached, cachedInput), cacheCreationInput)
        return Self.sumNullable(totalIn, totalOutput)
    }

    /// Combines two nullable token counts preserving `nil` when both operands are `nil`.
    public static func sumNullable(_ lhs: Int?, _ rhs: Int?) -> Int? {
        guard lhs != nil || rhs != nil else { return nil }
        return (lhs ?? 0) + (rhs ?? 0)
    }

    /// Combines multiple token records across turns, invocations, or recursive descendant subagents.
    /// Evaluates completeness across all applicable fields without fabricating unavailable metrics.
    public static func combine(_ records: [TokenUsageRecord]) -> TokenUsageRecord {
        guard !records.isEmpty else {
            return TokenUsageRecord(completeness: .unavailable)
        }
        var inNonCached: Int?
        var cachedIn: Int?
        var cacheCreate: Int?
        var outVis: Int?
        var reasonOut: Int?
        var totOut: Int?
        var latestContextWindow: Int?
        var anyNonComplete = false

        for record in records {
            inNonCached = sumNullable(inNonCached, record.inputNonCached)
            cachedIn = sumNullable(cachedIn, record.cachedInput)
            cacheCreate = sumNullable(cacheCreate, record.cacheCreationInput)
            outVis = sumNullable(outVis, record.outputVisible)
            reasonOut = sumNullable(reasonOut, record.reasoningOutput)
            totOut = sumNullable(totOut, record.totalOutput)
            if let ctx = record.contextWindowTokens {
                latestContextWindow = ctx
            }
            if record.completeness != .complete {
                anyNonComplete = true
            }
        }

        let anyPresent = [inNonCached, cachedIn, cacheCreate, outVis, reasonOut, totOut].contains { $0 != nil }
        let mixedFields = records.contains { rec in
            (inNonCached != nil && rec.inputNonCached == nil) ||
            (cachedIn != nil && rec.cachedInput == nil) ||
            (cacheCreate != nil && rec.cacheCreationInput == nil) ||
            (outVis != nil && rec.outputVisible == nil) ||
            (reasonOut != nil && rec.reasoningOutput == nil) ||
            (totOut != nil && rec.totalOutput == nil)
        }
        let finalCompleteness: TokenCompleteness
        if !anyPresent {
            finalCompleteness = .unavailable
        } else if anyNonComplete || mixedFields {
            finalCompleteness = .partial
        } else {
            finalCompleteness = .complete
        }

        return TokenUsageRecord(
            inputNonCached: inNonCached,
            cachedInput: cachedIn,
            cacheCreationInput: cacheCreate,
            outputVisible: outVis,
            reasoningOutput: reasonOut,
            totalOutput: totOut,
            contextWindowTokens: latestContextWindow,
            completeness: finalCompleteness
        )
    }

    private static func inferCompleteness(
        inputNonCached: Int?,
        cachedInput: Int?,
        cacheCreationInput: Int?,
        outputVisible: Int?,
        reasoningOutput: Int?,
        totalOutput: Int?
    ) -> TokenCompleteness {
        let fields = [inputNonCached, cachedInput, cacheCreationInput, outputVisible, reasoningOutput, totalOutput]
        guard fields.contains(where: { $0 != nil }) else {
            return .unavailable
        }
        if inputNonCached != nil && cachedInput != nil && cacheCreationInput != nil &&
            outputVisible != nil && reasoningOutput != nil {
            return .complete
        }
        return .partial
    }
}
