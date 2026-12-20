import Foundation

/// Bounded root-extension journal. Sequence numbers are allocated by the caller per UID.
/// Only the authenticated user's observations and eviction boundary are returned.
public struct UserObservationBuffer<Value: Sendable>: Sendable {
    private struct Entry: Sendable {
        let userID: UInt32
        let sequence: UInt64
        let value: Value
    }

    private let capacity: Int
    private var entries: [Entry] = []
    private var oldest = 0
    private var droppedThrough: [UInt32: UInt64] = [:]

    public init(capacity: Int) {
        precondition(capacity > 0)
        self.capacity = capacity
    }

    public mutating func append(_ value: Value, for userID: UInt32, sequence: UInt64) {
        guard userID != 0 else { return }
        let entry = Entry(userID: userID, sequence: sequence, value: value)
        if entries.count == capacity {
            let evicted = entries[oldest]
            droppedThrough[evicted.userID] = max(droppedThrough[evicted.userID] ?? 0, evicted.sequence)
            entries[oldest] = entry
            oldest = (oldest + 1) % capacity
        } else {
            entries.append(entry)
        }
    }

    public func observations(for userID: UInt32, since sequence: UInt64) -> [Value] {
        (0..<entries.count).compactMap { offset in
            let entry = entries[(oldest + offset) % capacity]
            return entry.userID == userID && entry.sequence > sequence ? entry.value : nil
        }
    }

    public func recent(for userID: UInt32, limit: Int) -> [Value] {
        Array((0..<entries.count).reversed().lazy.map { entries[(oldest + $0) % capacity] }
            .filter { $0.userID == userID }.prefix(limit).map(\.value))
    }

    public func droppedBefore(for userID: UInt32, since sequence: UInt64) -> UInt64? {
        guard let dropped = droppedThrough[userID], sequence < dropped else { return nil }
        return dropped &+ 1
    }
}
