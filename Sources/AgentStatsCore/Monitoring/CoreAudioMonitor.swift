import CoreAudio
import Foundation

public enum AudioIODirection: String, Codable, Equatable, Sendable {
    case input
    case output

    public var displayTitle: String {
        switch self {
        case .input: return "Audio input active"
        case .output: return "Audio output active"
        }
    }

    public var detailLabel: String {
        switch self {
        case .input: return "Active audio input stream (Core Audio HAL)"
        case .output: return "Active audio output stream (Core Audio HAL)"
        }
    }
}

public struct OSAudioObservation: Codable, Equatable, Sendable, Identifiable {
    public var id: String { "\(Int64(timestamp.timeIntervalSince1970 * 1000))-\(pid)-\(direction.rawValue)-\(isRunning)" }
    public let pid: Int32
    public let bundleID: String?
    public let direction: AudioIODirection
    public let isRunning: Bool
    public let timestamp: Date

    public init(
        pid: Int32,
        bundleID: String? = nil,
        direction: AudioIODirection,
        isRunning: Bool,
        timestamp: Date = Date()
    ) {
        self.pid = pid
        self.bundleID = bundleID
        self.direction = direction
        self.isRunning = isRunning
        self.timestamp = timestamp
    }
}

/// Samples Core Audio process stream state alongside the existing process monitor.
/// Records observed stream starts without microphone permission or audio samples.
public final class CoreAudioMonitor: @unchecked Sendable {
    private struct AudioProcessState {
        let objectID: AudioObjectID
        let isRunningInput: Bool?
        let isRunningOutput: Bool?
    }

    private let lock = NSLock()
    private let ownPID = ProcessInfo.processInfo.processIdentifier
    private var previousByPID: [Int32: AudioProcessState] = [:]

    public init() {}

    /// Audio clients can start and stop streams while remaining in the HAL process list.
    public func sampleTransitions(
        agentByPID: [Int32: AgentKind],
        now: Date = Date()
    ) -> [OSAudioObservation] {
        guard #available(macOS 14.0, *) else { return [] }
        return lock.withLock {
            previousByPID = previousByPID.filter { agentByPID[$0.key] != nil }
            guard !agentByPID.isEmpty, let objectIDs = currentAudioProcessObjectIDs() else { return [] }

            var current: [Int32: AudioProcessState] = [:]
            var transitions: [OSAudioObservation] = []
            for objectID in objectIDs {
                guard let pid = readPID(objectID), pid != ownPID, agentByPID[pid] != nil else { continue }
                let previous = previousByPID[pid].flatMap { $0.objectID == objectID ? $0 : nil }
                let input = readBoolProperty(objectID, selector: kAudioProcessPropertyIsRunningInput) ?? previous?.isRunningInput
                let output = readBoolProperty(objectID, selector: kAudioProcessPropertyIsRunningOutput) ?? previous?.isRunningOutput
                current[pid] = AudioProcessState(objectID: objectID, isRunningInput: input, isRunningOutput: output)
                let startedInput = input == true && previous?.isRunningInput != true
                let startedOutput = output == true && previous?.isRunningOutput != true
                guard startedInput || startedOutput else { continue }
                let bundleID = readStringProperty(objectID, selector: kAudioProcessPropertyBundleID)
                if startedInput {
                    transitions.append(OSAudioObservation(
                        pid: pid,
                        bundleID: bundleID,
                        direction: .input,
                        isRunning: true,
                        timestamp: now
                    ))
                }
                if startedOutput {
                    transitions.append(OSAudioObservation(
                        pid: pid,
                        bundleID: bundleID,
                        direction: .output,
                        isRunning: true,
                        timestamp: now
                    ))
                }
            }
            previousByPID = current
            return transitions
        }
    }

    @available(macOS 14.0, *)
    private func currentAudioProcessObjectIDs() -> [AudioObjectID]? {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyProcessObjectList,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size) == noErr else { return nil }
        guard size > 0 else { return [] }
        let count = Int(size) / MemoryLayout<AudioObjectID>.size
        var ids = [AudioObjectID](repeating: 0, count: count)
        guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size, &ids) == noErr else {
            return nil
        }
        return Array(ids.prefix(Int(size) / MemoryLayout<AudioObjectID>.size))
    }

    @available(macOS 14.0, *)
    private func readPID(_ objectID: AudioObjectID) -> pid_t? {
        var address = AudioObjectPropertyAddress(
            mSelector: kAudioProcessPropertyPID,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var pid: pid_t = 0
        var size = UInt32(MemoryLayout<pid_t>.size)
        guard AudioObjectGetPropertyData(objectID, &address, 0, nil, &size, &pid) == noErr,
              pid > 0 else { return nil }
        return pid
    }

    @available(macOS 14.0, *)
    private func readBoolProperty(_ objID: AudioObjectID, selector: AudioObjectPropertySelector) -> Bool? {
        var addr = AudioObjectPropertyAddress(
            mSelector: selector,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var value: UInt32 = 0
        var size = UInt32(MemoryLayout<UInt32>.size)
        guard AudioObjectGetPropertyData(objID, &addr, 0, nil, &size, &value) == noErr else {
            return nil
        }
        return value != 0
    }

    @available(macOS 14.0, *)
    private func readStringProperty(_ objID: AudioObjectID, selector: AudioObjectPropertySelector) -> String? {
        var addr = AudioObjectPropertyAddress(
            mSelector: selector,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var cfStr: Unmanaged<CFString>?
        var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
        let status = withUnsafeMutablePointer(to: &cfStr) { ptr in
            AudioObjectGetPropertyData(objID, &addr, 0, nil, &size, ptr)
        }
        guard status == noErr, let cfStr else { return nil }
        let str = cfStr.takeRetainedValue() as String
        return str.isEmpty ? nil : str
    }
}
