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

/// Event-driven macOS 14+ Core Audio process HAL observer.
/// Tracks active audio input/output streams per PID without microphone permission or audio samples.
public final class CoreAudioMonitor: @unchecked Sendable {
    private struct AudioProcessState: Equatable {
        let bundleID: String?
        let isRunningInput: Bool
        let isRunningOutput: Bool
    }

    private let lock = NSLock()
    private let ownPID = ProcessInfo.processInfo.processIdentifier
    private var previousByPID: [Int32: AudioProcessState] = [:]
    private var observedProcessObjectIDs: [AudioObjectID] = []
    private var isStarted = false
    private var onChangeCallback: (() -> Void)?

    public init() {}

    deinit {
        stop()
    }

    public func start(onChange: (@Sendable () -> Void)? = nil) {
        lock.lock()
        guard !isStarted else {
            lock.unlock()
            return
        }
        isStarted = true
        onChangeCallback = onChange
        lock.unlock()

        if #available(macOS 14.0, *) {
            var addr = AudioObjectPropertyAddress(
                mSelector: kAudioHardwarePropertyProcessObjectList,
                mScope: kAudioObjectPropertyScopeGlobal,
                mElement: kAudioObjectPropertyElementMain
            )
            AudioObjectAddPropertyListenerBlock(
                AudioObjectID(kAudioObjectSystemObject),
                &addr,
                DispatchQueue.global(qos: .utility)
            ) { [weak self] _, _ in
                self?.notifyChange()
            }
            refreshProcessListeners()
        }
    }

    public func stop() {
        lock.lock()
        guard isStarted else {
            lock.unlock()
            return
        }
        isStarted = false
        onChangeCallback = nil
        observedProcessObjectIDs.removeAll()
        previousByPID.removeAll()
        lock.unlock()
    }

    private func notifyChange() {
        refreshProcessListeners()
        let cb = lock.withLock { onChangeCallback }
        cb?()
    }

    private func refreshProcessListeners() {
        guard #available(macOS 14.0, *) else { return }
        let ids = currentAudioProcessObjectIDs()
        lock.withLock {
            let newSet = Set(ids)
            let oldSet = Set(observedProcessObjectIDs)
            guard newSet != oldSet else { return }
            observedProcessObjectIDs = ids
        }
    }

    /// Samples current audio HAL process states and emits transitions attributed to active agent PIDs.
    public func sampleTransitions(
        agentByPID: [Int32: AgentKind],
        now: Date = Date()
    ) -> [OSAudioObservation] {
        guard #available(macOS 14.0, *) else { return [] }
        let current = readCurrentAudioStates(excludingPID: ownPID)

        return lock.withLock {
            var transitions: [OSAudioObservation] = []
            for (pid, state) in current {
                guard agentByPID[pid] != nil else { continue }
                let prev = previousByPID[pid]
                if state.isRunningInput && prev?.isRunningInput != true {
                    transitions.append(OSAudioObservation(
                        pid: pid,
                        bundleID: state.bundleID,
                        direction: .input,
                        isRunning: true,
                        timestamp: now
                    ))
                }
                if state.isRunningOutput && prev?.isRunningOutput != true {
                    transitions.append(OSAudioObservation(
                        pid: pid,
                        bundleID: state.bundleID,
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
    private func currentAudioProcessObjectIDs() -> [AudioObjectID] {
        var addr = AudioObjectPropertyAddress(
            mSelector: kAudioHardwarePropertyProcessObjectList,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var size: UInt32 = 0
        guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size) == noErr,
              size > 0 else {
            return []
        }
        let count = Int(size) / MemoryLayout<AudioObjectID>.size
        var ids = [AudioObjectID](repeating: 0, count: count)
        guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size, &ids) == noErr else {
            return []
        }
        return ids
    }

    @available(macOS 14.0, *)
    private func readCurrentAudioStates(excludingPID: Int32) -> [Int32: AudioProcessState] {
        var result: [Int32: AudioProcessState] = [:]
        for objID in currentAudioProcessObjectIDs() {
            var pidAddr = AudioObjectPropertyAddress(
                mSelector: kAudioProcessPropertyPID,
                mScope: kAudioObjectPropertyScopeGlobal,
                mElement: kAudioObjectPropertyElementMain
            )
            var pid: pid_t = 0
            var pidSize = UInt32(MemoryLayout<pid_t>.size)
            guard AudioObjectGetPropertyData(objID, &pidAddr, 0, nil, &pidSize, &pid) == noErr,
                  pid > 0, pid != excludingPID else {
                continue
            }

            let isInput = readBoolProperty(objID, selector: kAudioProcessPropertyIsRunningInput)
            let isOutput = readBoolProperty(objID, selector: kAudioProcessPropertyIsRunningOutput)
            guard isInput || isOutput else { continue }

            let bundleID = readStringProperty(objID, selector: kAudioProcessPropertyBundleID)
            result[pid] = AudioProcessState(bundleID: bundleID, isRunningInput: isInput, isRunningOutput: isOutput)
        }
        return result
    }

    @available(macOS 14.0, *)
    private func readBoolProperty(_ objID: AudioObjectID, selector: AudioObjectPropertySelector) -> Bool {
        var addr = AudioObjectPropertyAddress(
            mSelector: selector,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var value: UInt32 = 0
        var size = UInt32(MemoryLayout<UInt32>.size)
        guard AudioObjectGetPropertyData(objID, &addr, 0, nil, &size, &value) == noErr else {
            return false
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
