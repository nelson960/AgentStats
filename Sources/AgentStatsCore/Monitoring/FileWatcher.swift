import Foundation
import Darwin

/// Tails an append-only JSONL file using `DispatchSource` with byte-offset tracking,
/// partial-line buffering, and automatic recovery across file creation or rotation.
public final class JSONLTailer: @unchecked Sendable {
    public let fileURL: URL
    private let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UUID>()
    private let queueID = UUID()
    private let onLines: @Sendable ([String]) -> Void

    private var fileDescriptor: Int32 = -1
    private var fileSource: DispatchSourceFileSystemObject?
    private var directoryDescriptor: Int32 = -1
    private var directorySource: DispatchSourceFileSystemObject?
    private var offset: UInt64 = 0
    private var trailingPartial = Data()
    private var isStopped = false

    public init(
        fileURL: URL,
        startFromBeginning: Bool = true,
        queue: DispatchQueue = DispatchQueue(label: "com.agentstats.filetailer", qos: .utility),
        onLines: @escaping @Sendable ([String]) -> Void
    ) {
        self.fileURL = fileURL
        self.queue = queue
        self.onLines = onLines
        if queue.getSpecific(key: queueKey) == nil {
            queue.setSpecific(key: queueKey, value: queueID)
        }
        if !startFromBeginning,
           let attrs = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
           let size = attrs[.size] as? NSNumber {
            self.offset = size.uint64Value
        }
    }

    deinit {
        stop()
    }

    public func start() {
        queue.async { [weak self] in
            guard let self, !self.isStopped else { return }
            self.watchParentDirectory()
            self.attachToFileIfPresent()
        }
    }

    public func stop() {
        let performStop = {
            guard !self.isStopped else { return }
            self.isStopped = true
            self.tearDownFileSource()
            self.tearDownDirectorySource()
        }
        if DispatchQueue.getSpecific(key: queueKey) == queue.getSpecific(key: queueKey),
           queue.getSpecific(key: queueKey) != nil {
            performStop()
        } else {
            queue.sync(execute: performStop)
        }
    }

    private func watchParentDirectory() {
        tearDownDirectorySource()
        let dirURL = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

        let fd = open(dirURL.path, O_EVTONLY)
        guard fd >= 0 else { return }
        directoryDescriptor = fd

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .extend],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            guard let self, !self.isStopped else { return }
            if self.fileSource == nil {
                self.attachToFileIfPresent()
            } else {
                self.readNewBytes()
            }
        }
        source.setCancelHandler { [weak self] in
            if let fd = self?.directoryDescriptor, fd >= 0 {
                close(fd)
                self?.directoryDescriptor = -1
            }
        }
        directorySource = source
        source.resume()
    }

    private func attachToFileIfPresent() {
        tearDownFileSource()
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return }

        let fd = open(fileURL.path, O_EVTONLY)
        guard fd >= 0 else { return }
        fileDescriptor = fd

        readNewBytes()

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .delete, .rename, .attrib],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            guard let self, !self.isStopped else { return }
            let flags = source.data
            if flags.contains(.delete) || flags.contains(.rename) {
                self.readNewBytes()
                self.offset = 0
                self.trailingPartial.removeAll()
                self.tearDownFileSource()
                self.attachToFileIfPresent()
            } else {
                self.readNewBytes()
            }
        }
        source.setCancelHandler { [weak self] in
            if let fd = self?.fileDescriptor, fd >= 0 {
                close(fd)
                self?.fileDescriptor = -1
            }
        }
        fileSource = source
        source.resume()
    }

    private func readNewBytes() {
        guard let handle = try? FileHandle(forReadingFrom: fileURL) else { return }
        defer { try? handle.close() }

        let endOffset = (try? handle.seekToEnd()) ?? 0
        if endOffset < offset {
            // File was truncated or recreated
            offset = 0
            trailingPartial.removeAll()
        }
        guard endOffset > offset else { return }

        do {
            try handle.seek(toOffset: offset)
            let chunk = try handle.readToEnd() ?? Data()
            offset += UInt64(chunk.count)
            guard !chunk.isEmpty else { return }
            emitCompleteLines(from: chunk)
        } catch {
            return
        }
    }

    private func emitCompleteLines(from chunk: Data) {
        var buffer = trailingPartial
        buffer.append(chunk)
        trailingPartial.removeAll()

        var lines: [String] = []
        var lineStart = buffer.startIndex
        let newline: UInt8 = 0x0A

        while let nlIndex = buffer[lineStart...].firstIndex(of: newline) {
            let lineData = buffer[lineStart..<nlIndex]
            if !lineData.isEmpty, let text = String(data: lineData, encoding: .utf8) {
                let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    lines.append(trimmed)
                }
            }
            lineStart = buffer.index(after: nlIndex)
        }

        if lineStart < buffer.endIndex {
            trailingPartial = Data(buffer[lineStart...])
        }

        if !lines.isEmpty {
            onLines(lines)
        }
    }

    private func tearDownFileSource() {
        fileSource?.cancel()
        fileSource = nil
    }

    private func tearDownDirectorySource() {
        directorySource?.cancel()
        directorySource = nil
    }
}

/// Watches a directory (such as `~/.codex/sessions/YYYY/MM/DD/`) and tails newly modified `.jsonl` files.
public final class DirectoryJSONLMonitor: @unchecked Sendable {
    public let directoryURL: URL
    private let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UUID>()
    private let queueID = UUID()
    private let onLines: @Sendable (URL, [String]) -> Void

    private var tailers: [URL: JSONLTailer] = [:]
    private var dirDescriptor: Int32 = -1
    private var dirSource: DispatchSourceFileSystemObject?
    private var isStopped = false

    public init(
        directoryURL: URL,
        queue: DispatchQueue = DispatchQueue(label: "com.agentstats.dirmonitor", qos: .utility),
        onLines: @escaping @Sendable (URL, [String]) -> Void
    ) {
        self.directoryURL = directoryURL
        self.queue = queue
        self.onLines = onLines
        queue.setSpecific(key: queueKey, value: queueID)
    }

    deinit {
        stop()
    }

    public func start() {
        queue.async { [weak self] in
            guard let self, !self.isStopped else { return }
            self.scanAndAttach()
            self.watchDirectory()
        }
    }

    public func stop() {
        let performStop = {
            guard !self.isStopped else { return }
            self.isStopped = true
            self.dirSource?.cancel()
            self.dirSource = nil
            for tailer in self.tailers.values {
                tailer.stop()
            }
            self.tailers.removeAll()
        }
        if DispatchQueue.getSpecific(key: queueKey) == queueID {
            performStop()
        } else {
            queue.sync(execute: performStop)
        }
    }

    private func watchDirectory() {
        guard FileManager.default.fileExists(atPath: directoryURL.path) else { return }
        let fd = open(directoryURL.path, O_EVTONLY)
        guard fd >= 0 else { return }
        dirDescriptor = fd

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .rename],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            guard let self, !self.isStopped else { return }
            self.scanAndAttach()
        }
        source.setCancelHandler { [weak self] in
            if let fd = self?.dirDescriptor, fd >= 0 {
                close(fd)
                self?.dirDescriptor = -1
            }
        }
        dirSource = source
        source.resume()
    }

    private func scanAndAttach() {
        guard let contents = try? FileManager.default.contentsOfDirectory(
            at: directoryURL,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }

        for url in contents where url.pathExtension == "jsonl" {
            if tailers[url] == nil {
                let tailer = JSONLTailer(fileURL: url, startFromBeginning: true) { [weak self] lines in
                    self?.onLines(url, lines)
                }
                tailers[url] = tailer
                tailer.start()
            }
        }
    }
}
