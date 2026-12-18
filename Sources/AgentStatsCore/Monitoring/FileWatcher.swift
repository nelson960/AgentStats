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
    private let onBatch: (@Sendable ([String], UInt64, UInt64) -> Void)?
    private let onDiscardedLines: @Sendable (Int) -> Void
    private let maxLineBytes = 4 * 1024 * 1024
    private let readCoalescingDelay: DispatchTimeInterval
    private var readScheduled = false
    private var discardingOversizedLine = false

    private var fileDescriptor: Int32 = -1
    private var fileSource: DispatchSourceFileSystemObject?
    private var directorySource: DispatchSourceFileSystemObject?
    private var parentRetry: DispatchWorkItem?
    private let startFromBeginning: Bool
    private let initialOffset: UInt64
    private let initialInode: UInt64?
    private var hasAttachedInitial = false
    private var currentInode: UInt64 = 0
    private var offset: UInt64 = 0
    private var lastNewlineOffset: UInt64 = 0
    private var trailingPartial = Data()
    private var isStopped = false

    public convenience init(
        fileURL: URL,
        startFromBeginning: Bool = true,
        queue: DispatchQueue = DispatchQueue(label: "com.agentstats.filetailer", qos: .userInitiated),
        readCoalescingDelay: DispatchTimeInterval = .nanoseconds(0),
        onDiscardedLines: @escaping @Sendable (Int) -> Void = { _ in },
        onLines: @escaping @Sendable ([String]) -> Void
    ) {
        self.init(
            fileURL: fileURL,
            startFromBeginning: startFromBeginning,
            initialOffset: 0,
            initialInode: nil,
            queue: queue,
            readCoalescingDelay: readCoalescingDelay,
            onDiscardedLines: onDiscardedLines,
            onLines: onLines,
            onBatch: nil
        )
    }

    public init(
        fileURL: URL,
        startFromBeginning: Bool = true,
        initialOffset: UInt64 = 0,
        initialInode: UInt64? = nil,
        queue: DispatchQueue = DispatchQueue(label: "com.agentstats.filetailer", qos: .userInitiated),
        readCoalescingDelay: DispatchTimeInterval = .nanoseconds(0),
        onDiscardedLines: @escaping @Sendable (Int) -> Void = { _ in },
        onLines: @escaping @Sendable ([String]) -> Void = { _ in },
        onBatch: (@Sendable ([String], UInt64, UInt64) -> Void)? = nil
    ) {
        self.fileURL = fileURL
        self.startFromBeginning = startFromBeginning
        self.initialOffset = initialOffset
        self.initialInode = initialInode
        self.queue = queue
        self.onLines = onLines
        self.onBatch = onBatch
        self.onDiscardedLines = onDiscardedLines
        self.readCoalescingDelay = readCoalescingDelay
        if queue.getSpecific(key: queueKey) == nil {
            queue.setSpecific(key: queueKey, value: queueID)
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
            self.parentRetry?.cancel()
            self.parentRetry = nil
            self.tearDownFileSource()
            self.tearDownDirectorySource()
        }
        if DispatchQueue.getSpecific(key: queueKey) == queueID {
            performStop()
        } else {
            queue.sync(execute: performStop)
        }
    }

    private func watchParentDirectory() {
        tearDownDirectorySource()
        let dirURL = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

        let fd = open(dirURL.path, O_EVTONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            let retry = DispatchWorkItem { [weak self] in
                guard let self, !self.isStopped else { return }
                self.parentRetry = nil
                self.watchParentDirectory()
                self.attachToFileIfPresent()
            }
            parentRetry?.cancel()
            parentRetry = retry
            queue.asyncAfter(deadline: .now() + .seconds(1), execute: retry)
            return
        }
        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .extend, .delete, .revoke],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            guard let self, !self.isStopped else { return }
            if let flags = self.directorySource?.data, !flags.intersection([.rename, .delete, .revoke]).isEmpty {
                self.watchParentDirectory()
            }
            self.attachToFileIfPresent()
        }
        source.setCancelHandler { close(fd) }
        directorySource = source
        source.resume()
    }

    private func attachToFileIfPresent() {
        if fileDescriptor >= 0 {
            var watching = stat()
            var current = stat()
            let sameFile = fstat(fileDescriptor, &watching) == 0
                && stat(fileURL.path, &current) == 0
                && watching.st_dev == current.st_dev && watching.st_ino == current.st_ino
            if sameFile {
                scheduleRead()
                return
            }
            readNewBytes()
            tearDownFileSource()
            offset = 0
            lastNewlineOffset = 0
            currentInode = 0
            trailingPartial.removeAll()
            discardingOversizedLine = false
        }

        let fd = open(fileURL.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
            close(fd)
            return
        }
        fileDescriptor = fd
        currentInode = UInt64(info.st_ino)
        if !hasAttachedInitial {
            hasAttachedInitial = true
            let size = UInt64(max(0, info.st_size))
            if initialOffset > 0 && (initialInode == nil || initialInode == currentInode) && size >= initialOffset {
                offset = initialOffset
            } else if !startFromBeginning {
                offset = size
            }
            lastNewlineOffset = offset
        }

        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .delete, .rename, .attrib],
            queue: queue
        )
        source.setEventHandler { [weak self] in
            guard let self, !self.isStopped, self.fileDescriptor == fd else { return }
            let flags = self.fileSource?.data ?? []
            if flags.contains(.delete) || flags.contains(.rename) {
                self.attachToFileIfPresent()
            } else {
                self.scheduleRead()
            }
        }
        source.setCancelHandler { close(fd) }
        fileSource = source
        source.resume()
        readNewBytes()
    }

    private func scheduleRead() {
        guard !readScheduled else { return }
        readScheduled = true
        queue.asyncAfter(deadline: .now() + readCoalescingDelay) { [weak self] in
            guard let self, !self.isStopped else { return }
            self.readScheduled = false
            self.readNewBytes()
        }
    }

    private func readNewBytes() {
        guard fileDescriptor >= 0 else { return }
        // Read the watched inode. The path can already refer to its replacement.
        let handle = FileHandle(fileDescriptor: fileDescriptor, closeOnDealloc: false)
        guard let endOffset = try? handle.seekToEnd() else { return }
        if endOffset < offset {
            // File was truncated or recreated
            offset = 0
            lastNewlineOffset = 0
            trailingPartial.removeAll()
            discardingOversizedLine = false
        }
        guard endOffset > offset else { return }

        do {
            try handle.seek(toOffset: offset)
            var keepReading = true
            while keepReading && offset < endOffset {
                try autoreleasepool {
                    let length = Int(min(endOffset - offset, 256 * 1024))
                    guard let chunk = try handle.read(upToCount: length), !chunk.isEmpty else {
                        keepReading = false
                        return
                    }
                    let chunkStartOffset = offset
                    offset += UInt64(chunk.count)
                    emitCompleteLines(from: chunk, chunkStartOffset: chunkStartOffset)
                }
            }
        } catch {
            onDiscardedLines(1)
        }
    }

    private func emitCompleteLines(from chunk: Data, chunkStartOffset: UInt64) {
        var lines: [String] = []
        var discarded = 0
        var start = chunk.startIndex
        while start < chunk.endIndex {
            let delimiter = chunk[start...].firstIndex(of: 0x0A)
            let end = delimiter ?? chunk.endIndex
            if !discardingOversizedLine {
                if trailingPartial.count + end - start > maxLineBytes {
                    discarded += 1
                    trailingPartial.removeAll()
                    discardingOversizedLine = true
                } else {
                    trailingPartial.append(chunk[start..<end])
                }
            }
            if let delimiter {
                if !discardingOversizedLine && !trailingPartial.isEmpty {
                    if let text = String(data: trailingPartial, encoding: .utf8) {
                        lines.append(text)
                    } else {
                        discarded += 1
                    }
                }
                lastNewlineOffset = chunkStartOffset + UInt64(chunk.distance(from: chunk.startIndex, to: chunk.index(after: delimiter)))
                trailingPartial.removeAll(keepingCapacity: true)
                discardingOversizedLine = false
            }
            start = delimiter == nil ? end : chunk.index(after: end)
        }
        if discarded > 0 { onDiscardedLines(discarded) }
        if !lines.isEmpty || discarded > 0 {
            if !lines.isEmpty { onLines(lines) }
            onBatch?(lines, lastNewlineOffset, currentInode)
        }
    }

    private func tearDownFileSource() {
        fileSource?.cancel()
        fileSource = nil
        fileDescriptor = -1
    }

    private func tearDownDirectorySource() {
        directorySource?.cancel()
        directorySource = nil
    }
}

/// Watches a directory (such as `~/.codex/sessions/YYYY/MM/DD/`) and tails newly modified `.jsonl` files.
public final class DirectoryJSONLMonitor: @unchecked Sendable {
    public let directoryURL: URL
    private let previousDirectories: [URL]
    private let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UUID>()
    private let queueID = UUID()
    private let onLines: @Sendable (URL, [String], Bool) -> Void

    private var tailers: [URL: JSONLTailer] = [:]
    private var resumedFiles: [URL: Date] = [:]
    private let attachmentLock = NSLock()
    private var attachedFiles: Set<URL> = []
    private var dirSource: DispatchSourceFileSystemObject?
    private var pendingTimer: DispatchSourceTimer?
    private var isStopped = false

    public init(
        directoryURL: URL,
        previousDirectories: [URL] = [],
        queue: DispatchQueue = DispatchQueue(label: "com.agentstats.dirmonitor", qos: .userInitiated),
        onLines: @escaping @Sendable (URL, [String], Bool) -> Void
    ) {
        self.directoryURL = directoryURL
        self.previousDirectories = previousDirectories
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
            self.pendingTimer?.cancel()
            self.pendingTimer = nil
            self.dirSource?.cancel()
            self.dirSource = nil
            for tailer in self.tailers.values {
                tailer.stop()
            }
            self.tailers.removeAll()
            self.attachmentLock.withLock { self.attachedFiles.removeAll() }
        }
        if DispatchQueue.getSpecific(key: queueKey) == queueID {
            performStop()
        } else {
            queue.sync(execute: performStop)
        }
    }

    /// Adds older rollouts that have been modified today. Their file dates, rather than
    /// the original date directory, determine whether their current activity is live.
    @discardableResult
    func updateResumedFiles(_ files: [(url: URL, modified: Date)]) -> Set<URL> {
        queue.async { [weak self] in
            guard let self, !self.isStopped else { return }
            self.resumedFiles = Dictionary(files.map { ($0.url, $0.modified) }, uniquingKeysWith: max)
            self.scanAndAttach()
        }
        // Never wait for a tailer on the collector's ingestion worker.
        return attachmentLock.withLock { attachedFiles }
    }

    private func watchDirectory() {
        dirSource?.cancel()
        dirSource = nil
        pendingTimer?.cancel()
        pendingTimer = nil

        let fm = FileManager.default
        if fm.fileExists(atPath: directoryURL.path) {
            let fd = open(directoryURL.path, O_EVTONLY)
            guard fd >= 0 else { return }

            let source = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: fd,
                eventMask: [.write, .extend, .rename, .delete],
                queue: queue
            )
            source.setEventHandler { [weak self] in
                guard let self, !self.isStopped else { return }
                self.scanAndAttach()
                if self.dirSource?.data.contains(.rename) == true || self.dirSource?.data.contains(.delete) == true {
                    self.watchDirectory()
                }
            }
            source.setCancelHandler { close(fd) }
            dirSource = source
            source.resume()
            return
        }

        // Target day folder doesn't exist yet: watch nearest existing ancestor + lightweight fallback check
        var candidate = directoryURL.deletingLastPathComponent()
        while candidate.path != "/" && !fm.fileExists(atPath: candidate.path) {
            candidate = candidate.deletingLastPathComponent()
        }
        if fm.fileExists(atPath: candidate.path) {
            let fd = open(candidate.path, O_EVTONLY)
            if fd >= 0 {
                let source = DispatchSource.makeFileSystemObjectSource(
                    fileDescriptor: fd,
                    eventMask: [.write, .extend, .rename, .delete],
                    queue: queue
                )
                source.setEventHandler { [weak self] in
                    guard let self, !self.isStopped else { return }
                    if FileManager.default.fileExists(atPath: self.directoryURL.path) {
                        self.scanAndAttach()
                        self.watchDirectory()
                    }
                }
                source.setCancelHandler { close(fd) }
                dirSource = source
                source.resume()
            }
        }

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1.5, repeating: 1.5)
        timer.setEventHandler { [weak self] in
            guard let self, !self.isStopped else { return }
            if FileManager.default.fileExists(atPath: self.directoryURL.path) {
                self.scanAndAttach()
                self.watchDirectory()
            }
        }
        pendingTimer = timer
        timer.resume()
    }

    private func scanAndAttach() {
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .contentModificationDateKey]
        let directoryFiles = ([directoryURL] + previousDirectories).flatMap { directory -> [(url: URL, modified: Date, archived: Bool)] in
            let contents = (try? FileManager.default.contentsOfDirectory(
                at: directory, includingPropertiesForKeys: Array(keys), options: [.skipsHiddenFiles]
            )) ?? []
            return contents.compactMap { url in
                guard url.pathExtension == "jsonl", let properties = try? url.resourceValues(forKeys: keys),
                      properties.isRegularFile == true, let modified = properties.contentModificationDate else { return nil }
                return (url, modified, directory != directoryURL)
            }
        }
        var files = Dictionary(directoryFiles.map { ($0.url, (modified: $0.modified, archived: $0.archived)) }, uniquingKeysWith: { lhs, rhs in
            (max(lhs.modified, rhs.modified), lhs.archived && rhs.archived)
        })
        for (url, modified) in resumedFiles where files[url] == nil {
            files[url] = (modified, url.deletingLastPathComponent() != directoryURL)
        }
        let desired = Dictionary(uniqueKeysWithValues: files.sorted {
            if $0.value.modified != $1.value.modified { return $0.value.modified > $1.value.modified }
            return $0.key.path > $1.key.path
        }.prefix(128).map { ($0.key, $0.value.archived) })
        for url in tailers.keys.filter({ desired[$0] == nil }) {
            tailers.removeValue(forKey: url)?.stop()
        }
        for (url, archived) in desired where tailers[url] == nil {
            let tailer = JSONLTailer(fileURL: url, startFromBeginning: true, onLines: { [weak self] lines in
                self?.onLines(url, lines, archived)
            })
            tailers[url] = tailer
            tailer.start()
        }
        attachmentLock.withLock { attachedFiles = Set(tailers.keys) }
    }
}
