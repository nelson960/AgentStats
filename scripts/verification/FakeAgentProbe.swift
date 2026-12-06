import Foundation
import Darwin

// Standalone deterministic verification probe used by accuracy/differential tests
// and scripts/verify_accuracy.sh. Never included in AgentStats.app bundle.

struct ProbeOptions {
    var mode: String = "idle"
    var value: Double = 0
    var durationMs: Int = 2000
    var readyFile: String?
    var reportFile: String?
    var workFile: String?
    var remainingDepth: Int = 0
    var leafCPUBurn: Bool = false

    static func parse(_ args: [String]) -> ProbeOptions {
        var opts = ProbeOptions()
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--mode":
                if i + 1 < args.count { opts.mode = args[i + 1]; i += 1 }
            case "--value":
                if i + 1 < args.count { opts.value = Double(args[i + 1]) ?? 0; i += 1 }
            case "--duration-ms":
                if i + 1 < args.count { opts.durationMs = Int(args[i + 1]) ?? 2000; i += 1 }
            case "--ready-file":
                if i + 1 < args.count { opts.readyFile = args[i + 1]; i += 1 }
            case "--report-file":
                if i + 1 < args.count { opts.reportFile = args[i + 1]; i += 1 }
            case "--work-file":
                if i + 1 < args.count { opts.workFile = args[i + 1]; i += 1 }
            case "--remaining":
                if i + 1 < args.count { opts.remainingDepth = Int(args[i + 1]) ?? 0; i += 1 }
            case "--leaf-cpu":
                opts.leafCPUBurn = true
            default:
                break
            }
            i += 1
        }
        return opts
    }
}

struct ProbeReport: Codable {
    var pid: Int32
    var mode: String
    var wallDurationSeconds: Double
    var selfRusageCPUNanoseconds: UInt64
    var selfRusageCPUPercent: Double
    var baselinePhysFootprintBytes: UInt64
    var peakPhysFootprintBytes: UInt64
    var deltaPhysFootprintBytes: Int64
    var rssBytes: UInt64
    var logicalReadBytes: UInt64
    var logicalWrittenBytes: UInt64
    var baselineOSDiskReadBytes: UInt64
    var baselineOSDiskWrittenBytes: UInt64
    var finalOSDiskReadBytes: UInt64
    var finalOSDiskWrittenBytes: UInt64
    var deltaOSDiskReadBytes: UInt64
    var deltaOSDiskWrittenBytes: UInt64
    var tcpV4ListenPort: UInt16?
    var tcpV6ListenPort: UInt16?
    var udpV4BoundPort: UInt16?
    var udpV4TargetPort: UInt16?
    var treePIDs: [Int32]
}

private var stopRequested: sig_atomic_t = 0

private func selfRusageCPUNanoseconds() -> UInt64 {
    var ru = rusage()
    guard getrusage(RUSAGE_SELF, &ru) == 0 else { return 0 }
    let userNs = UInt64(ru.ru_utime.tv_sec) * 1_000_000_000 + UInt64(ru.ru_utime.tv_usec) * 1_000
    let sysNs = UInt64(ru.ru_stime.tv_sec) * 1_000_000_000 + UInt64(ru.ru_stime.tv_usec) * 1_000
    return userNs &+ sysNs
}

private func selfDarwinUsage() -> (physFootprint: UInt64, rss: UInt64, diskRead: UInt64, diskWritten: UInt64) {
    let pid = getpid()
    var ti = proc_taskinfo()
    let tiSize = Int32(MemoryLayout<proc_taskinfo>.size)
    let rss: UInt64 = proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, tiSize) == tiSize ? ti.pti_resident_size : 0

    var ri = rusage_info_v4()
    let rc = withUnsafeMutablePointer(to: &ri) { ptr in
        proc_pid_rusage(pid, RUSAGE_INFO_V4, UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: rusage_info_t?.self))
    }
    if rc == 0 {
        return (ri.ri_phys_footprint, rss, ri.ri_diskio_bytesread, ri.ri_diskio_byteswritten)
    }
    return (rss, rss, 0, 0)
}

private func writeJSONAtomically<T: Encodable>(_ value: T, to path: String) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    guard let data = try? encoder.encode(value) else { return }
    let url = URL(fileURLWithPath: path)
    let tmp = url.appendingPathExtension("tmp-\(getpid())")
    try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? data.write(to: tmp, options: .atomic)
    try? FileManager.default.removeItem(at: url)
    try? FileManager.default.moveItem(at: tmp, to: url)
}

private func sleepUntilStopOrDeadline(_ deadlineNs: UInt64) {
    while stopRequested == 0 && DispatchTime.now().uptimeNanoseconds < deadlineNs {
        usleep(10_000)
    }
}

private func burnBusySlice(targetCPUNs: UInt64, wallLimitNs: UInt64) {
    let startCPU = selfRusageCPUNanoseconds()
    var spin: UInt64 = 0x9e3779b97f4a7c15
    while stopRequested == 0 {
        for _ in 0..<20_000 {
            spin = spin &* 6364136223846793005 &+ 1442695040888963407
        }
        let usedCPU = selfRusageCPUNanoseconds() &- startCPU
        if usedCPU >= targetCPUNs || DispatchTime.now().uptimeNanoseconds >= wallLimitNs {
            break
        }
    }
    if spin == 0 { fputs("", stderr) }
}

private func runFractionalCPU(percent: Double, durationMs: Int) {
    let readyDelayNs = UInt64(max(100, durationMs)) * 1_000_000
    let targetFraction = max(0.01, min(1.0, percent / 100.0))
    let maxBurstCPUNs: UInt64 = 35_000_000

    let phaseStartWall = DispatchTime.now().uptimeNanoseconds
    let phaseStartCPU = selfRusageCPUNanoseconds()
    let endWall = phaseStartWall + readyDelayNs
    while stopRequested == 0 {
        let now = DispatchTime.now().uptimeNanoseconds
        guard now < endWall else { break }
        let elapsedWall = now - phaseStartWall
        let targetTotalCPU = UInt64(Double(elapsedWall + 20_000_000) * targetFraction)
        let usedTotalCPU = selfRusageCPUNanoseconds() &- phaseStartCPU
        if usedTotalCPU < targetTotalCPU {
            let deficit = min(maxBurstCPUNs, targetTotalCPU - usedTotalCPU)
            burnBusySlice(targetCPUNs: deficit, wallLimitNs: min(endWall, now + 45_000_000))
        } else {
            let remainingUs = (endWall - now) / 1_000
            let sleepUs = UInt32(min(15_000, remainingUs))
            if sleepUs > 50 {
                usleep(sleepUs)
            }
        }
    }
}

private func runMultiCoreCPU(cores: Int, durationMs: Int) {
    let endWall = DispatchTime.now().uptimeNanoseconds + UInt64(max(100, durationMs)) * 1_000_000
    let group = DispatchGroup()
    for _ in 0..<max(1, cores) {
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            var spin: UInt64 = 1
            while stopRequested == 0 && DispatchTime.now().uptimeNanoseconds < endWall {
                for _ in 0..<100_000 {
                    spin = spin &* 2862933555777941757 &+ 3037000493
                }
            }
            if spin == 0 { fputs("", stderr) }
            group.leave()
        }
    }
    group.wait()
}

private func setupLoopbackTCPIPv4() -> (listenFD: Int32, clientFD: Int32, acceptedFD: Int32, port: UInt16)? {
    let lfd = socket(AF_INET, SOCK_STREAM, 0)
    guard lfd >= 0 else { return nil }
    var yes: Int32 = 1
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let bindRC = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(lfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindRC == 0, listen(lfd, 4) == 0 else { close(lfd); return nil }

    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(lfd, $0, &len)
        }
    }
    let port = UInt16(bigEndian: addr.sin_port)

    let cfd = socket(AF_INET, SOCK_STREAM, 0)
    guard cfd >= 0 else { close(lfd); return nil }
    let connRC = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(cfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard connRC == 0 else { close(cfd); close(lfd); return nil }

    var peer = sockaddr_in()
    var plen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let afd = withUnsafeMutablePointer(to: &peer) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            accept(lfd, $0, &plen)
        }
    }
    return (lfd, cfd, afd, port)
}

private func setupLoopbackTCPIPv6() -> (listenFD: Int32, clientFD: Int32, acceptedFD: Int32, port: UInt16)? {
    let lfd = socket(AF_INET6, SOCK_STREAM, 0)
    guard lfd >= 0 else { return nil }
    var yes: Int32 = 1
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in6()
    addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
    addr.sin6_family = sa_family_t(AF_INET6)
    addr.sin6_port = 0
    addr.sin6_addr = in6addr_loopback

    let bindRC = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(lfd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
        }
    }
    guard bindRC == 0, listen(lfd, 4) == 0 else { close(lfd); return nil }

    var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
    _ = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(lfd, $0, &len)
        }
    }
    let port = UInt16(bigEndian: addr.sin6_port)

    let cfd = socket(AF_INET6, SOCK_STREAM, 0)
    guard cfd >= 0 else { close(lfd); return nil }
    let connRC = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(cfd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
        }
    }
    guard connRC == 0 else { close(cfd); close(lfd); return nil }

    var peer = sockaddr_in6()
    var plen = socklen_t(MemoryLayout<sockaddr_in6>.size)
    let afd = withUnsafeMutablePointer(to: &peer) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            accept(lfd, $0, &plen)
        }
    }
    return (lfd, cfd, afd, port)
}

private func setupLoopbackUDP() -> (boundFD: Int32, connectedFD: Int32, boundPort: UInt16)? {
    let bfd = socket(AF_INET, SOCK_DGRAM, 0)
    guard bfd >= 0 else { return nil }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let bindRC = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(bfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindRC == 0 else { close(bfd); return nil }

    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(bfd, $0, &len)
        }
    }
    let boundPort = UInt16(bigEndian: addr.sin_port)

    let cfd = socket(AF_INET, SOCK_DGRAM, 0)
    guard cfd >= 0 else { close(bfd); return nil }
    let connRC = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(cfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard connRC == 0 else { close(cfd); close(bfd); return nil }
    return (bfd, cfd, boundPort)
}

private func performDiskIO(path: String, megabytes: Double, uncached: Bool) -> (logicalRead: UInt64, logicalWrite: UInt64) {
    let totalBytes = max(1024 * 1024, Int(megabytes * 1024.0 * 1024.0))
    let chunkSize = 256 * 1024
    var buffer = [UInt8](repeating: 0x5A, count: chunkSize)
    for i in stride(from: 0, to: chunkSize, by: 4096) {
        buffer[i] = UInt8(truncatingIfNeeded: i)
    }

    var logicalWrite: UInt64 = 0
    var logicalRead: UInt64 = 0

    let wfd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0o600)
    if wfd >= 0 {
        if uncached {
            _ = fcntl(wfd, F_NOCACHE, 1)
        }
        while Int(logicalWrite) < totalBytes {
            let n = min(chunkSize, totalBytes - Int(logicalWrite))
            let written = buffer.withUnsafeBytes { raw in
                write(wfd, raw.baseAddress, n)
            }
            if written <= 0 { break }
            logicalWrite += UInt64(written)
        }
        if uncached {
            _ = fsync(wfd)
        }
        close(wfd)
    }

    if !uncached {
        // Re-read the just-written buffered file 3x so OS Unified Buffer Cache serves all reads
        // (48 MiB logical read bytes vs ~0 OS disk read bytes).
        for _ in 0..<3 {
            let rfd = open(path, O_RDONLY)
            if rfd >= 0 {
                while true {
                    let n = buffer.withUnsafeMutableBytes { raw in
                        read(rfd, raw.baseAddress, chunkSize)
                    }
                    if n <= 0 { break }
                    logicalRead += UInt64(n)
                }
                close(rfd)
            }
        }
    } else {
        let rfd = open(path, O_RDONLY)
        if rfd >= 0 {
            _ = fcntl(rfd, F_NOCACHE, 1)
            while true {
                let n = buffer.withUnsafeMutableBytes { raw in
                    read(rfd, raw.baseAddress, chunkSize)
                }
                if n <= 0 { break }
                logicalRead += UInt64(n)
            }
            close(rfd)
        }
    }

    return (logicalRead, logicalWrite)
}

private func writeReadyMarkerIfNeeded(_ opts: ProbeOptions, report: ProbeReport) {
    if let ready = opts.readyFile {
        writeJSONAtomically(report, to: ready)
    }
}

signal(SIGTERM) { _ in stopRequested = 1 }
signal(SIGINT) { _ in stopRequested = 1 }

let opts = ProbeOptions.parse(CommandLine.arguments)
let baselineUsage = selfDarwinUsage()
let startCPU = selfRusageCPUNanoseconds()
let startWall = DispatchTime.now().uptimeNanoseconds

var report = ProbeReport(
    pid: getpid(),
    mode: opts.mode,
    wallDurationSeconds: 0,
    selfRusageCPUNanoseconds: 0,
    selfRusageCPUPercent: 0,
    baselinePhysFootprintBytes: baselineUsage.physFootprint,
    peakPhysFootprintBytes: baselineUsage.physFootprint,
    deltaPhysFootprintBytes: 0,
    rssBytes: baselineUsage.rss,
    logicalReadBytes: 0,
    logicalWrittenBytes: 0,
    baselineOSDiskReadBytes: baselineUsage.diskRead,
    baselineOSDiskWrittenBytes: baselineUsage.diskWritten,
    finalOSDiskReadBytes: baselineUsage.diskRead,
    finalOSDiskWrittenBytes: baselineUsage.diskWritten,
    deltaOSDiskReadBytes: 0,
    deltaOSDiskWrittenBytes: 0,
    tcpV4ListenPort: nil,
    tcpV6ListenPort: nil,
    udpV4BoundPort: nil,
    udpV4TargetPort: nil,
    treePIDs: [getpid()]
)

var allocatedBuffer: [UInt8] = []
var heldFDs: [Int32] = []
var childProcess: Process?
defer {
    for fd in heldFDs where fd >= 0 { close(fd) }
    if let child = childProcess, child.isRunning {
        child.terminate()
        child.waitUntilExit()
    }
}

var windowStartCPU = startCPU
var windowStartWall = startWall

switch opts.mode {
case "idle":
    writeReadyMarkerIfNeeded(opts, report: report)
    windowStartCPU = selfRusageCPUNanoseconds()
    windowStartWall = DispatchTime.now().uptimeNanoseconds
    sleepUntilStopOrDeadline(windowStartWall + UInt64(max(100, opts.durationMs)) * 1_000_000)

case "cpu-fractional":
    writeReadyMarkerIfNeeded(opts, report: report)
    windowStartCPU = selfRusageCPUNanoseconds()
    windowStartWall = DispatchTime.now().uptimeNanoseconds
    runFractionalCPU(percent: opts.value > 0 ? opts.value : 25.0, durationMs: opts.durationMs)

case "cpu-1core":
    writeReadyMarkerIfNeeded(opts, report: report)
    windowStartCPU = selfRusageCPUNanoseconds()
    windowStartWall = DispatchTime.now().uptimeNanoseconds
    runMultiCoreCPU(cores: 1, durationMs: opts.durationMs)

case "cpu-2core":
    writeReadyMarkerIfNeeded(opts, report: report)
    windowStartCPU = selfRusageCPUNanoseconds()
    windowStartWall = DispatchTime.now().uptimeNanoseconds
    runMultiCoreCPU(cores: 2, durationMs: opts.durationMs)

case "mem-footprint":
    let mb = max(1, Int(opts.value > 0 ? opts.value : 64))
    let bytes = mb * 1024 * 1024
    allocatedBuffer = [UInt8](repeating: 0, count: bytes)
    var idx = 0
    while idx < bytes {
        allocatedBuffer[idx] = UInt8(truncatingIfNeeded: (idx >> 12) ^ 0xA5)
        idx += 4096
    }
    if bytes > 0 {
        allocatedBuffer[bytes - 1] = 0xFF
    }
    let afterAlloc = selfDarwinUsage()
    report.peakPhysFootprintBytes = afterAlloc.physFootprint
    report.rssBytes = afterAlloc.rss
    report.deltaPhysFootprintBytes = Int64(afterAlloc.physFootprint) - Int64(baselineUsage.physFootprint)
    writeReadyMarkerIfNeeded(opts, report: report)
    sleepUntilStopOrDeadline(startWall + UInt64(max(200, opts.durationMs)) * 1_000_000)

case "disk-logical", "disk-uncached":
    let uncached = (opts.mode == "disk-uncached")
    let path = opts.workFile ?? "/tmp/fake-agent-probe-io-\(getpid()).bin"
    let mb = opts.value > 0 ? opts.value : 16.0
    let io = performDiskIO(path: path, megabytes: mb, uncached: uncached)
    report.logicalReadBytes = io.logicalRead
    report.logicalWrittenBytes = io.logicalWrite
    let afterIO = selfDarwinUsage()
    report.finalOSDiskReadBytes = afterIO.diskRead
    report.finalOSDiskWrittenBytes = afterIO.diskWritten
    report.deltaOSDiskReadBytes = afterIO.diskRead >= report.baselineOSDiskReadBytes ? afterIO.diskRead - report.baselineOSDiskReadBytes : 0
    report.deltaOSDiskWrittenBytes = afterIO.diskWritten >= report.baselineOSDiskWrittenBytes ? afterIO.diskWritten - report.baselineOSDiskWrittenBytes : 0
    writeReadyMarkerIfNeeded(opts, report: report)
    sleepUntilStopOrDeadline(DispatchTime.now().uptimeNanoseconds + UInt64(max(300, opts.durationMs)) * 1_000_000)

case "net-sockets":
    if let v4 = setupLoopbackTCPIPv4() {
        heldFDs.append(contentsOf: [v4.listenFD, v4.clientFD, v4.acceptedFD])
        report.tcpV4ListenPort = v4.port
    }
    if let v6 = setupLoopbackTCPIPv6() {
        heldFDs.append(contentsOf: [v6.listenFD, v6.clientFD, v6.acceptedFD])
        report.tcpV6ListenPort = v6.port
    }
    if let udp = setupLoopbackUDP() {
        heldFDs.append(contentsOf: [udp.boundFD, udp.connectedFD])
        report.udpV4BoundPort = udp.boundPort
        report.udpV4TargetPort = udp.boundPort
    }
    writeReadyMarkerIfNeeded(opts, report: report)
    sleepUntilStopOrDeadline(startWall + UInt64(max(200, opts.durationMs)) * 1_000_000)

case "deep-tree":
    let remaining = opts.remainingDepth > 0 ? opts.remainingDepth : max(1, Int(opts.value > 0 ? opts.value : 5))
    if remaining <= 1 {
        writeReadyMarkerIfNeeded(opts, report: report)
        windowStartCPU = selfRusageCPUNanoseconds()
        windowStartWall = DispatchTime.now().uptimeNanoseconds
        if opts.leafCPUBurn {
            runMultiCoreCPU(cores: 1, durationMs: opts.durationMs)
        } else {
            sleepUntilStopOrDeadline(windowStartWall + UInt64(max(200, opts.durationMs)) * 1_000_000)
        }
    } else {
        let childReady = "/tmp/fake-probe-tree-\(getpid())-\(remaining).ready.json"
        let childReport = "/tmp/fake-probe-tree-\(getpid())-\(remaining).report.json"
        let selfExe = CommandLine.arguments[0]

        let child = Process()
        child.executableURL = URL(fileURLWithPath: selfExe)
        child.arguments = [
            "--mode", "deep-tree",
            "--remaining", "\(remaining - 1)",
            "--duration-ms", "\(opts.durationMs)",
            "--ready-file", childReady,
            "--report-file", childReport
        ] + (opts.leafCPUBurn ? ["--leaf-cpu"] : [])
        try? child.run()
        childProcess = child

        let waitLimit = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
        while DispatchTime.now().uptimeNanoseconds < waitLimit && !FileManager.default.fileExists(atPath: childReady) {
            usleep(10_000)
        }
        if let data = try? Data(contentsOf: URL(fileURLWithPath: childReady)),
           let childParsed = try? JSONDecoder().decode(ProbeReport.self, from: data) {
            report.treePIDs.append(contentsOf: childParsed.treePIDs)
        }
        try? FileManager.default.removeItem(atPath: childReady)
        writeReadyMarkerIfNeeded(opts, report: report)
        if let child = childProcess {
            sleepUntilStopOrDeadline(startWall + UInt64(max(200, opts.durationMs)) * 1_000_000)
            if child.isRunning { child.terminate() }
            child.waitUntilExit()
        }
        try? FileManager.default.removeItem(atPath: childReport)
    }

default:
    writeReadyMarkerIfNeeded(opts, report: report)
    sleepUntilStopOrDeadline(startWall + UInt64(max(100, opts.durationMs)) * 1_000_000)
}

if !allocatedBuffer.isEmpty && allocatedBuffer[0] == 123 && allocatedBuffer[allocatedBuffer.count - 1] == 124 {
    fputs("", stderr)
}

let endWall = DispatchTime.now().uptimeNanoseconds
let endCPU = selfRusageCPUNanoseconds()
let endUsage = selfDarwinUsage()

let wallSec = max(0.000_001, Double(endWall - windowStartWall) / 1_000_000_000.0)
let cpuDeltaNs = endCPU &- windowStartCPU
report.wallDurationSeconds = wallSec
report.selfRusageCPUNanoseconds = cpuDeltaNs
report.selfRusageCPUPercent = (Double(cpuDeltaNs) / 1_000_000_000.0 / wallSec) * 100.0
report.peakPhysFootprintBytes = max(report.peakPhysFootprintBytes, endUsage.physFootprint)
report.rssBytes = max(report.rssBytes, endUsage.rss)
report.deltaPhysFootprintBytes = Int64(report.peakPhysFootprintBytes) - Int64(report.baselinePhysFootprintBytes)
report.finalOSDiskReadBytes = endUsage.diskRead
report.finalOSDiskWrittenBytes = endUsage.diskWritten
report.deltaOSDiskReadBytes = endUsage.diskRead >= report.baselineOSDiskReadBytes
    ? endUsage.diskRead - report.baselineOSDiskReadBytes : 0
report.deltaOSDiskWrittenBytes = endUsage.diskWritten >= report.baselineOSDiskWrittenBytes
    ? endUsage.diskWritten - report.baselineOSDiskWrittenBytes : 0

if let reportFile = opts.reportFile {
    writeJSONAtomically(report, to: reportFile)
}
if let encoded = try? JSONEncoder().encode(report), let str = String(data: encoded, encoding: .utf8) {
    print(str)
}
