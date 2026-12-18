import Foundation
import Darwin
import AgentStatsCore
import OSLog

private struct CLIOptions {
    var agent: AgentKind = .claudeCode
    var hookEvent: String?
    var spoolDirectory: URL = SpoolPaths.defaultSpoolDirectory
    var guardRootDirectory: URL = SecureStorage.defaultRootDirectory()

    static func parse(_ args: [String]) -> CLIOptions {
        var opts = CLIOptions()
        var i = 1
        while i < args.count {
            switch args[i] {
            case "--agent":
                if i + 1 < args.count {
                    opts.agent = AgentKind.fromCLIArgument(args[i + 1])
                    i += 1
                }
            case "--event":
                if i + 1 < args.count {
                    opts.hookEvent = args[i + 1]
                    i += 1
                }
            case "--spool-dir":
                if i + 1 < args.count {
                    opts.spoolDirectory = URL(fileURLWithPath: args[i + 1], isDirectory: true)
                    i += 1
                }
            case "--guard-root":
                if i + 1 < args.count {
                    opts.guardRootDirectory = URL(fileURLWithPath: args[i + 1], isDirectory: true)
                    i += 1
                }
            default:
                break
            }
            i += 1
        }
        return opts
    }
}

private func readBoundedStdin(maxBytes: Int = 262_144) -> Data {
    var data = Data()
    let handle = FileHandle.standardInput
    while data.count <= maxBytes {
        let remaining = maxBytes + 1 - data.count
        let chunk = handle.readData(ofLength: min(65_536, remaining))
        if chunk.isEmpty {
            break
        }
        data.append(chunk)
    }
    return data
}

private func resolveHookInvokerProcess() -> Int32? {
    var pid = getppid()
    var visited: Set<Int32> = []
    for _ in 0..<4 {
        guard pid > 1, visited.insert(pid).inserted else { break }
        var buf = [CChar](repeating: 0, count: 4096)
        let len = proc_pidpath(pid, &buf, UInt32(buf.count))
        let execPath = len > 0 ? String(cString: buf) : ""
        let execName = URL(fileURLWithPath: execPath).lastPathComponent.lowercased()
        let isShellWrapper = ["sh", "zsh", "bash", "fish"].contains(execName)
        if !isShellWrapper && !execPath.isEmpty {
            return pid
        }
        var bsd = proc_bsdinfo()
        let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, bsdSize) == bsdSize else { break }
        pid = Int32(bsd.pbi_ppid)
    }
    let fallback = getppid()
    return fallback > 1 ? fallback : nil
}

private func runForwarder() -> Int32 {
    let options = CLIOptions.parse(CommandLine.arguments)
    let stdinData = readBoundedStdin()
    let now = Date()
    let outcome = HookGuardEvaluator.evaluateHook(
        agent: options.agent,
        hookEventHint: options.hookEvent,
        rawStdinData: stdinData,
        guardRootDirectory: options.guardRootDirectory,
        observedProcessID: resolveHookInvokerProcess(),
        now: now
    )

    if outcome.shouldAppendToSpool, let envelope = outcome.annotatedEnvelope {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = SpoolPaths.encodeDate
        do {
            let jsonLine = try encoder.encode(envelope)
            let spoolURL = SpoolPaths.spoolFileURL(for: now, in: options.spoolDirectory)
            try SecureStorage.appendJSONLines([jsonLine], to: spoolURL)
        } catch {
            Logger(subsystem: "com.agentstats", category: "Forwarder").error("Unable to append hook evidence: \(error.localizedDescription, privacy: .private)")
        }
    }

    let encoded = HarnessDecisionEncoder.encode(
        action: outcome.responseAction,
        agent: options.agent,
        hookEvent: options.hookEvent
    )
    if let stdoutText = encoded.stdout, let data = stdoutText.data(using: .utf8) {
        FileHandle.standardOutput.write(data)
    }
    if let stderrText = encoded.stderr, let data = stderrText.data(using: .utf8) {
        FileHandle.standardError.write(data)
    }
    return encoded.exitCode
}

exit(runForwarder())
