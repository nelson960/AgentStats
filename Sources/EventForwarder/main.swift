import Foundation
import Darwin
import AgentStatsCore

private struct CLIOptions {
    var agent: AgentKind = .claudeCode
    var hookEvent: String?
    var emitAllowDecision: Bool = false
    var spoolDirectory: URL = SpoolPaths.defaultSpoolDirectory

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
            case "--decision-allow":
                opts.emitAllowDecision = true
            case "--spool-dir":
                if i + 1 < args.count {
                    opts.spoolDirectory = URL(fileURLWithPath: args[i + 1], isDirectory: true)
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
    while data.count < maxBytes {
        let remaining = maxBytes - data.count
        let chunk = handle.readData(ofLength: min(65_536, remaining))
        if chunk.isEmpty {
            break
        }
        data.append(chunk)
    }
    return data
}

private func appendLineAtomically(_ lineData: Data, to fileURL: URL) {
    let dirURL = fileURL.deletingLastPathComponent()
    try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true)

    let fd = open(fileURL.path, O_WRONLY | O_CREAT | O_APPEND, 0o644)
    guard fd >= 0 else { return }
    defer { close(fd) }

    flock(fd, LOCK_EX)
    defer { flock(fd, LOCK_UN) }

    var payload = lineData
    payload.append(0x0A) // '\n'
    payload.withUnsafeBytes { rawBuffer in
        guard let base = rawBuffer.baseAddress else { return }
        var written = 0
        while written < payload.count {
            let n = write(fd, base.advanced(by: written), payload.count - written)
            if n <= 0 { break }
            written += n
        }
    }
}

private func runForwarder() {
    let options = CLIOptions.parse(CommandLine.arguments)
    defer {
        if options.agent == .antigravity {
            let lowerEvent = (options.hookEvent ?? "").lowercased()
            let isPreTool = lowerEvent == "pre_tool_execution" || lowerEvent == "pretooluse" || lowerEvent == "pre_tool_use"
            let response = (options.emitAllowDecision || isPreTool) ? "{\"decision\":\"allow\"}\n" : "{}\n"
            if let data = response.data(using: .utf8) {
                FileHandle.standardOutput.write(data)
            }
        } else if options.emitAllowDecision {
            let allow = "{\"decision\":\"allow\"}\n"
            if let data = allow.data(using: .utf8) {
                FileHandle.standardOutput.write(data)
            }
        }
    }

    let stdinData = readBoundedStdin()
    guard !stdinData.isEmpty else { return }

    let now = Date()
    guard let envelope = EventNormalizer.normalize(
        agent: options.agent,
        hookEventHint: options.hookEvent,
        jsonData: stdinData,
        receivedAt: now
    ) else {
        return
    }

    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .iso8601
    guard let jsonLine = try? encoder.encode(envelope) else {
        return
    }

    let spoolURL = SpoolPaths.spoolFileURL(for: now, in: options.spoolDirectory)
    appendLineAtomically(jsonLine, to: spoolURL)
}

runForwarder()
exit(0)
