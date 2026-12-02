# Contributing to AgentStats

Thank you for helping improve AgentStats!

## Requirements

- macOS 14.0 (Sonoma) or newer
- Xcode 16+ / Swift 6.0+ command-line tools

## Development Setup

```bash
git clone https://github.com/nelson960/AgentStats.git
cd AgentStats
swift test
./scripts/build_app.sh
open build/AgentStats.app
```

> **Note:** On Apple Silicon Macs with custom sandboxing or CI runners, you can pass `SWIFT_SCRATCH_PATH` and `SWIFT_DISABLE_SANDBOX=1` to `./scripts/build_app.sh`.

## Project Structure

- `Sources/AgentStatsCore`: Shared models, agent hook adapters (`ClaudeCodeAdapter`, `CodexAdapter`, `AntigravityAdapter`), `SecretRedactor`, `EventStore`, `EventCollector`, `ProcessMonitor`, and `IntegrationInstaller`.
- `Sources/EventForwarder`: Lightweight standalone CLI embedded inside `AgentStats.app/Contents/MacOS/event-forwarder` that agent hooks invoke over stdin.
- `Sources/AgentStatsApp`: Native SwiftUI + AppKit menu bar application (`MenuBarExtra` window UI, process inspector, settings, wake notifications).
- `Tests/AgentStatsCoreTests`: Unit tests and sanitized JSON fixtures.

## Guidelines

- **Keep it local-first:** Do not add analytics, telemetry, auto-updaters, or outbound network calls.
- **Protect user privacy:** Any new adapter or summary formatter must route raw arguments and command strings through `SecretRedactor.redact` and include redaction tests.
- **Respect host configs:** Hook installers must preserve unrelated keys in user config files, create backups safely, and support clean uninstallation.
- **No personal data in tests:** Use placeholder paths (`/Users/developer/...`) and synthetic tokens only (`RedactorAndSummaryTests`).

## Pull Request Checklist

1. `swift test` passes with zero failures.
2. `./scripts/build_app.sh` produces a working `build/AgentStats.app` containing `event-forwarder`.
3. `git diff` contains no personal home paths, credentials, `.env` files, or build artifacts.
