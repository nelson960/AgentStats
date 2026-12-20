# Contributing to AgentStats

Thank you for helping improve AgentStats!

## Requirements

- macOS 14.0 (Sonoma) or newer
- Swift 6 package tools and an Xcode SDK that includes the Endpoint Security and Network Extension APIs used by the app. The v0.3.0 release build was qualified with the macOS 27.3 SDK and Swift 6.4.4.

## Development Setup

```bash
git clone https://github.com/nelson960/AgentStats.git
cd AgentStats
swift test
./scripts/build_app.sh
open build/AgentStats.app
```

The default build uses ad-hoc signing for local hook and process-monitor development. Optional system extensions need matching Apple Development or Developer ID signing profiles.

On custom SwiftPM or CI environments, the build script accepts `SWIFT_SCRATCH_PATH` and `SWIFT_DISABLE_SANDBOX=1`.

## Project Structure

- `Sources/AgentStatsCore`: Shared models, agent hook adapters (`ClaudeCodeAdapter`, `CodexAdapter`, `AntigravityAdapter`), `SecretRedactor`, `EventStore`, `EventCollector`, `ProcessMonitor`, and `IntegrationInstaller`.
- `Sources/EventForwarder`: Lightweight standalone CLI embedded inside `AgentStats.app/Contents/MacOS/event-forwarder` that agent hooks invoke over stdin.
- `Sources/AgentStatsApp`: Native SwiftUI + AppKit menu bar application, unified Agent Guard inspector, settings and wake notifications.
- `Sources/AgentStatsEndpointSecurity`: Optional macOS Endpoint Security system extension for scoped process/file observation and authorization.
- `Sources/AgentStatsNetworkFilter`: Optional Network Extension content filter for agent-scoped network observation and destination policy enforcement.
- `Sources/AgentStatsCore/Activity`: SQLite history, migrations, resource indexes, incident persistence and retention.
- `Tests/AgentStatsCoreTests`: Unit tests and sanitized JSON fixtures.

## Guidelines

- **Keep it local-first:** Do not add analytics, telemetry, auto-updaters, or outbound network calls.
- **Protect user privacy:** Any new adapter or summary formatter must route raw arguments and command strings through `SecretRedactor.redact` and include redaction tests.
- **Respect host configs:** Hook installers must preserve unrelated keys in user config files, create backups safely, and support clean uninstallation.
- **No personal data in tests:** Use placeholder paths (`/Users/developer/...`) and synthetic tokens only (`RedactorAndSummaryTests`).

## Release packaging

Public releases use Developer ID Application signing, hardened runtime, Apple notarization and stapling. Both the app and its helper executables, including both extensions, must contain Apple Silicon and Intel slices.

Set `DEVELOPER_ID_APP` to the authorized signing identity and place the matching host, Endpoint Security, and Network Filter profiles in `provisioning/` or the directory selected by `PROVISIONING_DIR`. Keep profiles and credentials outside version control. Configure a Keychain profile using `xcrun notarytool store-credentials` and run:

```bash
DEVELOPER_ID_APP="Developer ID Application: YOUR IDENTITY" NOTARY_KEYCHAIN_PROFILE="YOUR_PROFILE" BUILD_UNIVERSAL=1 REQUIRE_NOTARIZATION=1 ./scripts/release.sh
```

The resulting ZIP, DMG, and SHA-256 checksum file are written to `dist/`. The release script verifies the notarized universal archives before moving them into that directory. To verify an existing release package without rebuilding it:

```bash
./scripts/verify_release.sh dist
```

### Publish existing release assets

1. Commit and push the release source when ready.
2. Create a draft GitHub release for the matching version tag (for example, `v0.3.0`) and add the release notes from [CHANGELOG.md](CHANGELOG.md).
3. Upload the exact `AgentStats-v<VERSION>-universal.zip`, `.dmg`, and `.sha256` files from `dist/`.
4. In GitHub Actions, manually run the **Release** workflow from the release source revision. It downloads the draft assets, validates them, and publishes the draft if verification succeeds.

The workflow uses GitHub's repository token and the already notarized assets. Signing certificates, provisioning profiles and notarization credentials remain on the build machine. Pushing a tag alone does not start publication.

For planned Homebrew distribution, first publish the notarized release assets. The cask should use the published DMG URL and matching SHA-256, install `AgentStats.app` in Applications, and specify the release's macOS minimum. Maintain the project tap initially. Submit to the official Homebrew Cask repository when AgentStats meets its [package acceptance policy](https://docs.brew.sh/Package-Acceptance-Policy), and update the installation instructions if accepted. Keep Homebrew installation instructions marked as planned until the tap is available. Uninstall instructions must account for hook cleanup, system extensions, and user-owned history.

## Pull Request Checklist

1. Run the relevant tests, including `swift test`.
2. Build the app and verify its embedded helper. Compile both system-extension targets for arm64 and x86_64 for release changes.
3. Review changes for private paths, credentials, `.env` files, and build artifacts.
4. Verify behavior with disposable resources when changing enforcement. Distinguish OS enforcement tests, harness responses, and actual harness execution outcomes.
