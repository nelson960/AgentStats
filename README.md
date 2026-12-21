<div align="center">
  <img src="docs/assets/app-icon.png" alt="AgentStats" width="88" height="88" />
  <h1>AgentStats</h1>
  <p><strong>Real-time activity and security for AI coding agents.</strong></p>
  <p>Native macOS menu bar monitoring for Claude Code, Codex, and Antigravity, with Agent Guard for investigating activity and protecting sensitive resources.</p>
  <p>
    <img src="https://img.shields.io/badge/platform-macOS%2014%2B-black" alt="platform macOS 14+" />
    <img src="https://img.shields.io/badge/language-Swift-F05138" alt="language Swift" />
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license MIT" />
    <img src="https://img.shields.io/badge/version-v0.3.0-brightgreen" alt="version v0.3.0" />
    <img src="https://img.shields.io/badge/privacy-local--first-teal" alt="privacy local-first" />
  </p>
  <p><a href="https://github.com/nelson960/AgentStats/releases"><strong>Download AgentStats</strong></a></p>
</div>

---

## AgentStats

See which agents are working, their current models, tool activity, and macOS resource usage directly from the menu bar.

![AgentStats monitoring three live agents, token, disk and network details, tool activity, and settings](docs/assets/agentstats-launch-demo.gif)

## Agent Guard

Investigate sessions and subagents, inspect searchable activity and security incidents, and manage protection rules in a single native window.

![Agent Guard sessions, per-session usage, activity evidence, blocked network incidents, and protection rules](docs/assets/agentguard-launch-demo.gif)

*Recorded in AgentStats v0.3.0 with disposable demo projects and previously verified qualification incidents.*

## Features

- **Live activity:** Detected agents, in-flight work, a 60-second activity graph, daily call totals, searchable recent operations, and tool usage.
- **Agent details:** Reported models and providers, session and subagent lifecycle, token usage, CPU, physical memory, disk I/O, child processes, and network connections.
- **Agent Guard:** Sessions, Incidents, and Activity Log with linked evidence, resource history, filters, and CSV/JSON export.
- **Security controls:** Monitor and Protect modes, configurable rules, approved workspaces, destination rules, scoped exceptions, and process controls.
- **Independent macOS observation:** Optional Endpoint Security and Network Filter extensions for attributed process, file, and network activity and scoped enforcement.
- **Local history:** SQLite-backed activity and incident history with 30- or 60-day retention.
- **Native experience:** Light, dark, and system appearances, automatic hook setup for detected agents, and launch at login.

## Installation

AgentStats requires macOS 14.0 (Sonoma) or later. Release packages contain Apple Silicon and Intel binaries. Live release qualification has been performed on Apple Silicon with macOS 27.3. Native Intel and macOS 14 runtime qualification remain outstanding.

### GitHub Releases

1. Download `AgentStats-v0.3.0-universal.dmg` (or the ZIP archive) from [GitHub Releases](https://github.com/nelson960/AgentStats/releases).
2. Move **AgentStats.app** into `/Applications` and launch it. Public release packages are Developer ID signed and notarized.
3. AgentStats automatically installs hooks for detected agents unless you have opted out. Open **Settings** to manage integrations, then start or reload your agent sessions.

### Homebrew (planned)

The project-maintained Homebrew tap will be available after the GitHub release.

```bash
brew install --cask nelson960/tap/agentstats
```

This command becomes available once the tap is published. Until then, install from GitHub Releases. After installing through Homebrew, launch AgentStats from Applications and complete the same integration and optional permission setup.

### Agent setup

| Agent | Hook configuration | Activity sources |
| --- | --- | --- |
| Claude Code | `~/.claude/settings.json` | Hooks, local transcripts, macOS observations |
| Codex CLI and Desktop | `~/.codex/hooks.json` | Hooks, local session logs, macOS observations |
| Antigravity | `~/.gemini/config/hooks.json` and legacy `~/.gemini/antigravity/hooks.json` | Hooks, local transcripts, macOS observations |

In Codex CLI, review and trust the AgentStats hooks through `/hooks`. In Codex Desktop, use **Settings → Hooks**. A hook command change may require another review. AgentStats installs hooks in the default Codex home, and separate `CODEX_HOME` configurations use their own hook files. [Codex hook setup](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks)

Keep AgentStats in `/Applications` so the hook helper path stays stable. After an app update or relocation, use **Settings → Repair** if an integration requires attention.

### Optional macOS permissions

The ordinary integrations and process/socket sampling work without Full Disk Access or system extensions. Open **Settings → Agent Guard → macOS Observation** to enable either optional component.

| Component | What it provides | Required approval |
| --- | --- | --- |
| Endpoint Security | Independent file and process activity, plus scoped protected file, execution, and process-interference blocking in Protect. | Approve the Security Extension in Login Items & Extensions and grant Full Disk Access to AgentStats Endpoint Security. |
| Network Filter | Independent network destination and transfer-size observations, plus explicit destination blocking in Protect. | Approve the Network Extension and enable the AgentStats filter in Network settings. |

Full Disk Access grants access to protected user files and is optional for AgentStats. Endpoint Security requires this grant on the tested macOS configuration. Network Filter operates independently of Full Disk Access. macOS manages extension approval and network filter activation separately.

## Protection and coverage

**Monitor** records supported activity and security incidents. **Protect** blocks eligible pre-tool requests matched by enabled Block rules. Scoped session restrictions operate independently of the global mode.

- Claude Code and Codex CLI hook blocking have been verified through actual harness operations. Codex Desktop coverage depends on its version and hook trust. Antigravity reports tool starts and completions, and its pre-tool blocking behavior remains unverified. [Antigravity hook documentation](https://antigravity.google/docs/hooks/)
- Endpoint Security enforces eligible non-waivable file, execution, and process rules, including AgentStats and hook configuration protection. General credential-read blocking relies on supported harness hooks. Existing alternate hard links and unavailable or truncated target paths have limited coverage.
- Network Filter can deny new outbound connections to explicitly blocked destinations from attributed agent processes, including local TCP and UDP. Hostname rules depend on the destination metadata macOS provides. Established connections have limited enforcement coverage.
- Browser, computer-use, app-control, screen-capture, clipboard, and hosted operations appear when the agent supplies identifiable metadata or macOS supplies relevant observable evidence. Audio stream starts can be sampled. Short streams between samples may be missed.
- Activity evidence identifies harness reports, observations from macOS, and correlated activity. Unattributed processes, hosted execution, and activity internal to other apps have limited visibility.

AgentStats preserves native harness and macOS permission policies. Protection is scoped to supported operations and attributed processes.

### When hooks or AgentStats are off

Missing hooks can still leave process, socket, and local session-log observations available. Disabling an agent integration in Settings also opts that agent out of ordinary app-level monitoring.

Quitting AgentStats pauses app-level monitoring and hook blocking until relaunch. Enabled macOS extensions may continue observing and enforcing applied policies. Use System Settings to manage their permissions and activation independently.

## Privacy and local storage

AgentStats processes activity locally, without analytics or external telemetry servers. Known credentials, clipboard payloads, and simulated typed text are redacted from collected metadata where recognized. AgentStats collects activity metadata and does not intentionally store conversations, full tool outputs, screen pixels, or audio recordings.

Activity, session/token history, and incidents share one SQLite database with selectable **30- or 60-day retention (default 60)** and a 512 MiB database space target. Old history may be pruned sooner when the storage target is reached. Unused SQLite space is reclaimed during maintenance. Full history backups are not generated periodically.

Local data is stored in `~/Library/Application Support/AgentStats/`:

- `history.sqlite` and its WAL/SHM sidecars hold activity, resources, sessions, token records, and incidents.
- `spool/` and `journal/` hold temporary ingestion and recovery records.
- `guard-config.json`, `exceptions/`, and lock and marker files hold Guard configuration and state.
- If protected Endpoint Security policy handling is configured, the extension keeps the authoritative per-account policy in root-owned `/private/var/db/com.agentstats.app/<uid>/`. Network Filter keeps the applied versioned policy in its managed macOS configuration.

macOS stores display preferences under `com.agentstats.app`. Agent session logs remain separately managed by each harness. Small `.agentstats.bak` files protect existing agent hook configuration during installation.

## Uninstall

1. Open **AgentStats → Settings**, switch Guard to Monitor, disable all integrations and Launch AgentStats at login, and click **Quit AgentStats**. Repair any reported hook-cleanup error before proceeding.
2. If enabled, turn off the optional system extensions in **System Settings → General → Login Items & Extensions**. Turn off and remove the AgentStats network filter under **Network → Filters & Proxies** (or VPN & Filters). Restart macOS if extension removal awaits a reboot.
3. Remove the app. For a GitHub package installed in Applications:

   ```bash
   rm -rf "/Applications/AgentStats.app"
   ```

   For a future Homebrew installation, use `brew uninstall --cask agentstats` after disabling the integrations and extensions.
4. To permanently remove local history, incidents, rules and preferences:

   ```bash
   rm -rf "$HOME/Library/Application Support/AgentStats"
   defaults delete com.agentstats.app
   ```

   If you configured protected Endpoint Security policy, remove the root-owned policy for your current account after disabling the extensions:

   ```bash
   sudo rm -rf "/private/var/db/com.agentstats.app/$(id -u)"
   ```

   Administrator authorization is required for that removal.

If the app has already been deleted, remove only the AgentStats `event-forwarder` hook entries from the Claude Code and Codex configuration files and the `agentstats` group from Antigravity's hook files, wherever present. Preserve other user hooks and reload any running harness sessions.

Optional hook-configuration backup cleanup:

```bash
rm -f ~/.claude/settings.json.agentstats.bak \
      ~/.codex/hooks.json.agentstats.bak \
      ~/.gemini/config/hooks.json.agentstats.bak \
      ~/.gemini/antigravity/hooks.json.agentstats.bak
```

## Build from source

```bash
git clone https://github.com/nelson960/AgentStats.git
cd AgentStats
swift test
./scripts/build_app.sh
open build/AgentStats.app
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for development, signed system extensions, and release packaging. Changes are documented in [CHANGELOG.md](CHANGELOG.md).
