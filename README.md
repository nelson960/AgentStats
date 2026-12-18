<div align="center">
  <img src="docs/assets/app-icon.png" alt="AgentStats" width="88" height="88" />
  <h1>AgentStats</h1>
  <p><strong>Stats for AI coding agents.</strong></p>
  <p>Native macOS menu bar monitor showing what Claude Code, Codex, and Antigravity are doing on your Mac in real time.</p>
  <p>
    <img src="https://img.shields.io/badge/platform-macOS%2014%2B-black" alt="platform macOS 14+" />
    <img src="https://img.shields.io/badge/language-Swift-F05138" alt="language Swift" />
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license MIT" />
    <img src="https://img.shields.io/badge/version-v0.2.0-brightgreen" alt="version v0.2.0" />
    <img src="https://img.shields.io/badge/privacy-local--first-teal" alt="privacy local-first" />
  </p>
</div>

---

## Install

1. Download `AgentStats-v0.2.0-universal.dmg` (or `.zip`) from [Releases](../../releases).
2. Drag **AgentStats.app** into `/Applications` and launch it.
3. Open **Settings** (gear icon) and click **Enable Hooks** for each agent you want to monitor.

In Codex, review and trust the AgentStats hooks through `/hooks` in the CLI or **Settings → Hooks** in the desktop app. Codex may ask for a new review if a hook command changes, for example after you move the app. AgentStats writes the default `~/.codex/hooks.json` file. Sessions using a separate `CODEX_HOME` use that home’s hook configuration. [Codex hook setup](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks)

> **Note:** AgentStats is currently ad-hoc signed and has not been notarized by Apple.
>
> If macOS blocks the first launch, verify that you downloaded AgentStats from the official GitHub repository. If you trust the application, navigate to **System Settings → Privacy & Security → Open Anyway**.
>
> Alternatively, you can review the source code and build AgentStats locally.

---

## Screenshots

<table>
  <tr>
    <th align="center">Light Mode</th>
    <th align="center">Dark Mode</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/assets/screenshot-light.png" alt="AgentStats Light Mode" width="360" /></td>
    <td align="center"><img src="docs/assets/screenshot-dark.png" alt="AgentStats Dark Mode" width="360" /></td>
  </tr>
  <tr>
    <th align="center">Settings &amp; Hook Integrations</th>
    <th align="center">Agent Guard &amp; Activity Log</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/assets/screenshot-settings.png" alt="AgentStats Settings" width="360" /></td>
    <td align="center"><img src="docs/assets/screenshot-guard.png" alt="Agent Guard Activity Log" width="520" /></td>
  </tr>
</table>

---

## Supported Agents

| Agent           | Hook Config                                                            | Monitored Activity                                                                 |
| --------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| **Claude Code** | `~/.claude/settings.json`                                              | Session, prompt, notification, pre/post tool calls, failures, process CPU/RAM, disk I/O & sockets |
| **Codex**       | `~/.codex/hooks.json`                                                  | Session & tool hooks + read-only `~/.codex/sessions` log tailing, process CPU/RAM, disk I/O & sockets |
| **Antigravity** | `~/.gemini/config/hooks.json` _(+ `~/.gemini/antigravity/hooks.json`)_ | Session, invocation, pre/post tool hooks (`agentstats` group), process CPU/RAM, disk I/O & sockets |

Antigravity sends tool starts and completions through hooks. AgentStats follows the documented decision format. Blocking in the Antigravity desktop app remains unverified. [Antigravity hook documentation](https://antigravity.google/docs/hooks/)

---

## Features & Requirements

- **Live menu bar counter & 60s sparkline** showing active agents, in-flight calls, and calls today
- **Current & recent activity feed** with search, filters, sorting, expandable event details, and tool usage bar
- **Per-agent process stats** with CPU, physical memory footprint, disk I/O, child workers, and observed network connections
- **Agent Guard** with incidents, configurable rules, and a searchable local Activity Log
- **Model details** from supported agents when their hooks or local logs report them
- **Non-destructive hook setup** with automatic `.agentstats.bak` backups and **Launch at Login**
- **Requires** macOS 14.0 (Sonoma)+ on Apple Silicon or Intel (universal binary)

---

## Privacy & Limitations

- **Local-first:** No external servers, analytics, or telemetry.
- **Privacy-conscious:** Known credential patterns are redacted before event metadata is written to disk.
- **Metadata only:** No conversation text, model responses, or full tool outputs are intentionally collected.
- **Automatic cleanup:** Detailed local history follows the configured retention period (30 days by default), subject to storage limits. Cleanup runs at launch and after wake. Codex retains its own session logs independently.
- **Non-invasive:** AgentStats does not modify agent permissions, approval policies, or sandbox behavior.
- **Hooks off:** Disabling an integration removes AgentStats' hook entries and stops cached hooks from recording or enforcing rules. Enabled macOS protection continues independently of the hooks.
- **App location:** Keep `AgentStats.app` in `/Applications`. If you move the app after enabling hooks, open **Settings** and click **Repair**.

Optional Endpoint Security requires Full Disk Access to enforce core protected file, execution and process-interference rules. The optional Network Filter can deny new outbound connections to explicitly blocked destinations from independently attributed agent processes, including local TCP and UDP destinations. Explicit destination blocks apply across attributed agents until the destination rule is changed. Established connections, missing destination metadata, detached processes whose ancestry cannot be established, and hosted tool execution have limited coverage. Both extensions may continue enforcing their applied policies while AgentStats is closed.

### Local data

AgentStats stores its data in `~/Library/Application Support/AgentStats/`.

- `history.sqlite` and its `-wal` and `-shm` sidecar files hold indexed activity, affected files and other resources, and Guard incidents.
- `spool/` and `journal/` hold daily JSONL records for ingestion and recovery.
- `guard-config.json` and `exceptions/` hold Guard policy and temporary exceptions. The same directory holds Guard marker and lock files.
- When optional Endpoint Security protected policy handling is configured, the extension stores the authoritative policy for each macOS account in `/private/var/db/com.agentstats.app/<uid>/`. This directory is owned by root. The Network Filter's managed macOS configuration also stores the applied versioned policy. The user-owned Guard JSON is the hook policy projection.
- macOS stores display and other app preferences under `com.agentstats.app`.

---

## Build from Source

```bash
git clone https://github.com/nelson960/AgentStats.git
cd AgentStats
swift test
./scripts/build_app.sh   # outputs build/AgentStats.app
./scripts/release.sh     # outputs dist/*.zip, *.dmg, *.sha256
```

Local `./scripts/release.sh` builds an ad-hoc signed universal archive for testing unless Developer ID signing is configured. Developer ID builds include both system extensions and require matching host, Endpoint Security and Network Extension provisioning profiles. Public GitHub releases require Developer ID signing, both universal system extensions, Apple notarization and Gatekeeper validation. Configure the three `AGENTSTATS_*_PROFILE_BASE64` secrets in addition to the signing and notarization credentials before tagging a release.

---

## Uninstall

1. In **AgentStats → Settings**, switch Guard to Monitor, disable the agent integrations, turn off **Launch AgentStats at login**, and click **Quit AgentStats**. If Settings reports an error, repair the listed config and retry removal.
   If you already deleted the app, remove only the AgentStats `event-forwarder` entries from `~/.claude/settings.json` and `~/.codex/hooks.json`, and the `agentstats` group from `~/.gemini/config/hooks.json` and the legacy `~/.gemini/antigravity/hooks.json` wherever present. Preserve other settings and reload any running harness sessions.
2. If you enabled the optional system extensions, turn both off in **System Settings → General → Login Items & Extensions**. In **System Settings → Network → Filters & Proxies** (or **VPN & Filters**), turn off and remove the AgentStats Network Filter configuration if it remains listed. This removes the filter's managed policy as well as disabling its traffic filtering.
3. Remove the app, its local data, and its preferences. If the app is installed elsewhere, replace the app path with its actual location. This permanently deletes AgentStats history, incidents, and rules.
   ```bash
   rm -rf "/Applications/AgentStats.app" "$HOME/Library/Application Support/AgentStats"
   defaults delete com.agentstats.app
   ```
   If you configured protected Endpoint Security policy handling, remove the root-owned policy for your current account after disabling the extensions. Administrator authorization is required for this deletion.
   ```bash
   sudo rm -rf "/private/var/db/com.agentstats.app/$(id -u)"
   ```
4. Optionally remove the hook configuration backups AgentStats created. Agent session logs and any activity exports you saved elsewhere are separate.
   ```bash
   rm -f ~/.claude/settings.json.agentstats.bak \
         ~/.codex/hooks.json.agentstats.bak \
         ~/.gemini/config/hooks.json.agentstats.bak \
         ~/.gemini/antigravity/hooks.json.agentstats.bak
   ```

---
