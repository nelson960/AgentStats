<div align="center">
  <img src="docs/assets/app-icon.png" alt="AgentStats" width="88" height="88" />
  <h1>AgentStats</h1>
  <p><strong>Stats for AI coding agents.</strong></p>
  <p>Native macOS menu bar monitoring and Agent Guard for Claude Code, Codex, and Antigravity.</p>
  <p>
    <img src="https://img.shields.io/badge/platform-macOS%2014%2B-black" alt="platform macOS 14+" />
    <img src="https://img.shields.io/badge/language-Swift-F05138" alt="language Swift" />
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license MIT" />
    <img src="https://img.shields.io/badge/version-v0.3.0-brightgreen" alt="version v0.3.0" />
    <img src="https://img.shields.io/badge/privacy-local--first-teal" alt="privacy local-first" />
  </p>
</div>

---

## Install

1. Download `AgentStats-v0.3.0-universal.dmg` (or `.zip`) from [Releases](../../releases).
2. Drag **AgentStats.app** into `/Applications` and launch it.
3. Open **Settings** (gear icon) and enable the integrations for the agents you want to monitor. Start or reload the corresponding agent sessions so they load their hooks.

In Codex, review and trust the AgentStats hooks through `/hooks` in the CLI or **Settings → Hooks** in the desktop app. Codex may ask for a new review if a hook command changes, for example after you move the app. AgentStats writes the default `~/.codex/hooks.json` file. Sessions using a separate `CODEX_HOME` use that home’s hook configuration. [Codex hook setup](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks)

Public release packages use Developer ID signing and Apple notarization. Local development builds may require additional macOS approvals.

### Optional macOS observation

The standard integrations work without Full Disk Access or system extensions. In **Settings → Agent Guard → macOS Observation**, enable either optional component independently.

| Component | Purpose | macOS approval |
| --- | --- | --- |
| Endpoint Security | Independent file and process observations, plus core protected file and process enforcement in Protect. | Approve the Security Extension and grant Full Disk Access to AgentStats Endpoint Security. |
| Network Filter | Independent network destination and transfer-size observations, plus explicit destination blocking in Protect. | Approve the Network Extension and enable the AgentStats filter in Network settings. |

Full Disk Access grants broad access to protected user data. It is optional for AgentStats and required for Endpoint Security on the macOS 27.3 configuration tested. The Network Filter does not require Full Disk Access.

The extension approval and the actual network filter configuration are managed separately in System Settings.

---

## Screenshots

The current interface supports light, dark, and system appearance. This animated walkthrough shows a new disposable file appearing in the live Activity Log, its macOS-observed evidence, and a previously verified blocked-operation incident.

<div align="center">
  <img src="docs/assets/agentstats-demo.gif" alt="AgentStats live Activity Log and Agent Guard incident walkthrough" width="900" />
</div>

[View the full-resolution Activity Log screenshot](docs/assets/screenshot-activity.png).

The following screenshots show the current Settings and Agent Guard interface using synthetic qualification evidence.

<table>
  <tr>
    <th align="center">Settings &amp; Optional macOS Observation</th>
    <th align="center">Agent Guard Incidents</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/assets/screenshot-settings.png" alt="AgentStats settings with Monitor and Protect and optional observations" width="360" /></td>
    <td align="center"><img src="docs/assets/screenshot-guard.png" alt="Agent Guard displaying a synthetic Endpoint Security denial and supporting evidence" width="520" /></td>
  </tr>
</table>

---

## Supported Agents

| Agent           | Hook Config                                                            | Monitored Activity                                                                 |
| --------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| **Claude Code** | `~/.claude/settings.json`                                              | Session, prompt, notification, pre/post tool calls, failures, process CPU/RAM, disk I/O & sockets |
| **Codex**       | `~/.codex/hooks.json`                                                  | Session & tool hooks + read-only `~/.codex/sessions` log tailing, process CPU/RAM, disk I/O & sockets |
| **Antigravity** | `~/.gemini/config/hooks.json` _(+ `~/.gemini/antigravity/hooks.json`)_ | Session, invocation, pre/post tool hooks (`agentstats` group), process CPU/RAM, disk I/O & sockets |

Antigravity sends tool starts and completions through hooks. AgentStats follows the documented decision format. Pre-tool blocking in the Antigravity desktop app remains unverified. Claude Code and Codex CLI hook blocking has been verified through actual harness operations. Codex Desktop hook enforcement depends on the installed version, hook configuration, and trust approval. [Antigravity hook documentation](https://antigravity.google/docs/hooks/)

Browser automation, computer use, app control, screen capture, clipboard, and remote tool activity can appear as distinct categories in the Activity Log when the agent reports identifiable operations. Independent macOS observations can contribute process, file, network, system-service, and sampled audio stream starts. Short audio streams between process refreshes may be missed. Coverage depends on available metadata and process attribution. AgentStats does not capture screen pixels, record audio, or provide a complete record of interactions inside other apps. Native harness and macOS permissions can prevent requested app interactions.

---

## Features & Requirements

- **Live menu bar counter & 60s sparkline** showing detected agents, in-flight work, and calls today
- **Current & recent activity feed** with search, filters, sorting, expandable event details, and tool usage bar
- **Per-agent process stats** with CPU, physical memory footprint, disk I/O, child workers, and observed network connections
- **Agent Guard** with Sessions, Incidents, and a searchable local Activity Log, configurable rules, scoped exceptions, and process controls
- **Session and token observability** including reported model, provider, token usage, turns, subagents, and session lifecycle when available
- **Monitor and Protect modes** with optional independent Endpoint Security and Network Filter coverage
- **Non-destructive hook setup** with automatic `.agentstats.bak` backups and **Launch at Login**
- **Requires** macOS 14.0 (Sonoma)+ (universal Apple Silicon and Intel binary). Release qualification has been performed on Apple Silicon; native Intel and macOS 14 runtime compatibility remain unverified.

---

## Privacy & Limitations

- **Local-first:** No external servers, analytics, or telemetry.
- **Privacy-conscious:** Known credential patterns are redacted before event metadata is written to disk.
- **Metadata only:** No conversation text, model responses, or full tool outputs are intentionally collected.
- **Automatic cleanup:** Detailed local history follows the configured retention period (30 days by default), subject to storage limits. Security incidents have longer retention. Cleanup runs at launch and after wake. Codex retains its own session logs independently.
- **Non-invasive:** AgentStats does not modify agent permissions, approval policies, or sandbox behavior.
- **Hooks off:** Process/socket sampling and local session logs can provide independent activity evidence when hooks are missing. Turning an agent integration off in Settings also opts that agent out of ordinary app-level monitoring. Enabled macOS protection continues independently of the hooks.
- **App location:** Keep `AgentStats.app` in `/Applications`. If you move the app after enabling hooks, open **Settings** and click **Repair**.

### Protection coverage

- **Monitor** records supported activity and incidents. **Protect** blocks supported pre-tool requests matched by enabled Block rules. Explicit session restrictions operate independently of the global mode.
- Endpoint Security can enforce eligible non-waivable file, execution and process-interference rules, including protection of AgentStats storage and hook configuration. General credential-read protection relies on supported pre-tool hooks.
- The Network Filter can deny new outbound connections to explicitly blocked destinations from attributed agent processes, including local TCP and UDP. Explicit destination blocks apply across attributed agents until the destination rule is changed.
- Quitting AgentStats stops app-level monitoring and hook blocking. Enabled macOS extensions can continue enforcing their applied policies. Disabling the appropriate extension or filter in System Settings changes that coverage.

Activity evidence distinguishes harness reports, macOS observations and correlated activity. Very short-lived file opens can occur before process-specific observation is enrolled. Hosted tools, detached or unattributed processes, established network connections, and missing destination metadata have limited coverage. Native agent sandbox and permission policies remain in effect.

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
2. If you enabled the optional system extensions, turn them off in **System Settings → General → Login Items & Extensions**. In **System Settings → Network → Filters & Proxies** (or **VPN & Filters**), turn off and remove the AgentStats Network Filter configuration if it remains listed. This removes the filter's managed policy as well as disabling its traffic filtering. Restart macOS after removal if System Settings reports extension registrations awaiting cleanup.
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
