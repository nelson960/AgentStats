<div align="center">
  <img src="docs/assets/app-icon.png" alt="AgentStats" width="88" height="88" />
  <h1>AgentStats</h1>
  <p><strong>Stats for AI coding agents.</strong></p>
  <p>Native macOS menu bar monitor showing what Claude Code, Codex, and Antigravity are doing on your Mac in real time.</p>
  <p>
    <img src="https://img.shields.io/badge/platform-macOS%2014%2B-black" alt="platform macOS 14+" />
    <img src="https://img.shields.io/badge/language-Swift-F05138" alt="language Swift" />
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="license MIT" />
    <img src="https://img.shields.io/badge/release-v0.1.1-brightgreen" alt="release v0.1.1" />
    <img src="https://img.shields.io/badge/privacy-local--first-teal" alt="privacy local-first" />
  </p>
</div>

---

## Install

1. Download `AgentStats-v0.1.1-universal.dmg` (or `.zip`) from [Releases](../../releases).
2. Drag **AgentStats.app** into `/Applications` and launch it.
3. Open **Settings** (gear icon) and click **Enable** for each agent you want to monitor.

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
</table>

---

## Supported Agents

| Agent           | Hook Config                                                            | Monitored Activity                                                                 |
| --------------- | ---------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| **Claude Code** | `~/.claude/settings.json`                                              | Session, prompt, notification, pre/post tool calls, failures, process CPU/RAM      |
| **Codex**       | `~/.codex/hooks.json`                                                  | Session & tool hooks + read-only `~/.codex/sessions` log tailing & process CPU/RAM |
| **Antigravity** | `~/.gemini/config/hooks.json` _(+ `~/.gemini/antigravity/hooks.json`)_ | Session, invocation, pre/post tool hooks (`agentstats` group), process CPU/RAM     |

---

## Features & Requirements

- **Live menu bar counter & 60s sparkline** showing active agents, in-flight calls, and calls today
- **Current & recent activity feed** with search, filters, sorting, expandable event details, and tool usage bar
- **Per-agent process stats** (CPU %, RSS memory, child workers) and instant wake recovery after sleep
- **Non-destructive hook setup** with automatic `.agentstats.bak` backups and **Launch at Login**
- **Requires** macOS 14.0 (Sonoma)+ on Apple Silicon or Intel (universal binary)

---

## Privacy & Limitations

- **Local-first:** No external servers, analytics, or telemetry.
- **Privacy-conscious:** Known credential patterns are redacted before event metadata is written to disk.
- **Metadata only:** No conversation text, model responses, or full tool outputs are intentionally collected.
- **Automatic cleanup:** Local activity logs are automatically removed after seven days.
- **Non-invasive:** AgentStats does not modify agent permissions, approval policies, or sandbox behavior.
- **App location:** Keep `AgentStats.app` in `/Applications`. If you move the app after enabling hooks, open **Settings** and click **Repair**.

---

## Build from Source

```bash
git clone https://github.com/nelson960/AgentStats.git
cd AgentStats
swift test
./scripts/build_app.sh   # outputs build/AgentStats.app
./scripts/release.sh     # outputs dist/*.zip, *.dmg, *.sha256
```

---

## Uninstall

1. In **AgentStats → Settings**, click **Remove All** (or **Disable** / **Remove** for each agent), uncheck **Launch AgentStats at login**, and quit the app.
   *(If you deleted `AgentStats.app` first without disabling hooks, remove the `event-forwarder` entries from `~/.claude/settings.json`, `~/.codex/hooks.json`, and `~/.gemini/config/hooks.json`.)*
2. Remove the app, local spool, preferences, and optional `.agentstats.bak` backups:
   ```bash
   rm -rf /Applications/AgentStats.app ~/Library/Application\ Support/AgentStats
   defaults delete com.agentstats.app 2>/dev/null || true
   rm -f ~/.claude/settings.json.agentstats.bak \
         ~/.codex/hooks.json.agentstats.bak \
         ~/.gemini/config/hooks.json.agentstats.bak \
         ~/.gemini/antigravity/hooks.json.agentstats.bak
   ```

---
