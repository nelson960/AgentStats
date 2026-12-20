# Changelog

All notable changes to AgentStats are documented in this file.

## [0.3.0] - 2026-12-21

### Added

- Session and subagent investigation, model information, reported token usage, and per-session activity in the unified Agent Guard window.
- Optional macOS Endpoint Security observation and scoped enforcement of protected files, executables, and processes.
- Optional Network Filter observation and explicit destination blocking.
- Authenticated system policy storage, revision checks, and scoped session restrictions that preserve native harness security policies.
- Configurable 30- or 60-day local history retention (default 60), source and attribution information, incident evidence links, and bulk alert acknowledgement.

### Fixed

- Simplified Guard to Monitor and Protect, with existing Warn preferences migrated to Monitor. Scoped session restrictions no longer activate unrelated global blocking.
- Corrected process, session, token, network, and activity totals, including closed TCP sockets and exact recorded tool counts.
- Improved permission-status reporting, hook recovery, secure SQLite persistence, deduplication, export filtering, and incident grouping.
- Reduced background CPU and memory use by avoiding hidden-window rendering and expensive unnecessary history queries.
- Corrected early Endpoint Security attribution for nested agents issuing authorization requests before process-lifecycle notifications arrive.
- Corrected audio stream start detection for persistent audio clients and preserved separate starts in history.
- Recognized Antigravity command exit status from its reported result metadata without retaining tool output.
- Corrected storage-limit pruning so reusable database pages, obsolete search index segments, and transient WAL frames do not cause recent activity to be deleted unnecessarily.
- Isolated Endpoint Security and Network Filter observation buffers, policy path matching, process identities and cursors by the authenticated macOS account.
- Corrected Endpoint Security client teardown, FDA recovery, scoped filesystem metadata and link authorization, and macOS 14 event availability.
- Serialized Guard policy edits and committed OS corroboration with durable observation cursors. Preserved reconciled tool states and corrected session-token replay.
- Retired recurring full history backups, reclaimed reusable SQLite space in bounded maintenance passes, and applied the same retention period to activity, incidents and session/token history.
- Improved Codex hook trust-state detection, including pre-tool trust approval and disabled hook settings.
- Redacted known clipboard payloads and simulated typed text before storing activity metadata.
- Preserved denied-operation records while monitoring is paused and surfaced scoped exception removal failures.
- Clarified quit behavior and independent system-extension coverage.
- Updated Developer ID signing, notarization, universal app packaging, and release documentation.

## [0.2.0] - 2026-12-07

### Added

- **Agent Guard window & policy engine** (`Monitor`, `Warn`, and `Protect` modes):
  - Dedicated **Agent Guard** window (`Incidents` and `Activity Log` tabs) with emergency **Stop** / **Block New Tools** controls, one-time allow exceptions, trusted workspaces, and destination allowlists.
  - Built-in rule set covering credential paths (`~/.ssh`, cloud credentials, `.env` secrets, keychain/browser data), personal documents and outside-workspace writes, shell/system persistence, git/agent-config tampering, destructive/download-and-execute commands, privilege escalation, unapproved MCP tools, and new public network endpoints.
  - Safe two-step process stop confirmation (`SIGTERM` -> exit verification, with optional `SIGKILL` escalation and explicit exclusions for protected/unrelated processes) and automatic hook guard pause on clean app quit.
- **Persistent SQLite History & Activity Log**:
  - 7-day SQLite full-text searchable activity, affected file/resource, and security-incident history (`~/Library/Application Support/AgentStats/history.sqlite`) with daily JSONL journal recovery, 128 MB retention cap, and CSV/JSON export.
- **Deep Process, Disk I/O, Network & Model Telemetry**:
  - Per-agent inspector tabs (`Processes`, `Disk`, `Network`, `Tools`) powered by Darwin `libproc` (`proc_pid_rusage` v4 + socket inspection via `PROC_PIDFDSOCKETINFO`) with CPU %, physical memory footprint (`ri_phys_footprint`), disk read/write totals & throughput, IPv4/IPv6/UDP active/recent socket lifecycle tracking, and PID-reuse validation.
  - Active/latest model attribution from harness hooks and read-only local transcript/session files for Claude Code, Codex, and Antigravity.
- **UI, Packaging & Reliability**:
  - Light and Dark mode refinements, expanded per-agent inspector UI, Settings health badges (`Hook event received` vs `Hooks installed`), asset-catalog app icons (`Assets.xcassets`), single-instance app lease (`AppLivenessLease`), and updated documentation/screenshots.
  - Styled macOS drag-to-Applications `.dmg` installer layout (`scripts/render_dmg_background.swift`, no extra readme file inside the mounted DMG) and ad-hoc signing fallback in `.github/workflows/release.yml`.

### Fixed

- Prevented false purple `Background worker activity` and `In flight` spikes on idle Codex desktop/VS Code sessions by evaluating `isRuntimeHelperProcess` before truncating long command lines (`readCommandLine`) and scoping `hasNonDesktopCLIWorkload` CPU/disk I/O strictly to non-helper roots.
- Preserved nested shell commands and multi-file `apply_patch` file operations accurately across activity summaries, history indexing, and guard policy checks.
- Hardened spool writes (symlink/hard-link/FIFO rejection, user-only `0600`/`0700` permissions), FSEvents tailing across atomic file/directory replacements, and atomic SQLite batch transactions.
- Improved CI verification (`FakeAgentProbe` cumulative CPU pacing and VM-aware multi-core test bounds).

## [0.1.1] - 2026-12-02

### Fixed

- Removed stale hook detection issues when repairing/uninstalling integrations.
- Improved Codex activity gating, `FileWatcher` teardown on stop, and popover contrast.

## [0.1.0] - 2026-12-02

### Added

- Initial release of AgentStats: macOS menu bar monitor for Claude Code, Codex, and Antigravity with live 60s activity graph, current/recent tool activity feeds, non-destructive hook setup (`event-forwarder`), and universal (`arm64` + `x86_64`) `.zip`/`.dmg` release packaging.

[0.3.0]: https://github.com/nelson960/AgentStats/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/nelson960/AgentStats/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/nelson960/AgentStats/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/nelson960/AgentStats/releases/tag/v0.1.0
