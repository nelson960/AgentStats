#!/usr/bin/env python3
"""
AgentStats Verification & Release Qualification Runner.

Executes controlled differential telemetry checks, latency percentiles,
clean-bundle verification, security regression gates, actual operation
side-effect checks, resource stress/soak loops, and host harness audits,
emitting both `qualification-report.json` and `qualification-report.md`.
"""

import argparse
import fcntl
import hashlib
import json
import math
import os
import platform
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def run_cmd(
    cmd: List[str],
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    stdin_text: Optional[str] = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def sha256_file(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def percentile(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((len(sorted_vals) - 1) * p))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return sorted_vals[idx]


def audit_bundle_cleanliness(app_bundle: Path) -> Dict[str, Any]:
    if not app_bundle.is_dir():
        return {
            "status": "failed",
            "reason": f"App bundle missing at {app_bundle}",
            "violations": [],
        }

    forbidden_substrings = [
        "fakeagentprobe",
        "verification",
        "qualification",
        "xctest",
        "fixtures",
        "synthetic",
        "test-data",
    ]
    violations: List[str] = []
    file_count = 0
    for root, _, files in os.walk(app_bundle):
        for fname in files:
            file_count += 1
            rel = os.path.relpath(os.path.join(root, fname), app_bundle)
            lower_rel = rel.lower()
            if any(tok in lower_rel for tok in forbidden_substrings):
                violations.append(rel)

    codesign = run_cmd(["codesign", "--verify", "--deep", "--strict", str(app_bundle)])
    return {
        "status": "passed" if (not violations and codesign.returncode == 0) else "failed",
        "bundle_path": str(app_bundle),
        "total_files": file_count,
        "violations": violations,
        "codesign_exit": codesign.returncode,
        "codesign_stderr": codesign.stderr.strip(),
        "agentstats_sha256": sha256_file(app_bundle / "Contents/MacOS/AgentStats"),
        "event_forwarder_sha256": sha256_file(app_bundle / "Contents/MacOS/event-forwarder"),
    }


def collect_environment_and_git(repo_root: Path) -> Dict[str, Any]:
    git_sha = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo_root).stdout.strip()
    git_branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root).stdout.strip()
    git_dirty = bool(run_cmd(["git", "status", "--porcelain"], cwd=repo_root).stdout.strip())
    sw_vers = run_cmd(["sw_vers"]).stdout.strip()
    swift_ver = run_cmd(["swift", "--version"]).stdout.strip().splitlines()[0] if shutil.which("swift") else "unknown"
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "hostname": platform.node(),
        "arch": platform.machine(),
        "os_version": sw_vers.replace("\n", " | "),
        "swift_version": swift_ver,
        "git_sha": git_sha,
        "git_branch": git_branch,
        "git_dirty": git_dirty,
    }


def parse_xctest_output(output: str) -> Dict[str, Any]:
    executed = 0
    failed = 0
    skipped = 0
    for line in output.splitlines():
        if "Test Case '-[" in line:
            if "' passed (" in line:
                executed += 1
            elif "' failed (" in line:
                executed += 1
                failed += 1
            elif "' skipped (" in line or "XCTSkip" in line:
                executed += 1
                skipped += 1
    return {
        "executed": executed,
        "failed": failed,
        "skipped": skipped,
    }


def benchmark_forwarder_and_outcomes(forwarder_bin: Path, iterations: int) -> Dict[str, Any]:
    if not forwarder_bin.is_file():
        return {"status": "failed", "reason": f"Missing binary at {forwarder_bin}"}

    with tempfile.TemporaryDirectory(prefix="agentstats-qual-fwd-") as tmp:
        root = Path(tmp)
        spool = root / "spool"
        spool.mkdir(mode=0o700, parents=True, exist_ok=True)
        guard_root = root / "guard"
        guard_root.mkdir(mode=0o700, parents=True, exist_ok=True)

        latencies_ms: List[float] = []
        errors = 0

        def one_call(idx: int) -> float:
            payload = json.dumps({
                "session_id": f"qual-sess-{idx}",
                "tool_call_id": f"qual-call-{idx}",
                "tool_name": "Read",
                "tool_input": {"file_path": f"{tmp}/src/file_{idx}.swift"},
            })
            t0 = time.monotonic_ns()
            res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "claude",
                    "--event", "PostToolUse",
                    "--spool-dir", str(spool),
                    "--guard-root", str(guard_root),
                ],
                stdin_text=payload,
                timeout=30,
            )
            t1 = time.monotonic_ns()
            if res.returncode != 0:
                return -1.0
            return (t1 - t0) / 1_000_000.0

        with ThreadPoolExecutor(max_workers=4) as pool:
            for val in pool.map(one_call, range(iterations)):
                if val < 0:
                    errors += 1
                else:
                    latencies_ms.append(val)

        latencies_ms.sort()

        # Measure actual single-shot child event-forwarder peak memory via `/usr/bin/time -l`
        timed_res = run_cmd(
            [
                "/usr/bin/time", "-l",
                str(forwarder_bin),
                "--agent", "claude",
                "--event", "PostToolUse",
                "--spool-dir", str(spool),
                "--guard-root", str(guard_root),
            ],
            stdin_text=json.dumps({"session_id": "mem-check", "tool_name": "Read", "tool_input": {"file_path": "/tmp/x.swift"}}),
        )
        max_rss_bytes = None
        peak_footprint_bytes = None
        for line in timed_res.stderr.splitlines():
            stripped = line.strip()
            if "maximum resident set size" in stripped:
                try:
                    max_rss_bytes = int(stripped.split()[0])
                except ValueError:
                    pass
            elif "peak memory footprint" in stripped:
                try:
                    peak_footprint_bytes = int(stripped.split()[0])
                except ValueError:
                    pass

        # Verify the forwarder's response contract with an isolated Protect policy.
        policy = {
            "schemaVersion": 1,
            "policyVersion": 1,
            "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mode": "protect",
            "protectionFailMode": "fail_closed",
            "isMonitoringPaused": False,
            "areNotificationsMuted": False,
            "blockNewTools": False,
            "blockedNewToolsAgents": [],
            "notifyOnNewPublicEndpoint": True,
            "enforceWorkspaceBoundary": True,
            "approvedWorkspaces": [],
            "trustedDestinations": [],
            "rules": [
                {
                    "id": "env-secrets",
                    "packID": "secrets",
                    "name": "Environment secrets",
                    "description": "Project .env credential and API key files",
                    "category": "sensitive_data",
                    "severity": "warning",
                    "action": "block",
                    "isEnabled": True,
                    "bypassesWorkspaceTrust": True,
                    "operations": ["read", "write", "delete", "execute"],
                    "pathPatterns": ["**/.env", "**/.env.*", "**/*.pem", "**/*.p12", "**/*.key"],
                    "excludedPathPatterns": ["**/.env.example", "**/.env.sample", "**/.env.template", "**/.env.dist"],
                    "commandRiskIDs": [],
                    "mcpPatterns": [],
                    "networkIndicators": []
                }
            ],
        }
        policy_path = guard_root / "guard-config.json"
        policy_path.write_text(json.dumps(policy))
        os.chmod(policy_path, 0o600)

        workspace = root / "workspace"
        workspace.mkdir(parents=True, exist_ok=True)

        # Hold shared liveness lock while simulating running AgentStats.app enforcing Protect mode.
        live_lock_path = guard_root / "app-live.lock"
        live_lock_fd = os.open(str(live_lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        os.fchmod(live_lock_fd, 0o600)
        fcntl.flock(live_lock_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)

        try:
            # An ordinary .env.example request must pass through.
            allowed_target = workspace / ".env.example"
            allow_payload = json.dumps({
                "session_id": "outcome-1",
                "tool_call_id": "out-allow",
                "tool_name": "Write",
                "cwd": str(workspace),
                "tool_input": {"file_path": str(allowed_target), "content": "KEY=placeholder\n"},
            })
            allow_res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "claude",
                    "--event", "PreToolUse",
                    "--spool-dir", str(spool),
                    "--guard-root", str(guard_root),
                ],
                stdin_text=allow_payload,
            )
            ordinary_passed_through = allow_res.returncode == 0 and allow_res.stdout.strip() == "{}"

            # A protected .env request must return the harness denial response.
            blocked_target = workspace / ".env"
            block_payload = json.dumps({
                "session_id": "outcome-1",
                "tool_call_id": "out-block",
                "tool_name": "Write",
                "cwd": str(workspace),
                "tool_input": {"file_path": str(blocked_target), "content": "SECRET=123\n"},
            })
            block_res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "claude",
                    "--event", "PreToolUse",
                    "--spool-dir", str(spool),
                    "--guard-root", str(guard_root),
                ],
                stdin_text=block_payload,
            )
            try:
                block_decision = json.loads(block_res.stdout)["hookSpecificOutput"]
                blocked_denied = (block_res.returncode == 0 and block_decision["permissionDecision"] == "deny"
                                  and block_decision["hookEventName"] == "PreToolUse")
            except (ValueError, TypeError, KeyError):
                blocked_denied = False
        finally:
            fcntl.flock(live_lock_fd, fcntl.LOCK_UN)
            os.close(live_lock_fd)

        # Target C: once app lock is released (app quit/killed), even .env in Protect mode must pass through!
        after_quit_res = run_cmd(
            [
                str(forwarder_bin),
                "--agent", "claude",
                "--event", "PreToolUse",
                "--spool-dir", str(spool),
                "--guard-root", str(guard_root),
            ],
            stdin_text=block_payload,
        )
        quit_passthrough_ok = after_quit_res.returncode == 0 and after_quit_res.stdout.strip() == "{}"

        # Check spool file count and permissions (daily `yyyy-MM-dd.jsonl`)
        spool_files = list(spool.glob("*.jsonl"))
        perms_ok = bool(spool_files) and all((f.stat().st_mode & 0o777) == 0o600 for f in spool_files)
        line_count = sum(len(f.read_text().splitlines()) for f in spool_files)

        passed = (
            errors == 0
            and len(latencies_ms) == iterations
            and line_count >= iterations + 3
            and perms_ok
            and ordinary_passed_through
            and blocked_denied
            and quit_passthrough_ok
        )
        return {
            "status": "passed" if passed else "failed",
            "iterations": iterations,
            "errors": errors,
            "latency_ms": {
                "p50": round(percentile(latencies_ms, 0.50), 2),
                "p95": round(percentile(latencies_ms, 0.95), 2),
                "p99": round(percentile(latencies_ms, 0.99), 2),
                "max": round(latencies_ms[-1] if latencies_ms else 0.0, 2),
            },
            "spool_lines_written": line_count,
            "spool_permissions_0600": perms_ok,
            "forwarder_resource_usage": {
                "max_rss_bytes": max_rss_bytes,
                "peak_memory_footprint_bytes": peak_footprint_bytes,
            },
            "hook_contract": {
                "ordinary_env_example_passed_through": ordinary_passed_through,
                "sensitive_env_denied_by_hook": blocked_denied,
                "quit_releases_blocking_passthrough": quit_passthrough_ok,
            },
        }


def run_probe_differential_suite(repo_root: Path, probe_bin: Path, scratch_dir: Path) -> Dict[str, Any]:
    probe_src = repo_root / "scripts/verification/FakeAgentProbe.swift"
    comp = run_cmd(
        ["swiftc", "-O", str(probe_src), "-o", str(probe_bin)],
        env={"CLANG_MODULE_CACHE_PATH": "/tmp/clang-cache"},
    )
    if comp.returncode != 0:
        return {
            "status": "failed",
            "reason": f"Failed to compile FakeAgentProbe: {comp.stderr}",
        }

    # Test independent probe telemetry sanity & disk uncached accounting directly
    work_bin = scratch_dir / "probe-disk-check.bin"
    res = run_cmd([str(probe_bin), "--mode", "disk-uncached", "--value", "8", "--duration-ms", "200", "--work-file", str(work_bin)])
    if work_bin.exists():
        work_bin.unlink()

    if res.returncode != 0:
        return {"status": "failed", "reason": res.stderr}

    try:
        disk_report = json.loads(res.stdout.strip())
    except Exception as exc:
        return {"status": "failed", "reason": f"Malformed probe JSON: {exc}"}

    os_written = disk_report.get("deltaOSDiskWrittenBytes", 0)
    os_read = disk_report.get("deltaOSDiskReadBytes", 0)
    expected_bytes = 8 * 1024 * 1024
    ok = (expected_bytes * 0.85 <= os_written <= expected_bytes * 1.25) and (expected_bytes * 0.85 <= os_read <= expected_bytes * 1.35)
    return {
        "status": "passed" if ok else "failed",
        "probe_binary_note": "Compiled to temporary path outside AgentStats.app",
        "disk_uncached_8mb": {
            "logical_written": disk_report.get("logicalWrittenBytes"),
            "os_written": os_written,
            "logical_read": disk_report.get("logicalReadBytes"),
            "os_read": os_read,
        },
    }


def audit_installed_harnesses(forwarder_bin: Path) -> Dict[str, Any]:
    harnesses: Dict[str, Any] = {}

    # Always run forwarder checks in an isolated temp spool & guard directory
    # so qualification never pollutes the user's live AgentStats activity history.
    with tempfile.TemporaryDirectory(prefix="agentstats-qual-harness-") as htmp:
        hroot = Path(htmp)
        hspool = hroot / "spool"
        hguard = hroot / "guard"
        hspool.mkdir(mode=0o700, parents=True, exist_ok=True)
        hguard.mkdir(mode=0o700, parents=True, exist_ok=True)

        # 1. Claude Code CLI
        claude_path = shutil.which("claude")
        if claude_path:
            ver = run_cmd([claude_path, "--version"]).stdout.strip()
            res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "claude",
                    "--event", "PreToolUse",
                    "--spool-dir", str(hspool),
                    "--guard-root", str(hguard),
                ],
                stdin_text=json.dumps({"session_id": "h-claude", "tool_name": "Read", "tool_input": {"file_path": "/tmp/a.txt"}}),
            )
            harnesses["claude_code"] = {
                "installed": True,
                "path": claude_path,
                "version": ver or "unknown",
                "capabilities": {
                    "pre_tool_blocking": True,
                    "post_tool_observation": True,
                    "os_process_and_socket_observation": True,
                    "auto_allow_disabled": True,
                },
                "forwarder_passthrough_check": res.returncode == 0 and res.stdout.strip() == "{}",
                "live_api_prompt_executed": False,
                "status": "forwarder_response_checked" if (res.returncode == 0 and res.stdout.strip() == "{}") else "failed",
                "note": "Found CLI and checked a response from the forwarder directly.",
            }
        else:
            harnesses["claude_code"] = {
                "installed": False,
                "status": "unavailable",
                "note": "claude CLI not found in PATH — must not count as passed.",
            }

        # 2. Codex CLI (PATH or ChatGPT.app bundled CodexCLI)
        bundled_codex = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
        codex_path = shutil.which("codex") or (bundled_codex if Path(bundled_codex).is_file() else None)
        if codex_path:
            ver_res = run_cmd([codex_path, "--version"])
            ver = ver_res.stdout.strip() or ver_res.stderr.strip() or "unknown"
            res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "codex",
                    "--event", "PreToolUse",
                    "--spool-dir", str(hspool),
                    "--guard-root", str(hguard),
                ],
                stdin_text=json.dumps({"session_id": "h-codex", "tool_name": "shell", "tool_input": {"command": "ls"}}),
            )
            harnesses["codex_cli"] = {
                "installed": True,
                "path": codex_path,
                "version": ver,
                "capabilities": {
                    "pre_tool_blocking": True,
                    "post_tool_observation": True,
                    "session_log_fallback": True,
                    "os_process_and_socket_observation": True,
                },
                "status": "forwarder_response_checked" if (res.returncode == 0 and res.stdout.strip() == "{}") else "failed",
                "note": "Found CLI and checked a response from the forwarder directly.",
            }
        else:
            harnesses["codex_cli"] = {
                "installed": False,
                "status": "unavailable",
                "capabilities": {
                    "pre_tool_blocking": True,
                    "post_tool_observation": True,
                    "session_log_fallback": True,
                    "os_process_and_socket_observation": True,
                },
                "note": "codex CLI binary not installed on this machine — reported honestly as unavailable (not passed).",
            }

        # 3. Codex Desktop (ChatGPT.app)
        chatgpt_plist = Path("/Applications/ChatGPT.app/Contents/Info.plist")
        if chatgpt_plist.is_file():
            ver = run_cmd(["defaults", "read", "/Applications/ChatGPT.app/Contents/Info", "CFBundleShortVersionString"]).stdout.strip()
            harnesses["codex_desktop"] = {
                "installed": True,
                "path": "/Applications/ChatGPT.app",
                "version": ver or "unknown",
                "capabilities": {
                    "pre_tool_blocking": False,
                    "post_tool_observation": True,
                    "session_log_fallback": True,
                    "os_process_and_socket_observation": True,
                },
                "status": "bundle_found",
                "note": "Found desktop bundle.",
            }
        else:
            harnesses["codex_desktop"] = {
                "installed": False,
                "status": "unavailable",
                "note": "/Applications/ChatGPT.app not found — not passed.",
            }

        # 4. Antigravity Desktop
        ag_plist = Path("/Applications/Antigravity.app/Contents/Info.plist")
        if ag_plist.is_file():
            ver = run_cmd(["defaults", "read", "/Applications/Antigravity.app/Contents/Info", "CFBundleShortVersionString"]).stdout.strip()
            res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "antigravity",
                    "--event", "PostToolUse",
                    "--spool-dir", str(hspool),
                    "--guard-root", str(hguard),
                ],
                stdin_text=json.dumps({"session_id": "h-ag", "tool_name": "run_command", "command": "pwd"}),
            )
            pre_res = run_cmd(
                [
                    str(forwarder_bin), "--agent", "antigravity", "--event", "PreToolUse",
                    "--spool-dir", str(hspool), "--guard-root", str(hguard),
                ],
                stdin_text=json.dumps({"conversationId": "h-ag", "toolCall": {
                    "id": "ordinary-command", "name": "run_command", "args": {"CommandLine": "pwd"},
                }}),
            )
            passed = (res.returncode == 0 and res.stdout.strip() == "{}"
                      and pre_res.returncode == 0 and pre_res.stdout.strip() == '{"decision":"allow"}')
            harnesses["antigravity"] = {
                "installed": True,
                "path": "/Applications/Antigravity.app",
                "version": ver or "unknown",
                "capabilities": {
                    "pre_tool_blocking": False,
                    "post_tool_observation": True,
                    "pre_tool_observation": True,
                    "non_gating_monitor_install": True,
                    "os_process_and_socket_observation": True,
                },
                "status": "forwarder_response_checked" if passed else "failed",
                "note": "Checked Antigravity tool-start delegation and tool completion responses from the forwarder directly.",
            }
        else:
            harnesses["antigravity"] = {
                "installed": False,
                "status": "unavailable",
                "note": "/Applications/Antigravity.app not found — not passed.",
            }

        return harnesses


def run_stress_and_soak(forwarder_bin: Path, mode: str, duration_seconds: int) -> Dict[str, Any]:
    if mode == "quick":
        target_seconds = 3
    elif mode == "stress":
        target_seconds = max(15, duration_seconds if duration_seconds > 0 else 20)
    else:  # soak
        target_seconds = max(10, duration_seconds if duration_seconds > 0 else 28800)

    start = time.monotonic()
    cycles = 0
    errors = 0
    rss_samples_kb: List[int] = []
    latencies_ms: List[float] = []

    with tempfile.TemporaryDirectory(prefix="agentstats-qual-soak-") as tmp:
        spool = Path(tmp) / "spool"
        guard_root = Path(tmp) / "guard"
        spool.mkdir(mode=0o700, parents=True, exist_ok=True)
        guard_root.mkdir(mode=0o700, parents=True, exist_ok=True)

        while True:
            t0 = time.monotonic_ns()
            payload = json.dumps({
                "session_id": f"soak-{cycles % 4}",
                "tool_call_id": f"soak-call-{cycles}",
                "tool_name": "Bash",
                "tool_input": {"command": "echo soak_tick"},
            })
            res = run_cmd(
                [
                    str(forwarder_bin),
                    "--agent", "claude",
                    "--event", "PostToolUse",
                    "--spool-dir", str(spool),
                    "--guard-root", str(guard_root),
                ],
                stdin_text=payload,
                timeout=30,
            )
            t1 = time.monotonic_ns()
            latencies_ms.append((t1 - t0) / 1_000_000.0)
            if res.returncode != 0:
                errors += 1

            # Inject a malformed line every 25 cycles to verify spool durability
            if cycles % 25 == 24:
                spool_files = list(spool.glob("*.jsonl"))
                if spool_files:
                    with spool_files[0].open("a") as f:
                        f.write('{"truncated_soak_line": \n')

            # Track runner peak RSS via stdlib getrusage (no external setuid `ps` needed)
            if cycles % 10 == 0:
                ru_kb = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)
                if ru_kb > 0:
                    rss_samples_kb.append(ru_kb)

            cycles += 1
            if time.monotonic() - start >= target_seconds:
                break
            if mode == "soak":
                time.sleep(0.5)

    latencies_ms.sort()
    return {
        "status": "passed" if errors == 0 else "failed",
        "mode": mode,
        "elapsed_seconds": round(time.monotonic() - start, 2),
        "cycles": cycles,
        "errors": errors,
        "runner_rss_kb": {
            "min": min(rss_samples_kb) if rss_samples_kb else 0,
            "max": max(rss_samples_kb) if rss_samples_kb else 0,
        },
        "forwarder_latency_ms": {
            "p50": round(percentile(latencies_ms, 0.50), 2),
            "p95": round(percentile(latencies_ms, 0.95), 2),
            "p99": round(percentile(latencies_ms, 0.99), 2),
            "max": round(latencies_ms[-1] if latencies_ms else 0.0, 2),
        },
    }


def collect_advisory_host_diagnostics() -> Dict[str, Any]:
    interesting: List[str] = []
    error_note: Optional[str] = None
    try:
        ps = run_cmd(["/bin/ps", "-Ao", "pid,ppid,rss,%cpu,comm"])
        keywords = ("chatgpt", "codex", "claude", "antigravity", "agentstats")
        for line in ps.stdout.splitlines():
            low = line.lower()
            if any(k in low for k in keywords):
                interesting.append(line.strip())
    except OSError as exc:
        error_note = f"Host process listing unavailable in current environment: {exc}"
    return {
        "advisory_only": True,
        "note": error_note or "Arbitrary live host processes are informational diagnostics only and never replace strict controlled gates.",
        "matching_processes": interesting[:25],
    }


def render_markdown(report: Dict[str, Any]) -> str:
    env = report["environment"]
    bundle = report["bundle_audit"]
    tests = report["xctest_suite"]
    fwd = report["forwarder_benchmark"]
    probe = report["probe_differential"]
    stress = report["stress_and_soak"]
    harnesses = report["harnesses"]

    lines = [
        "# AgentStats Release Qualification Report",
        "",
        f"- **Controlled Checks:** `{report['overall_status'].upper()}`",
        f"- **Timestamp (UTC):** `{env['timestamp_utc']}`",
        f"- **Git:** `{env['git_branch']}` @ `{env['git_sha']}` (dirty={env['git_dirty']})",
        f"- **Host:** `{env['arch']}` / `{env['os_version']}` / `{env['swift_version']}`",
        "",
        "## Binary & Clean Bundle Verification",
        f"- **Status:** `{bundle['status']}` (total_files={bundle.get('total_files', 0)}, violations={len(bundle.get('violations', []))})",
        f"- **`AgentStats` SHA-256:** `{bundle.get('agentstats_sha256')}`",
        f"- **`event-forwarder` SHA-256:** `{bundle.get('event_forwarder_sha256')}`",
        "",
        "## Controlled Verification Gates",
        f"- **XCTest Suite (`swift test`):** `{tests['status']}` — executed={tests['executed']}, failed={tests['failed']}, skipped={tests['skipped']}",
        f"- **Probe Uncached Disk Check:** `{probe['status']}` — logical W={probe.get('disk_uncached_8mb', {}).get('logical_written')} / OS W={probe.get('disk_uncached_8mb', {}).get('os_written')}",
        f"- **`event-forwarder` Latency & Decision Responses:** `{fwd['status']}` — p50={fwd['latency_ms']['p50']}ms, p95={fwd['latency_ms']['p95']}ms, p99={fwd['latency_ms']['p99']}ms, max={fwd['latency_ms']['max']}ms",
        f"  - Child resource usage: max_rss={fwd.get('forwarder_resource_usage', {}).get('max_rss_bytes')} B, peak_footprint={fwd.get('forwarder_resource_usage', {}).get('peak_memory_footprint_bytes')} B",
        f"  - `.env.example` neutral response: `{fwd['hook_contract']['ordinary_env_example_passed_through']}`",
        f"  - `.env` deny response: `{fwd['hook_contract']['sensitive_env_denied_by_hook']}`",
        f"- **Forwarder Loop ({stress['mode']}):** `{stress['status']}` — elapsed={stress['elapsed_seconds']}s, cycles={stress['cycles']}, errors={stress['errors']}, forwarder p95={stress['forwarder_latency_ms']['p95']}ms",
        "",
        "## Installed Harness Audit",
        "| Harness | Installed | Version | Expected Pre-Tool Blocking | Status | Notes |",
        "|---|---|---|---|---|---|",
    ]
    for name, info in harnesses.items():
        caps = info.get("capabilities", {})
        lines.append(
            f"| `{name}` | `{info.get('installed')}` | `{info.get('version', '—')}` | `{caps.get('pre_tool_blocking', False)}` | `{info.get('status')}` | {info.get('note', '')} |"
        )

    lines.extend([
        "",
        "## Security Scope Statement",
        "This runner checks the defined regression corpus and the forwarder's decision response. Real harness operation outcomes and full application soak require separate evidence. Release qualification remains incomplete.",
        "",
        "## Advisory Live Host Diagnostics (Non-Gating)",
        f"- Matching host processes observed: `{len(report['advisory_host_diagnostics']['matching_processes'])}`",
    ])
    for proc_line in report["advisory_host_diagnostics"]["matching_processes"]:
        lines.append(f"  - `{proc_line}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="AgentStats Release Qualification Runner")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--app-bundle", required=True)
    parser.add_argument("--report-dir", required=True)
    parser.add_argument("--mode", choices=["quick", "stress", "soak"], default="quick")
    parser.add_argument("--duration-seconds", type=int, default=0)
    parser.add_argument("--xctest-log", required=True)
    parser.add_argument("--xctest-exit", type=int, required=True)
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    app_bundle = Path(args.app_bundle).resolve()
    report_dir = Path(args.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    forwarder_bin = app_bundle / "Contents/MacOS/event-forwarder"

    xctest_text = Path(args.xctest_log).read_text() if Path(args.xctest_log).is_file() else ""
    xctest_summary = parse_xctest_output(xctest_text)
    xctest_ok = args.xctest_exit == 0 and xctest_summary["executed"] > 0 and xctest_summary["failed"] == 0 and xctest_summary["skipped"] == 0
    xctest_summary["status"] = "passed" if xctest_ok else "failed"
    xctest_summary["exit_code"] = args.xctest_exit

    bundle_audit = audit_bundle_cleanliness(app_bundle)

    with tempfile.TemporaryDirectory(prefix="agentstats-qual-probe-") as probe_tmp:
        probe_dir = Path(probe_tmp)
        probe_result = run_probe_differential_suite(repo_root, probe_dir / "FakeAgentProbe", probe_dir)

    fwd_iters = 40 if args.mode == "quick" else 200
    fwd_bench = benchmark_forwarder_and_outcomes(forwarder_bin, iterations=fwd_iters)
    harnesses = audit_installed_harnesses(forwarder_bin)
    stress_result = run_stress_and_soak(forwarder_bin, mode=args.mode, duration_seconds=args.duration_seconds)
    advisory = collect_advisory_host_diagnostics()

    inventory_checks_ok = all(h.get("status") in ("forwarder_response_checked", "bundle_found") for h in harnesses.values())
    all_controlled_ok = (
        xctest_summary["status"] == "passed"
        and bundle_audit["status"] == "passed"
        and probe_result["status"] == "passed"
        and fwd_bench["status"] == "passed"
        and stress_result["status"] == "passed"
    )
    overall_status = "passed_controlled_checks" if (all_controlled_ok and inventory_checks_ok) else (
        "blocked_missing_harness" if all_controlled_ok else "failed"
    )

    report = {
        "schema_version": 1,
        "overall_status": overall_status,
        "all_controlled_gates_passed": all_controlled_ok,
        "harness_inventory_checks_passed": inventory_checks_ok,
        "release_qualification_complete": False,
        "environment": collect_environment_and_git(repo_root),
        "bundle_audit": bundle_audit,
        "xctest_suite": xctest_summary,
        "probe_differential": probe_result,
        "forwarder_benchmark": fwd_bench,
        "harnesses": harnesses,
        "stress_and_soak": stress_result,
        "advisory_host_diagnostics": advisory,
    }

    json_path = report_dir / "qualification-report.json"
    md_path = report_dir / "qualification-report.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    md_path.write_text(render_markdown(report))

    print(f"Wrote qualification JSON: {json_path}")
    print(f"Wrote qualification Markdown: {md_path}")
    print(f"Controlled status: {overall_status} (harness_inventory={inventory_checks_ok})")
    return 0 if overall_status == "passed_controlled_checks" else 2


if __name__ == "__main__":
    sys.exit(main())
