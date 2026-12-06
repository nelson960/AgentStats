#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="quick"
DURATION_SECONDS=0
REPORT_DIR="$ROOT_DIR/build/qualification"
APP_BUNDLE="${OUT_APP_BUNDLE:-$ROOT_DIR/build/AgentStats.app}"
TEST_SCRATCH="${SWIFT_TEST_SCRATCH_PATH:-/tmp/agentstats-test}"
BUILD_SCRATCH="${SWIFT_SCRATCH_PATH:-/tmp/agentstats-release}"
SKIP_BUILD=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:?missing value for --mode}"
      shift 2
      ;;
    --duration-seconds)
      DURATION_SECONDS="${2:?missing value for --duration-seconds}"
      shift 2
      ;;
    --report-dir)
      REPORT_DIR="${2:?missing value for --report-dir}"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --help|-h)
      cat <<'USAGE'
Usage: scripts/verify_accuracy.sh [options]

Options:
  --mode <quick|stress|soak>   Verification intensity (default: quick)
  --duration-seconds <N>       Duration for stress/soak runs (e.g. 28800 for 8h soak, 86400 for 24h)
  --report-dir <dir>           Output directory for qualification-report.{json,md}
USAGE
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$REPORT_DIR"
XCTEST_LOG="$REPORT_DIR/xctest.log"

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "=== [1/4] Building release AgentStats.app bundle ==="
  OUT_APP_BUNDLE="$APP_BUNDLE" \
  SWIFT_SCRATCH_PATH="$BUILD_SCRATCH" \
  SWIFT_DISABLE_SANDBOX=1 \
  CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-/tmp/clang-cache}" \
    "$ROOT_DIR/scripts/build_app.sh"
else
  echo "=== [1/4] Skipping build (--skip-build); verifying existing $APP_BUNDLE ==="
fi

echo "=== [2/4] Running full Swift test suite (unit + differential + security + concurrency) ==="
set +e
CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-/tmp/clang-cache}" \
TMPDIR="${TMPDIR:-/tmp}" \
AGENTSTATS_EVENT_FORWARDER="$APP_BUNDLE/Contents/MacOS/event-forwarder" \
  swift test --package-path "$ROOT_DIR" --disable-sandbox --scratch-path "$TEST_SCRATCH" 2>&1 | tee "$XCTEST_LOG"
XCTEST_EXIT=${PIPESTATUS[0]}
set -e

echo "=== [3/4] Running qualification benchmarks, bundle cleanliness audit & harness checks ==="
QUAL_EXIT=0
/usr/bin/python3 "$ROOT_DIR/scripts/verification/run_qualification.py" \
  --repo-root "$ROOT_DIR" \
  --app-bundle "$APP_BUNDLE" \
  --report-dir "$REPORT_DIR" \
  --mode "$MODE" \
  --duration-seconds "$DURATION_SECONDS" \
  --xctest-log "$XCTEST_LOG" \
  --xctest-exit "$XCTEST_EXIT" || QUAL_EXIT=$?

echo "=== [4/4] Summary ==="
cat "$REPORT_DIR/qualification-report.md"
exit "$QUAL_EXIT"
