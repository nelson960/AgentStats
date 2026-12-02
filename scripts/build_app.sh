#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="${OUT_APP_BUNDLE:-$BUILD_DIR/AgentStats.app}"
CONTENTS_DIR="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"

SWIFT_BUILD_FLAGS=(-c release)
if [ -n "${SWIFT_SCRATCH_PATH:-}" ]; then
  SWIFT_BUILD_FLAGS+=(--scratch-path "$SWIFT_SCRATCH_PATH")
fi
if [ "${SWIFT_DISABLE_SANDBOX:-0}" = "1" ]; then
  SWIFT_BUILD_FLAGS+=(--disable-sandbox)
fi
if [ "${BUILD_UNIVERSAL:-0}" = "1" ]; then
  echo "Building universal (arm64 + x86_64) release binaries..."
  SWIFT_BUILD_FLAGS+=(--arch arm64 --arch x86_64)
elif [ -n "${BUILD_ARCH:-}" ]; then
  echo "Building $BUILD_ARCH release binaries..."
  SWIFT_BUILD_FLAGS+=(--arch "$BUILD_ARCH")
else
  echo "Building native release binaries..."
fi

swift build --package-path "$ROOT_DIR" "${SWIFT_BUILD_FLAGS[@]}"
BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${SWIFT_BUILD_FLAGS[@]}" --show-bin-path)"

rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$BIN_DIR/AgentStats" "$MACOS_DIR/AgentStats"
cp "$BIN_DIR/event-forwarder" "$MACOS_DIR/event-forwarder"
chmod +x "$MACOS_DIR/AgentStats" "$MACOS_DIR/event-forwarder"

cp "$ROOT_DIR/Resources/Info.plist" "$CONTENTS_DIR/Info.plist"
if [ -f "$ROOT_DIR/Resources/AppIcon.icns" ]; then
  cp "$ROOT_DIR/Resources/AppIcon.icns" "$RESOURCES_DIR/AppIcon.icns"
fi
if [ -d "$ROOT_DIR/Resources/Icons" ]; then
  mkdir -p "$RESOURCES_DIR/Icons"
  cp -R "$ROOT_DIR/Resources/Icons/"* "$RESOURCES_DIR/Icons/"
fi
printf "APPL????" > "$CONTENTS_DIR/PkgInfo"

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  echo "Signing AgentStats.app with Developer ID (hardened runtime)..."
  codesign --force --options runtime --timestamp --sign "$DEVELOPER_ID_APP" "$MACOS_DIR/event-forwarder"
  codesign --force --options runtime --timestamp --sign "$DEVELOPER_ID_APP" "$MACOS_DIR/AgentStats"
  codesign --force --deep --options runtime --timestamp --sign "$DEVELOPER_ID_APP" "$APP_BUNDLE"
  codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"
else
  echo "Ad-hoc signing AgentStats.app (unsigned for Gatekeeper)..."
  if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$APP_BUNDLE"
    codesign --verify --deep --strict "$APP_BUNDLE"
  fi
fi

echo "Built standalone macOS app bundle at: $APP_BUNDLE"
