#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="${OUT_APP_BUNDLE:-$BUILD_DIR/AgentStats.app}"

COMMON_FLAGS=(-c release)
if [ -n "${SWIFT_SCRATCH_PATH:-}" ]; then
  COMMON_FLAGS+=(--scratch-path "$SWIFT_SCRATCH_PATH")
fi
if [ "${SWIFT_DISABLE_SANDBOX:-0}" = "1" ]; then
  COMMON_FLAGS+=(--disable-sandbox)
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/agentstats-buildapp.XXXXXX")"
trap 'rm -rf "$WORK_TMP"' EXIT

if [ "${BUILD_UNIVERSAL:-0}" = "1" ]; then
  echo "Building universal (arm64 + x86_64) release binaries..."
  swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch arm64
  ARM64_BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch arm64 --show-bin-path)"
  mkdir -p "$WORK_TMP/arm64" "$WORK_TMP/x86_64" "$WORK_TMP/universal"
  cp "$ARM64_BIN_DIR/AgentStats" "$WORK_TMP/arm64/AgentStats"
  cp "$ARM64_BIN_DIR/event-forwarder" "$WORK_TMP/arm64/event-forwarder"

  swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch x86_64
  X86_BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch x86_64 --show-bin-path)"
  cp "$X86_BIN_DIR/AgentStats" "$WORK_TMP/x86_64/AgentStats"
  cp "$X86_BIN_DIR/event-forwarder" "$WORK_TMP/x86_64/event-forwarder"

  lipo -create "$WORK_TMP/arm64/AgentStats" "$WORK_TMP/x86_64/AgentStats" -output "$WORK_TMP/universal/AgentStats"
  lipo -create "$WORK_TMP/arm64/event-forwarder" "$WORK_TMP/x86_64/event-forwarder" -output "$WORK_TMP/universal/event-forwarder"
  OUT_BIN_DIR="$WORK_TMP/universal"
elif [ -n "${BUILD_ARCH:-}" ]; then
  echo "Building $BUILD_ARCH release binaries..."
  swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch "$BUILD_ARCH"
  OUT_BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch "$BUILD_ARCH" --show-bin-path)"
else
  echo "Building native release binaries..."
  swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}"
  OUT_BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --show-bin-path)"
fi

# Assemble inside temp directory so an interrupted/failed build never breaks an existing app bundle
STAGE_BUNDLE="$WORK_TMP/AgentStats.app"
CONTENTS_DIR="$STAGE_BUNDLE/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RESOURCES_DIR="$CONTENTS_DIR/Resources"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$OUT_BIN_DIR/AgentStats" "$MACOS_DIR/AgentStats"
cp "$OUT_BIN_DIR/event-forwarder" "$MACOS_DIR/event-forwarder"
chmod +x "$MACOS_DIR/AgentStats" "$MACOS_DIR/event-forwarder"

cp "$ROOT_DIR/Resources/Info.plist" "$CONTENTS_DIR/Info.plist"
ASSET_CATALOG="$ROOT_DIR/Resources/Assets.xcassets"
APP_ICON_ASSETS="$ASSET_CATALOG/AppIcon.appiconset"
cp "$APP_ICON_ASSETS/icon_128x128@2x.png" "$RESOURCES_DIR/AppIcon.png"
TMP_ACTOOL_OUT="$WORK_TMP/actool_out"
mkdir -p "$TMP_ACTOOL_OUT"
if xcrun actool "$ASSET_CATALOG" \
  --compile "$TMP_ACTOOL_OUT" \
  --output-format human-readable-text \
  --notices --warnings \
  --app-icon AppIcon \
  --output-partial-info-plist "$WORK_TMP/assetcatalog_generated_info.plist" \
  --platform macosx \
  --minimum-deployment-target 14.0 >/dev/null &&
  [ -f "$TMP_ACTOOL_OUT/Assets.car" ] && [ -f "$TMP_ACTOOL_OUT/AppIcon.icns" ]; then
  cp "$TMP_ACTOOL_OUT/Assets.car" "$TMP_ACTOOL_OUT/AppIcon.icns" "$RESOURCES_DIR/"
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconName string AppIcon" "$CONTENTS_DIR/Info.plist"
  echo "Compiled app icons from asset catalog."
else
  echo "Warning: actool did not produce both app icon formats; building AppIcon.icns with iconutil." >&2
  mkdir -p "$WORK_TMP/AppIcon.iconset"
  cp "$APP_ICON_ASSETS"/*.png "$WORK_TMP/AppIcon.iconset/"
  iconutil -c icns "$WORK_TMP/AppIcon.iconset" -o "$RESOURCES_DIR/AppIcon.icns"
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
  codesign --force --deep --options runtime --timestamp --sign "$DEVELOPER_ID_APP" "$STAGE_BUNDLE"
  codesign --verify --deep --strict --verbose=2 "$STAGE_BUNDLE"
else
  echo "Ad-hoc signing AgentStats.app (unsigned for Gatekeeper)..."
  if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$STAGE_BUNDLE"
    codesign --verify --deep --strict "$STAGE_BUNDLE"
  fi
fi

mkdir -p "$(dirname "$APP_BUNDLE")"
rm -rf "$APP_BUNDLE"
mv "$STAGE_BUNDLE" "$APP_BUNDLE"

echo "Built standalone macOS app bundle at: $APP_BUNDLE"
