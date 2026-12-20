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

SIGNING_MODE="${SIGNING_MODE:-}"
if [ -z "$SIGNING_MODE" ]; then
  if [ -n "${DEVELOPER_ID_APP:-}" ]; then
    SIGNING_MODE="developer-id"
  elif [ -n "${APPLE_DEVELOPMENT_APP:-}" ]; then
    SIGNING_MODE="development"
  else
    SIGNING_MODE="ad-hoc"
  fi
fi

INCLUDE_SYSTEM_EXTENSIONS="${INCLUDE_SYSTEM_EXTENSIONS:-}"
if [ -z "$INCLUDE_SYSTEM_EXTENSIONS" ]; then
  if [ "$SIGNING_MODE" = "development" ] || [ "$SIGNING_MODE" = "developer-id" ]; then
    INCLUDE_SYSTEM_EXTENSIONS="1"
  else
    INCLUDE_SYSTEM_EXTENSIONS="0"
  fi
fi
if [ "$INCLUDE_SYSTEM_EXTENSIONS" = "1" ] && [ "$SIGNING_MODE" = "ad-hoc" ]; then
  echo "Error: System extensions require Development or Developer ID signing and matching provisioning profiles." >&2
  exit 1
fi

BINARIES=(AgentStats event-forwarder)
if [ "$INCLUDE_SYSTEM_EXTENSIONS" = "1" ]; then
  BINARIES+=(AgentStatsEndpointSecurity AgentStatsNetworkFilter)
fi

if [ "${BUILD_UNIVERSAL:-0}" = "1" ]; then
  echo "Building universal (arm64 + x86_64) release binaries..."
  swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch arm64
  ARM64_BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch arm64 --show-bin-path)"
  # Swift's Xcode build system can reuse the same product path for both architectures.
  mkdir -p "$WORK_TMP/arm64"
  for bin in "${BINARIES[@]}"; do
    lipo "$ARM64_BIN_DIR/$bin" -verify_arch arm64
    cp "$ARM64_BIN_DIR/$bin" "$WORK_TMP/arm64/$bin"
  done
  swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch x86_64
  X86_BIN_DIR="$(swift build --package-path "$ROOT_DIR" "${COMMON_FLAGS[@]}" --arch x86_64 --show-bin-path)"
  mkdir -p "$WORK_TMP/universal"
  for bin in "${BINARIES[@]}"; do
    lipo "$X86_BIN_DIR/$bin" -verify_arch x86_64
    lipo -create "$WORK_TMP/arm64/$bin" "$X86_BIN_DIR/$bin" -output "$WORK_TMP/universal/$bin"
    lipo "$WORK_TMP/universal/$bin" -verify_arch arm64
    lipo "$WORK_TMP/universal/$bin" -verify_arch x86_64
  done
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

verify_profile() {
  local profile_path="$1"
  local expected_app_id="$2"
  local required_key="${3:-}"
  if [ ! -f "$profile_path" ]; then
    echo "Error: Missing provisioning profile at $profile_path" >&2
    return 1
  fi
  local decoded="$WORK_TMP/$(basename "$profile_path").plist"
  security cms -D -i "$profile_path" > "$decoded"
  local actual_app_id
  actual_app_id="$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$decoded" 2>/dev/null || true)"
  if [ "$actual_app_id" != "$expected_app_id" ]; then
    echo "Error: Profile $(basename "$profile_path") has com.apple.application-identifier='$actual_app_id', expected '$expected_app_id'." >&2
    return 1
  fi
  /usr/bin/python3 - "$decoded" "$required_key" "$SIGNING_MODE" <<'PYPROFILE'
import datetime
import plistlib
import sys

with open(sys.argv[1], "rb") as f:
    profile = plistlib.load(f)
entitlements = profile.get("Entitlements", {})
expiry = profile.get("ExpirationDate")
if not isinstance(expiry, datetime.datetime) or expiry.replace(tzinfo=datetime.timezone.utc) <= datetime.datetime.now(datetime.timezone.utc):
    sys.exit("Error: provisioning profile is expired or has no expiration date.")
key, mode = sys.argv[2:4]
if key == "com.apple.developer.networking.networkextension":
    required = "content-filter-provider-systemextension" if mode == "developer-id" else "content-filter-provider"
    if required not in entitlements.get(key, []):
        sys.exit(f"Error: provisioning profile does not authorize {required}.")
elif key and entitlements.get(key) is not True:
    sys.exit(f"Error: provisioning profile does not grant {key}.")
PYPROFILE
}

package_and_sign_system_extension() {
  local bundle_id="$1"
  local exec_name="$2"
  local info_plist="$3"
  local profile_path="$4"
  local entitlements_path="$5"
  local sign_identity="$6"
  local timestamp_flag="$7"
  local required_key="${8:-}"

  verify_profile "$profile_path" "G3ZVF4UD2K.$bundle_id" "$required_key"

  local sysext_dir="$CONTENTS_DIR/Library/SystemExtensions/$bundle_id.systemextension"
  local sysext_contents="$sysext_dir/Contents"
  mkdir -p "$sysext_contents/MacOS"
  cp "$OUT_BIN_DIR/$exec_name" "$sysext_contents/MacOS/$exec_name"
  chmod +x "$sysext_contents/MacOS/$exec_name"
  cp "$info_plist" "$sysext_contents/Info.plist"
  if [ "$bundle_id" = "com.agentstats.app.network-filter" ]; then
    local ne_build
    ne_build="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$sysext_contents/Info.plist")"
    /usr/libexec/PlistBuddy -c "Set :NetworkExtension:NEMachServiceName G3ZVF4UD2K.com.agentstats.app.ne.$ne_build" "$sysext_contents/Info.plist"
  fi
  cp "$profile_path" "$sysext_contents/embedded.provisionprofile"
  printf "SYSX????" > "$sysext_contents/PkgInfo"

  local cs_args=(codesign --force --options runtime --entitlements "$entitlements_path" --sign "$sign_identity")
  if [ "$timestamp_flag" = "1" ]; then
    cs_args+=(--timestamp)
  fi
  "${cs_args[@]}" "$sysext_contents/MacOS/$exec_name"
  "${cs_args[@]}" "$sysext_dir"
}

if [ "$SIGNING_MODE" = "developer-id" ] || [ "$SIGNING_MODE" = "development" ]; then
  if [ "$SIGNING_MODE" = "developer-id" ]; then
    SIGN_ID="${DEVELOPER_ID_APP:-}"
    if [ -z "$SIGN_ID" ]; then
      echo "Error: DEVELOPER_ID_APP is required when SIGNING_MODE=developer-id." >&2
      exit 1
    fi
    PROF_SUFFIX="Developer_ID"
    HOST_ENT="$ROOT_DIR/Resources/Entitlements/AgentStats.dist.entitlements"
    NE_ENT="$ROOT_DIR/Resources/Entitlements/AgentStatsNE.dist.entitlements"
    TIMESTAMP_FLAG="1"
    TS_ARGS=(--timestamp)
  else
    SIGN_ID="${APPLE_DEVELOPMENT_APP:-$(security find-identity -v -p codesigning | awk -F'"' '/Apple Development:/ {print $2; exit}')}"
    if [ -z "$SIGN_ID" ]; then
      echo "Error: No Apple Development signing identity found." >&2
      exit 1
    fi
    PROF_SUFFIX="Development"
    HOST_ENT="$ROOT_DIR/Resources/Entitlements/AgentStats.dev.entitlements"
    NE_ENT="$ROOT_DIR/Resources/Entitlements/AgentStatsNE.dev.entitlements"
    TIMESTAMP_FLAG="0"
    TS_ARGS=()
  fi

  PROF_DIR="${PROVISIONING_DIR:-$ROOT_DIR/provisioning}"
  echo "Signing AgentStats.app ($SIGNING_MODE: $SIGN_ID)..."
  codesign --force --options runtime ${TS_ARGS[@]+"${TS_ARGS[@]}"} --entitlements "$ROOT_DIR/Resources/Entitlements/EventForwarder.entitlements" --sign "$SIGN_ID" "$MACOS_DIR/event-forwarder"

  if [ "$INCLUDE_SYSTEM_EXTENSIONS" = "1" ]; then
    verify_profile "$PROF_DIR/AgentStats_${PROF_SUFFIX}.provisionprofile" "G3ZVF4UD2K.com.agentstats.app" "com.apple.developer.system-extension.install"
    verify_profile "$PROF_DIR/AgentStats_${PROF_SUFFIX}.provisionprofile" "G3ZVF4UD2K.com.agentstats.app" "com.apple.developer.networking.networkextension"
    cp "$PROF_DIR/AgentStats_${PROF_SUFFIX}.provisionprofile" "$CONTENTS_DIR/embedded.provisionprofile"
    package_and_sign_system_extension \
      "com.agentstats.app.endpoint-security" \
      "AgentStatsEndpointSecurity" \
      "$ROOT_DIR/Resources/SystemExtensions/ES-Info.plist" \
      "$PROF_DIR/AgentStats_ES_${PROF_SUFFIX}.provisionprofile" \
      "$ROOT_DIR/Resources/Entitlements/AgentStatsES.entitlements" \
      "$SIGN_ID" "$TIMESTAMP_FLAG" "com.apple.developer.endpoint-security.client"
    package_and_sign_system_extension \
      "com.agentstats.app.network-filter" \
      "AgentStatsNetworkFilter" \
      "$ROOT_DIR/Resources/SystemExtensions/NE-Info.plist" \
      "$PROF_DIR/AgentStats_NE_${PROF_SUFFIX}.provisionprofile" \
      "$NE_ENT" \
      "$SIGN_ID" "$TIMESTAMP_FLAG" "com.apple.developer.networking.networkextension"
    codesign --force --options runtime ${TS_ARGS[@]+"${TS_ARGS[@]}"} --entitlements "$HOST_ENT" --sign "$SIGN_ID" "$MACOS_DIR/AgentStats"
    codesign --force --options runtime ${TS_ARGS[@]+"${TS_ARGS[@]}"} --entitlements "$HOST_ENT" --sign "$SIGN_ID" "$STAGE_BUNDLE"
  else
    codesign --force --options runtime ${TS_ARGS[@]+"${TS_ARGS[@]}"} --sign "$SIGN_ID" "$MACOS_DIR/AgentStats"
    codesign --force --options runtime ${TS_ARGS[@]+"${TS_ARGS[@]}"} --sign "$SIGN_ID" "$STAGE_BUNDLE"
  fi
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
