#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
PLIST_PATH="$ROOT_DIR/Resources/Info.plist"

PLIST_VERSION="$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$PLIST_PATH")"
VERSION="${VERSION:-$PLIST_VERSION}"

if [ "$VERSION" != "$PLIST_VERSION" ]; then
  echo "Error: VERSION ($VERSION) does not match Resources/Info.plist CFBundleShortVersionString ($PLIST_VERSION)." >&2
  exit 1
fi

NOTARY_ARGS=()
if [ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]; then
  NOTARY_ARGS=(--keychain-profile "$NOTARY_KEYCHAIN_PROFILE")
elif [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
  NOTARY_ARGS=(--apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD")
elif [ -n "${ASC_KEY_PATH:-}" ] && [ -n "${ASC_KEY_ID:-}" ] && [ -n "${ASC_ISSUER_ID:-}" ]; then
  NOTARY_ARGS=(--key "$ASC_KEY_PATH" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID")
fi
if [ "${REQUIRE_NOTARIZATION:-0}" = "1" ] &&
   { [ -z "${DEVELOPER_ID_APP:-}" ] || [ "${#NOTARY_ARGS[@]}" -eq 0 ]; }; then
  echo "Error: Public releases require a Developer ID Application identity and notarization credentials." >&2
  exit 1
fi

if [ -n "${DEVELOPER_ID_APP:-}" ] && [ "${#NOTARY_ARGS[@]}" -gt 0 ]; then
  if ! notary_preflight_err="$(xcrun notarytool history "${NOTARY_ARGS[@]}" 2>&1 >/dev/null)"; then
    echo "$notary_preflight_err" >&2
    echo "Error: Could not access notarization credentials before building. Unlock your macOS Keychain and verify the configured notarytool profile." >&2
    exit 1
  fi
fi

export BUILD_UNIVERSAL="${BUILD_UNIVERSAL:-1}"
APP_BUNDLE="$ROOT_DIR/build/AgentStats.app"
OUT_APP_BUNDLE="$APP_BUNDLE" "$ROOT_DIR/scripts/build_app.sh"

# Determine built architecture label from binaries
sorted_archs() {
  lipo -archs "$1" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ *$//'
}

ARCHS_RAW="$(sorted_archs "$APP_BUNDLE/Contents/MacOS/AgentStats")"
if [ "$ARCHS_RAW" = "arm64 x86_64" ]; then
  ARCH_LABEL="universal"
else
  ARCH_LABEL="${ARCHS_RAW// /-}"
fi

if [ "${REQUIRE_NOTARIZATION:-0}" = "1" ]; then
  HELPER_ARCHS="$(sorted_archs "$APP_BUNDLE/Contents/MacOS/event-forwarder")"
  if [ "$ARCH_LABEL" != "universal" ] || [ "$HELPER_ARCHS" != "$ARCHS_RAW" ]; then
    echo "Error: Public releases require arm64 and x86_64 slices in the app and the hook helper." >&2
    exit 1
  fi
  for extension in endpoint-security network-filter; do
    ext_bundle="$APP_BUNDLE/Contents/Library/SystemExtensions/com.agentstats.app.$extension.systemextension"
    if [ ! -f "$ext_bundle/Contents/Info.plist" ]; then
      echo "Error: Public releases must include the $extension system extension." >&2
      exit 1
    fi
    ext_binary="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$ext_bundle/Contents/Info.plist")"
    if [ "$(sorted_archs "$ext_bundle/Contents/MacOS/$ext_binary")" != "$ARCHS_RAW" ]; then
      echo "Error: The $extension system extension must include both supported architectures." >&2
      exit 1
    fi
    codesign --verify --deep --strict --all-architectures "$ext_bundle"
  done
  codesign --verify --deep --strict --all-architectures "$APP_BUNDLE"
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/agentstats-release.XXXXXX")"
DMG_MOUNT=""
cleanup() {
  if [ -n "$DMG_MOUNT" ] && mount | grep -qF "on $DMG_MOUNT "; then
    hdiutil detach "$DMG_MOUNT" -quiet || hdiutil detach "$DMG_MOUNT" -force -quiet || true
  fi
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT
ARTIFACT_BASE="AgentStats-v${VERSION}-${ARCH_LABEL}"
ZIP_PATH="$WORK_TMP/${ARTIFACT_BASE}.zip"
DMG_PATH="$WORK_TMP/${ARTIFACT_BASE}.dmg"
RW_DMG_PATH="$WORK_TMP/${ARTIFACT_BASE}-rw.dmg"
SHA_PATH="$WORK_TMP/${ARTIFACT_BASE}.sha256"
DMG_STAGE="$WORK_TMP/dmg-stage"
VOLNAME="AgentStats v${VERSION}"

mkdir -p "$DMG_STAGE"

cp -R "$APP_BUNDLE" "$DMG_STAGE/AgentStats.app"
ln -s /Applications "$DMG_STAGE/Applications"

SIGNING_STATUS="Unsigned (ad-hoc signed)"
NOTARIZED="no"

notarize_item() {
  local target_path="$1"
  local result="$WORK_TMP/notary-result.json"
  local err_log="$WORK_TMP/notary-error.log"
  local rc=0
  echo "Submitting $(basename "$target_path") for Apple notarization..."
  xcrun notarytool submit "$target_path" "${NOTARY_ARGS[@]}" --wait --output-format json > "$result" 2> "$err_log" || rc=$?
  if [ "$rc" -ne 0 ]; then
    cat "$err_log" >&2
    if [ "$rc" -eq 69 ] && grep -q "No Keychain password item found" "$err_log"; then
      echo "Error: notarytool could not read the Keychain profile (exit 69). This also happens if the macOS Keychain locks mid-build (-25308). Unlock your Keychain and retry." >&2
    fi
    return "$rc"
  fi
  if [ "$(plutil -extract status raw -o - "$result")" != "Accepted" ]; then
    cat "$result" >&2
    echo "Error: Apple did not accept $(basename "$target_path") for notarization." >&2
    return 1
  fi
}

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  SIGNING_STATUS="Developer ID signed (hardened runtime, not notarized)"
fi

# Package ZIP (before notarizing/stapling or as initial archive)
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  if [ "${#NOTARY_ARGS[@]}" -gt 0 ]; then
    notarize_item "$ZIP_PATH"
    echo "Stapling notarization ticket to AgentStats.app..."
    xcrun stapler staple "$APP_BUNDLE"
    rm -rf "$DMG_STAGE/AgentStats.app"
    ditto "$APP_BUNDLE" "$DMG_STAGE/AgentStats.app"
    rm -f "$ZIP_PATH"
    ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"
    NOTARIZED="yes"
    SIGNING_STATUS="Developer ID signed & Apple notarized"
  else
    echo "Notice: DEVELOPER_ID_APP is set, but no notarytool credentials were provided; skipping notarization."
  fi
fi

# Render Retina drag-to-Applications DMG backdrop (620x380pt @ 2x)
swift "$ROOT_DIR/scripts/render_dmg_background.swift" "$DMG_STAGE/.background/background.png"

# Build temporary read-write DMG and apply Finder icon-view installer layout
STAGE_MB="$(du -sm "$DMG_STAGE" | awk '{print $1}')"
RW_SIZE_MB=$((STAGE_MB + 32))
for attempt in 1 2 3; do
  if hdiutil create -volname "$VOLNAME" \
    -srcfolder "$DMG_STAGE" \
    -fs HFS+ -fsargs "-c c=64,a=16,e=16" \
    -size "${RW_SIZE_MB}m" \
    -ov -format UDRW \
    "$RW_DMG_PATH" >/dev/null; then
    break
  fi
  if [ "$attempt" -eq 3 ]; then
    echo "Error: hdiutil failed to create writable DMG $RW_DMG_PATH after 3 attempts." >&2
    exit 1
  fi
  sleep 2
done

DMG_MOUNT="$(hdiutil attach -readwrite -noverify -noautoopen "$RW_DMG_PATH" | awk -F'\t' '/\/Volumes\// {print $NF}' | tail -n 1)"
if [ -z "$DMG_MOUNT" ]; then
  echo "Error: Failed to attach writable DMG $RW_DMG_PATH." >&2
  exit 1
fi

if pgrep -qx WindowServer && pgrep -qx Finder; then
  BG_FILE="$DMG_MOUNT/.background/background.png"
  if ! osascript <<EOF
set dmgFolder to (POSIX file "$DMG_MOUNT" as alias)
set bgPicture to (POSIX file "$BG_FILE" as alias)
tell application "Finder"
  open dmgFolder
  delay 0.8
  set dmgWindow to front Finder window
  set current view of dmgWindow to icon view
  set toolbar visible of dmgWindow to false
  set statusbar visible of dmgWindow to false
  set pathbar visible of dmgWindow to false
  set sidebar width of dmgWindow to 0
  set bounds of dmgWindow to {200, 120, 820, 528}
  set viewOpts to icon view options of dmgWindow
  set arrangement of viewOpts to not arranged
  set icon size of viewOpts to 112
  set text size of viewOpts to 13
  set background picture of viewOpts to bgPicture
  set position of item "AgentStats.app" of dmgFolder to {165, 166}
  set position of item "Applications" of dmgFolder to {455, 166}
  close dmgWindow
  open dmgFolder
  delay 0.8
  update dmgFolder without registering applications
  delay 1.5
  close front Finder window
end tell
EOF
  then
    if [ "${REQUIRE_NOTARIZATION:-0}" = "1" ]; then
      echo "Error: Finder could not apply custom DMG window layout." >&2
      exit 1
    fi
    echo "Warning: Finder could not apply custom DMG window layout; continuing with default folder layout." >&2
  fi
  # Wait for Finder to flush icon-view layout, window bounds, positions, and background reference.
  ds_store_ok=0
  for _ in $(seq 1 20); do
    sync
    if [ -f "$DMG_MOUNT/.DS_Store" ] && \
       grep -aFq "bwsp" "$DMG_MOUNT/.DS_Store" && \
       grep -aFq "icvp" "$DMG_MOUNT/.DS_Store" && \
       grep -aFq "WindowBounds" "$DMG_MOUNT/.DS_Store" && \
       grep -aFq "Iloc" "$DMG_MOUNT/.DS_Store" && \
       grep -aFq "background.png" "$DMG_MOUNT/.DS_Store"; then
      ds_store_ok=1
      break
    fi
    sleep 0.5
  done
  if [ "$ds_store_ok" -ne 1 ]; then
    if [ "${REQUIRE_NOTARIZATION:-0}" = "1" ]; then
      echo "Error: DMG .DS_Store did not flush required Finder layout metadata (icvp/background.png/WindowBounds/Iloc)." >&2
      exit 1
    fi
    echo "Warning: DMG .DS_Store did not flush complete Finder layout metadata." >&2
  fi
else
  if [ "${REQUIRE_NOTARIZATION:-0}" = "1" ]; then
    echo "Error: Finder GUI session not active; cannot apply required DMG window layout." >&2
    exit 1
  fi
  echo "Notice: Finder GUI session not active; skipping custom DMG window layout." >&2
fi

sync
hdiutil detach "$DMG_MOUNT" -quiet || hdiutil detach "$DMG_MOUNT" -force -quiet
DMG_MOUNT=""

# Convert writable image to compressed read-only UDZO DMG
for attempt in 1 2 3; do
  if hdiutil convert "$RW_DMG_PATH" \
    -format UDZO -imagekey zlib-level=9 \
    -ov -o "$DMG_PATH" >/dev/null; then
    break
  fi
  if [ "$attempt" -eq 3 ]; then
    echo "Error: hdiutil failed to create $DMG_PATH after 3 attempts." >&2
    exit 1
  fi
  sleep 2
done
rm -f "$RW_DMG_PATH"

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  codesign --force --timestamp --sign "$DEVELOPER_ID_APP" "$DMG_PATH"
  if [ "$NOTARIZED" = "yes" ]; then
    notarize_item "$DMG_PATH"
    xcrun stapler staple "$DMG_PATH"
  fi
fi

(
  cd "$WORK_TMP"
  shasum -a 256 "$(basename "$ZIP_PATH")" "$(basename "$DMG_PATH")" > "$(basename "$SHA_PATH")"
)
if [ "${REQUIRE_NOTARIZATION:-0}" = "1" ]; then
  "$ROOT_DIR/scripts/verify_release.sh" "$WORK_TMP"
fi
mkdir -p "$DIST_DIR"
mv "$ZIP_PATH" "$DMG_PATH" "$SHA_PATH" "$DIST_DIR/"

echo ""
echo "=== AgentStats Release Summary ==="
echo "Version:        $VERSION"
echo "Architectures:  $ARCHS_RAW ($ARCH_LABEL)"
echo "Signing status: $SIGNING_STATUS"
echo "ZIP archive:    $DIST_DIR/$(basename "$ZIP_PATH")"
echo "DMG image:      $DIST_DIR/$(basename "$DMG_PATH")"
echo "SHA-256 file:   $DIST_DIR/$(basename "$SHA_PATH")"
echo ""
cat "$DIST_DIR/$(basename "$SHA_PATH")"
