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

export BUILD_UNIVERSAL="${BUILD_UNIVERSAL:-1}"
APP_BUNDLE="$ROOT_DIR/build/AgentStats.app"
OUT_APP_BUNDLE="$APP_BUNDLE" "$ROOT_DIR/scripts/build_app.sh"

# Determine built architecture label from binaries
ARCHS_RAW="$(lipo -archs "$APP_BUNDLE/Contents/MacOS/AgentStats" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ *$//')"
if [ "$ARCHS_RAW" = "arm64 x86_64" ]; then
  ARCH_LABEL="universal"
else
  ARCH_LABEL="${ARCHS_RAW// /-}"
fi

ARTIFACT_BASE="AgentStats-v${VERSION}-${ARCH_LABEL}"
ZIP_PATH="$DIST_DIR/${ARTIFACT_BASE}.zip"
DMG_PATH="$DIST_DIR/${ARTIFACT_BASE}.dmg"
SHA_PATH="$DIST_DIR/${ARTIFACT_BASE}.sha256"

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/agentstats-release.XXXXXX")"
trap 'rm -rf "$WORK_TMP"' EXIT
DMG_STAGE="$WORK_TMP/dmg-stage"

mkdir -p "$DIST_DIR" "$DMG_STAGE"
rm -f "$ZIP_PATH" "$DMG_PATH" "$SHA_PATH"

cp -R "$APP_BUNDLE" "$DMG_STAGE/AgentStats.app"
ln -s /Applications "$DMG_STAGE/Applications"

SIGNING_STATUS="Unsigned (ad-hoc signed)"
NOTARIZED="no"

notarize_item() {
  local target_path="$1"
  if [ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]; then
    xcrun notarytool submit "$target_path" --keychain-profile "$NOTARY_KEYCHAIN_PROFILE" --wait
    return 0
  elif [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
    xcrun notarytool submit "$target_path" \
      --apple-id "$APPLE_ID" \
      --team-id "$APPLE_TEAM_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --wait
    return 0
  elif [ -n "${ASC_KEY_PATH:-}" ] && [ -n "${ASC_KEY_ID:-}" ] && [ -n "${ASC_ISSUER_ID:-}" ]; then
    xcrun notarytool submit "$target_path" \
      --key "$ASC_KEY_PATH" \
      --key-id "$ASC_KEY_ID" \
      --issuer "$ASC_ISSUER_ID" \
      --wait
    return 0
  fi
  return 1
}

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  SIGNING_STATUS="Developer ID signed (hardened runtime, not notarized)"
  cat > "$DMG_STAGE/README-Install.txt" <<EOF
AgentStats v${VERSION} (${ARCH_LABEL})
Build status: Developer ID signed

1. Drag AgentStats.app to Applications.
2. Open AgentStats from /Applications.
3. Click Settings (gear icon) to enable Claude Code, Codex, or Antigravity hooks.
EOF
else
  cat > "$DMG_STAGE/README-Install.txt" <<EOF
AgentStats v${VERSION} (${ARCH_LABEL})
Build status: Ad-hoc signed (not notarized by Apple)

1. Drag AgentStats.app to Applications.
2. If macOS blocks the first launch, verify you downloaded AgentStats from the
   official GitHub repository, then go to:
     System Settings -> Privacy & Security -> Open Anyway
   (Or review the source code and build locally with ./scripts/build_app.sh.)
3. Open Settings (gear icon) inside AgentStats to enable agent hooks.
EOF
fi

# Package ZIP (before notarizing/stapling or as initial archive)
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  if notarize_item "$ZIP_PATH"; then
    echo "Stapling notarization ticket to AgentStats.app..."
    xcrun stapler staple "$APP_BUNDLE"
    cp -R "$APP_BUNDLE" "$DMG_STAGE/AgentStats.app"
    rm -f "$ZIP_PATH"
    ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"
    NOTARIZED="yes"
    SIGNING_STATUS="Developer ID signed & Apple notarized"
  else
    echo "Notice: DEVELOPER_ID_APP is set, but no notarytool credentials were provided; skipping notarization."
  fi
fi

# Build compressed DMG (retry briefly for Spotlight/Finder locks on CI runners)
for attempt in 1 2 3; do
  if hdiutil create -volname "AgentStats v${VERSION}" \
    -srcfolder "$DMG_STAGE" \
    -ov -format UDZO \
    "$DMG_PATH" >/dev/null; then
    break
  fi
  if [ "$attempt" -eq 3 ]; then
    echo "Error: hdiutil failed to create $DMG_PATH after 3 attempts." >&2
    exit 1
  fi
  sleep 2
done

if [ -n "${DEVELOPER_ID_APP:-}" ]; then
  codesign --force --timestamp --sign "$DEVELOPER_ID_APP" "$DMG_PATH"
  if [ "$NOTARIZED" = "yes" ]; then
    notarize_item "$DMG_PATH"
    xcrun stapler staple "$DMG_PATH"
  fi
fi

(
  cd "$DIST_DIR"
  shasum -a 256 "$(basename "$ZIP_PATH")" "$(basename "$DMG_PATH")" > "$(basename "$SHA_PATH")"
)

echo ""
echo "=== AgentStats Release Summary ==="
echo "Version:        $VERSION"
echo "Architectures:  $ARCHS_RAW ($ARCH_LABEL)"
echo "Signing status: $SIGNING_STATUS"
echo "ZIP archive:    $ZIP_PATH"
echo "DMG image:      $DMG_PATH"
echo "SHA-256 file:   $SHA_PATH"
echo ""
cat "$SHA_PATH"
