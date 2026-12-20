#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSET_DIR="$(cd "${1:-$ROOT_DIR/dist}" && pwd)"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$ROOT_DIR/Resources/Info.plist")"
BASE="AgentStats-v$VERSION-universal"
ZIP_PATH="$ASSET_DIR/$BASE.zip"
DMG_PATH="$ASSET_DIR/$BASE.dmg"
SHA_PATH="$ASSET_DIR/$BASE.sha256"

# Compare the canonical manifest without accepting arbitrary file paths from it.
(
  cd "$ASSET_DIR"
  shasum -a 256 "$BASE.zip" "$BASE.dmg" | cmp -s - "$SHA_PATH"
) || { echo "Release checksum manifest does not match the ZIP and DMG." >&2; exit 1; }
unzip -tq "$ZIP_PATH"
hdiutil verify "$DMG_PATH"

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/agentstats-verify-release.XXXXXX")"
DMG_MOUNT="$WORK_TMP/mount"
MOUNTED=0
cleanup() {
  if [ "$MOUNTED" = "1" ]; then
    hdiutil detach "$DMG_MOUNT" -quiet || return
  fi
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

ditto -x -k "$ZIP_PATH" "$WORK_TMP"
APP="$WORK_TMP/AgentStats.app"
SIGNER='anchor apple generic and certificate leaf[subject.OU] = G3ZVF4UD2K'

verify_bundle() {
  local bundle="$1" source_plist="$2" key expected actual executable
  for key in CFBundleIdentifier CFBundleShortVersionString CFBundleVersion CFBundleExecutable LSMinimumSystemVersion; do
    expected="$(/usr/libexec/PlistBuddy -c "Print :$key" "$source_plist")"
    actual="$(/usr/libexec/PlistBuddy -c "Print :$key" "$bundle/Contents/Info.plist")"
    [[ "$actual" == "$expected" ]] || {
      echo "Release bundle $(basename "$bundle") has unexpected $key." >&2
      return 1
    }
  done
  executable="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$source_plist")"
  lipo "$bundle/Contents/MacOS/$executable" -verify_arch arm64
  lipo "$bundle/Contents/MacOS/$executable" -verify_arch x86_64
  codesign --verify --deep --strict --all-architectures "$bundle"
  codesign --verify --strict --all-architectures -R="$SIGNER" "$bundle"
}

verify_bundle "$APP" "$ROOT_DIR/Resources/Info.plist"
lipo "$APP/Contents/MacOS/event-forwarder" -verify_arch arm64
lipo "$APP/Contents/MacOS/event-forwarder" -verify_arch x86_64
codesign --verify --strict --all-architectures -R="$SIGNER" "$APP/Contents/MacOS/event-forwarder"
verify_bundle "$APP/Contents/Library/SystemExtensions/com.agentstats.app.endpoint-security.systemextension" \
  "$ROOT_DIR/Resources/SystemExtensions/ES-Info.plist"
verify_bundle "$APP/Contents/Library/SystemExtensions/com.agentstats.app.network-filter.systemextension" \
  "$ROOT_DIR/Resources/SystemExtensions/NE-Info.plist"

xcrun stapler validate "$APP"
codesign --verify --strict -R="$SIGNER" "$DMG_PATH"
xcrun stapler validate "$DMG_PATH"
spctl --assess --type execute --verbose "$APP"
spctl --assess --type open --context context:primary-signature --verbose "$DMG_PATH"

mkdir "$DMG_MOUNT"
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$DMG_MOUNT" "$DMG_PATH" >/dev/null
MOUNTED=1
test "$(readlink "$DMG_MOUNT/Applications")" = /Applications
diff -qr "$APP" "$DMG_MOUNT/AgentStats.app"
codesign --verify --deep --strict --all-architectures "$DMG_MOUNT/AgentStats.app"
xcrun stapler validate "$DMG_MOUNT/AgentStats.app"
hdiutil detach "$DMG_MOUNT" -quiet
MOUNTED=0

echo "Verified $BASE: matching notarized ZIP and DMG, both architectures, all four signed executables."
