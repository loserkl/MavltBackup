#!/usr/bin/env bash
set -euo pipefail

# Build a self-contained macOS MarkBackup.app bundle and compressed .dmg installer.
# Usage: ./scripts/build-macos-app.sh [--target <triple>]

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_TRIPLE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET_TRIPLE="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' "$ROOT_DIR/desktop/Cargo.toml" | head -n 1)"
if [[ -z "$VERSION" ]]; then
  echo "Failed to determine version from desktop/Cargo.toml" >&2
  exit 1
fi

BUILD_ARGS=(build --manifest-path "$ROOT_DIR/desktop/Cargo.toml" --release --locked)
if [[ -n "$TARGET_TRIPLE" ]]; then
  BUILD_ARGS+=(--target "$TARGET_TRIPLE")
  BIN_PATH="$ROOT_DIR/desktop/target/$TARGET_TRIPLE/release/MarkBackup"
  case "$TARGET_TRIPLE" in
    aarch64-*) ARCH_LABEL="aarch64" ;;
    x86_64-*)  ARCH_LABEL="x64" ;;
    *)         ARCH_LABEL="$TARGET_TRIPLE" ;;
  esac
else
  BIN_PATH="$ROOT_DIR/desktop/target/release/MarkBackup"
  HOST_ARCH="$(uname -m)"
  if [[ "$HOST_ARCH" == "arm64" ]]; then
    ARCH_LABEL="aarch64"
  else
    ARCH_LABEL="$HOST_ARCH"
  fi
fi

echo "==> Building MarkBackup desktop binary (v${VERSION}, ${ARCH_LABEL})..."
cargo "${BUILD_ARGS[@]}"

OUT_DIR="$ROOT_DIR/desktop/dist-pkg"
APP_BUNDLE="$OUT_DIR/MarkBackup.app"
DMG_STAGE="$OUT_DIR/dmg-stage"
DMG_PATH="$OUT_DIR/MarkBackup-${VERSION}-macos-${ARCH_LABEL}.dmg"

rm -rf "$APP_BUNDLE" "$DMG_STAGE" "$DMG_PATH"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/MarkBackup"
chmod 755 "$APP_BUNDLE/Contents/MacOS/MarkBackup"
cp "$ROOT_DIR/desktop/icons/icon.icns" "$APP_BUNDLE/Contents/Resources/icon.icns"
printf 'APPL????' > "$APP_BUNDLE/Contents/PkgInfo"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>MarkBackup</string>
  <key>CFBundleExecutable</key>
  <string>MarkBackup</string>
  <key>CFBundleIconFile</key>
  <string>icon.icns</string>
  <key>CFBundleIdentifier</key>
  <string>io.mavltbackup.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>MarkBackup</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
</plist>
EOF

echo "==> Signing MarkBackup.app..."
SIGN_IDENTITY="-"
SIGN_EXTRA_ARGS=(--identifier io.mavltbackup.desktop --options runtime)
if [[ "${CI:-}" != "true" ]]; then
  if [[ -n "${MAVLT_SIGN_IDENTITY:-}" ]]; then
    SIGN_IDENTITY="$MAVLT_SIGN_IDENTITY"
  else
    for KC_SPEC in \
      "$HOME/Library/Keychains/mavltbackup-dev.keychain-db:MAVLT_KEYCHAIN_PASS" \
      "$HOME/Library/Keychains/markvault-dev.keychain-db:MARKVAULT_KEYCHAIN_PASS"; do
      KC_PATH="${KC_SPEC%%:*}"
      KC_PASS_VAR="${KC_SPEC#*:}"
      KC_PASS="${!KC_PASS_VAR:-}"
      if [[ -f "$KC_PATH" ]]; then
        if [[ -n "$KC_PASS" ]]; then
          security unlock-keychain -p "$KC_PASS" "$KC_PATH" >/dev/null 2>&1 || true
        fi
        FOUND_HASH="$(security find-identity -p codesigning "$KC_PATH" 2>/dev/null | sed -nE 's/^[[:space:]]*[0-9]+\)[[:space:]]+([0-9A-F]{40}).*/\1/p' | head -n 1)"
        if [[ -n "$FOUND_HASH" ]]; then
          SIGN_IDENTITY="$FOUND_HASH"
          SIGN_EXTRA_ARGS+=(--keychain "$KC_PATH" --timestamp=none)
          break
        fi
      fi
    done
    if [[ "$SIGN_IDENTITY" == "-" ]]; then
      FOUND_VALID="$(security find-identity -v -p codesigning 2>/dev/null | sed -nE 's/^[[:space:]]*[0-9]+\)[[:space:]]+([0-9A-F]{40}).*/\1/p' | head -n 1)"
      if [[ -n "$FOUND_VALID" ]]; then
        SIGN_IDENTITY="$FOUND_VALID"
      fi
    fi
  fi
fi

if [[ "$SIGN_IDENTITY" == "-" ]]; then
  echo "    Using ad-hoc signature (CI or no local signing identity found)"
else
  echo "    Using stable signing identity: $SIGN_IDENTITY (preserves macOS Keychain ACLs across rebuilds)"
fi
codesign --force --deep --sign "$SIGN_IDENTITY" "${SIGN_EXTRA_ARGS[@]}" "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

echo "==> Creating DMG installer at $DMG_PATH..."
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/MarkBackup.app"
ln -s /Applications "$DMG_STAGE/Applications"
hdiutil create -volname "MarkBackup" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$DMG_STAGE"
hdiutil verify "$DMG_PATH" >/dev/null

echo "==> Built:"
echo "    APP: $APP_BUNDLE"
echo "    DMG: $DMG_PATH"
