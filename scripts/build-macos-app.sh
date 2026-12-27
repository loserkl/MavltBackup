#!/usr/bin/env bash
set -euo pipefail

# Build a self-contained macOS MavltBackup.app bundle and compressed .dmg installer.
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

BUILD_ARGS=(build --manifest-path "$ROOT_DIR/desktop/Cargo.toml" --release)
if [[ -n "$TARGET_TRIPLE" ]]; then
  BUILD_ARGS+=(--target "$TARGET_TRIPLE")
  BIN_PATH="$ROOT_DIR/desktop/target/$TARGET_TRIPLE/release/MavltBackup"
  case "$TARGET_TRIPLE" in
    aarch64-*) ARCH_LABEL="aarch64" ;;
    x86_64-*)  ARCH_LABEL="x64" ;;
    *)         ARCH_LABEL="$TARGET_TRIPLE" ;;
  esac
else
  BIN_PATH="$ROOT_DIR/desktop/target/release/MavltBackup"
  HOST_ARCH="$(uname -m)"
  if [[ "$HOST_ARCH" == "arm64" ]]; then
    ARCH_LABEL="aarch64"
  else
    ARCH_LABEL="$HOST_ARCH"
  fi
fi

echo "==> Building MavltBackup desktop binary (v${VERSION}, ${ARCH_LABEL})..."
cargo "${BUILD_ARGS[@]}"

OUT_DIR="$ROOT_DIR/desktop/dist-pkg"
APP_BUNDLE="$OUT_DIR/MavltBackup.app"
DMG_STAGE="$OUT_DIR/dmg-stage"
DMG_PATH="$OUT_DIR/MavltBackup-${VERSION}-macos-${ARCH_LABEL}.dmg"

rm -rf "$APP_BUNDLE" "$DMG_STAGE" "$DMG_PATH"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/MavltBackup"
chmod 755 "$APP_BUNDLE/Contents/MacOS/MavltBackup"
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
  <string>MavltBackup</string>
  <key>CFBundleExecutable</key>
  <string>MavltBackup</string>
  <key>CFBundleIconFile</key>
  <string>icon.icns</string>
  <key>CFBundleIdentifier</key>
  <string>io.mavltbackup.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>MavltBackup</string>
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

echo "==> Ad-hoc signing MavltBackup.app..."
codesign --force --deep --sign - "$APP_BUNDLE"
codesign --verify --deep --strict "$APP_BUNDLE"

echo "==> Creating DMG installer at $DMG_PATH..."
mkdir -p "$DMG_STAGE"
cp -R "$APP_BUNDLE" "$DMG_STAGE/MavltBackup.app"
ln -s /Applications "$DMG_STAGE/Applications"
hdiutil create -volname "MavltBackup" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$DMG_STAGE"
hdiutil verify "$DMG_PATH" >/dev/null

echo "==> Built:"
echo "    APP: $APP_BUNDLE"
echo "    DMG: $DMG_PATH"
