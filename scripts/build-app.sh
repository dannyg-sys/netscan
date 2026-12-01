#!/usr/bin/env bash
# Build NetScanner.app (GUI + `netscan` CLI/MCP inside) from the SPM products.
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG="${1:-release}"
APP="NetScanner.app"

echo "Building ($CONFIG)…"
swift build -c "$CONFIG"
BIN="$(swift build -c "$CONFIG" --show-bin-path)"

# Vendor database (IEEE) and icon, built once.
[[ -f Resources/oui.tsv ]] || ./scripts/update-oui.sh || echo "note: no oui.tsv — falls back to nmap's prefixes if installed"
if [[ ! -f Resources/AppIcon.icns ]]; then
  tmp="$(mktemp -d)"
  swift scripts/make_icon.swift "$tmp/icon_1024.png"
  mkdir -p "$tmp/AppIcon.iconset"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$tmp/icon_1024.png" --out "$tmp/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
    sips -z $((s * 2)) $((s * 2)) "$tmp/icon_1024.png" --out "$tmp/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$tmp/AppIcon.iconset" -o Resources/AppIcon.icns
  rm -rf "$tmp"
fi

echo "Assembling $APP…"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/NetScanner" "$APP/Contents/MacOS/NetScanner"
cp "$BIN/netscan" "$APP/Contents/MacOS/netscan"
cp Resources/AppIcon.icns "$APP/Contents/Resources/"
[[ -f Resources/oui.tsv ]] && cp Resources/oui.tsv "$APP/Contents/Resources/"
cp scripts/install-fast-mode.sh scripts/uninstall-fast-mode.sh "$APP/Contents/Resources/"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>               <string>Net Scanner</string>
  <key>CFBundleDisplayName</key>        <string>Net Scanner</string>
  <key>CFBundleIdentifier</key>         <string>com.local.netscanner</string>
  <key>CFBundleExecutable</key>         <string>NetScanner</string>
  <key>CFBundleIconFile</key>           <string>AppIcon</string>
  <key>CFBundlePackageType</key>        <string>APPL</string>
  <key>CFBundleVersion</key>            <string>1.0</string>
  <key>CFBundleShortVersionString</key> <string>1.0</string>
  <key>LSMinimumSystemVersion</key>     <string>14.0</string>
  <key>NSHighResolutionCapable</key>    <true/>
  <key>LSApplicationCategoryType</key>  <string>public.app-category.developer-tools</string>
  <key>NSLocalNetworkUsageDescription</key>
  <string>Net Scanner discovers the devices and open services on the networks this Mac is connected to.</string>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsArbitraryLoads</key><true/><key>NSAllowsLocalNetworking</key><true/></dict>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP" 2>/dev/null || echo "note: ad-hoc codesign skipped"
echo "Done → $(pwd)/$APP"
echo "CLI / MCP:  $(pwd)/$APP/Contents/MacOS/netscan"
