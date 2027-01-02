#!/bin/bash
# Builds S2 and runs it once, at the display of this desktop. It opens no window.
#   ./run.sh           Linux, macOS, and Windows in Git's bash (with VcXsrv or X410 running)
#   ./run.sh finder    macOS: the same, started as the Finder starts a program
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
mkdir -p results/raw
system=$(uname -s)
if [ "${1:-}" != finder ]; then
  ./target/release/x11-untrusted 2>&1 | tee "results/raw/$system-${XDG_SESSION_TYPE:-}-${XDG_CURRENT_DESKTOP:-}.txt"
  exit
fi
[ "$system" = Darwin ] || { echo "only on a Mac" >&2; exit 64; }
made=$(mktemp -d /tmp/asya-connect-x11.XXXXXX)
trap 'rm -rf "$made"' EXIT
app="$made/X11 Probe.app"
mkdir -p "$app/Contents/MacOS"
cp target/release/x11-untrusted "$app/Contents/MacOS/probe"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>probe</string>
<key>CFBundleIdentifier</key><string>invalid.asya-connect.x11-probe</string>
<key>CFBundleName</key><string>X11 Probe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app"
# -W waits for its end. The shell's own variables do not reach a program started so.
open -W "$app" --args "$made/said.txt"
tee results/raw/Darwin-finder.txt < "$made/said.txt"
