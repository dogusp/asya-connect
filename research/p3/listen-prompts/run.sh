#!/bin/bash
# Builds S10 and does one thing, once. Whoever sits at the computer writes down what the system asked.
#   ./run.sh loopback                  listens on 127.0.0.1 for two minutes
#   ./run.sh everyone                  listens on all addresses for two minutes: only in a network of one's own
#   ./run.sh connect ADDRESS:PORT      connects to a computer in the local network, an SSH server for example
# On a Mac the program is an app that `open` starts, as macOS asks for apps and lets a terminal's programs through.
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in loopback | everyone | connect) ;; *) sed -n '3,5p' "$0" >&2; exit 64 ;; esac
cargo build --release
mkdir -p results/raw
result="results/raw/$(uname -s)-$1.txt"
if [ "$(uname -s)" != Darwin ]; then
  ./target/release/listen-prompts "$@" 2>&1 | tee "$result"
  exit
fi
made=$(mktemp -d /tmp/asya-connect-listen.XXXXXX)
trap 'rm -rf "$made"' EXIT
app="$made/Listen Probe.app"
mkdir -p "$app/Contents/MacOS"
cp target/release/listen-prompts "$app/Contents/MacOS/probe"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>probe</string>
<key>CFBundleIdentifier</key><string>invalid.asya-connect.listen-probe</string>
<key>CFBundleName</key><string>Listen Probe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>NSLocalNetworkUsageDescription</key>
<string>Asya Connect connects to the computers you choose, also in your own network.</string>
</dict></plist>
PLIST
codesign --force --sign - "$app"
open -W "$app" --args --to "$made/said.txt" "$@" & opened=$!
# The port is needed while it runs.
until [ -s "$made/said.txt" ] || ! kill -0 "$opened" 2>/dev/null; do sleep 0.2; done
head -n 1 "$made/said.txt"
wait "$opened"
tee "$result" < "$made/said.txt"
