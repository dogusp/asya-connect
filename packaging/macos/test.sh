#!/bin/bash
# Installs, starts, updates and removes Asya Connect on a Mac.
#
#   packaging/macos/test.sh <folder of build.sh> <folder for logs>
#
# It uses the user's own folders and /Applications, so it runs only on a Mac that is thrown away afterwards, with
# ASYA_CONNECT_THROWAWAY_MACHINE=yes, and refuses one where Asya Connect is already. Its window is shown there. A browser marks what it
# downloads, and macOS then asks about it; nothing marks it here, so that question is tried by hand (packaging/README.md). No process
# of the worker runs without a connection on a Mac, so its lock is tried with --check-isolation.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
[[ ${ASYA_CONNECT_THROWAWAY_MACHINE:-} == yes ]] || { echo "error: see the top of $0" >&2; exit 2; }
packages=$(cd "$1" && pwd)
mkdir -p "$2"
kept=$(cd "$2" && pwd)
image=$(echo "$packages"/asya-connect-*-universal.dmg)
version=$(basename "$image" -universal.dmg)
version=${version#asya-connect-}
app='/Applications/Asya Connect.app'
programs=$app/Contents/MacOS
data="$HOME/Library/Application Support/Asya Connect"
say() { printf '\n== %s\n' "$*"; }
wrong() { echo "error: $*" >&2; exit 1; }

# As a user does it, who drags the program onto Applications, over the one that is there.
mount=$(mktemp -d)
install() {
  hdiutil attach -quiet -readonly -nobrowse -mountpoint "$mount" "$image"
  [[ $(readlink "$mount/Applications") == /Applications ]] || wrong "there is no way to Applications in the image"
  rm -rf '/Applications/Asya Connect.app'
  ditto "$mount/Asya Connect.app" "$app"
  hdiutil detach -quiet "$mount"
}
started=
trap '[[ -z $started ]] || kill -KILL "$started" 2> /dev/null || true' EXIT
# `start_and_end <name of its log>`
start_and_end() {
  local log=$kept/$1.log left=60 status=0
  "$programs/asya-connect" 2> "$log" &
  started=$!
  while ((left > 0)) && ! grep -aqF 'the window is open' "$log"; do
    kill -0 "$started" 2> /dev/null || { cat "$log" >&2; wrong "it ended without a window"; }
    sleep 1
    left=$((left - 1))
  done
  ((left > 0)) || { cat "$log" >&2; wrong "no window after 60 seconds"; }
  sleep 3
  kill -TERM "$started"
  wait "$started" || status=$?
  started=
  [[ $status == 0 ]] || { cat "$log" >&2; wrong "it ended with $status"; }
  grep -aqF 'the sources are closed' "$log" || wrong "it did not close its sources"
}

[[ ! -e $data && ! -e $app ]] || wrong "Asya Connect is here already"
(cd "$packages" && shasum -a 256 --check SHA256SUMS)

say "installs"
install
"$here/check.sh" "$app"
# What macOS says of it. Without a paid certificate the right answer is "rejected", and the user allows it once.
spctl --assess --type execute --verbose "$app" 2>&1 | tee "$kept/gatekeeper.txt" || true

say "starts and ends"
# Nothing of the machine that built it.
unset QT QMAKE
[[ $("$programs/asya-connect" --version) == "Asya Connect $version" ]] || wrong "--version says something else"
status=0
"$programs/asya-connect-worker" < /dev/null || status=$?
[[ $status == 64 ]] || wrong "the worker ended with $status, not 64: it can't run here"
# There is no reduced lock on a Mac: it is whole, or nothing starts.
status=0
"$programs/asya-connect" --check-isolation > "$kept/isolation.txt" 2> "$kept/isolation.log" || status=$?
cat "$kept/isolation.txt"
[[ $status == 0 ]] || { cat "$kept/isolation.log" >&2; wrong "the check of the isolation ended with $status"; }
for line in 'isolation: full' 'profile: yes'; do
  grep -qxF "$line" "$kept/isolation.txt" || wrong "it should say: $line"
done
start_and_end first
[[ -d $data ]] || wrong "it made no folder for its data"
echo "the user's own" > "$data/theirs.txt"

say "is offered for links"
register=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
"$register" -f "$app"
# The same question as the system's settings ask. Other programs are in the answer too: ours has to be.
cat > "$kept/opens.js" << 'SCRIPT'
ObjC.import('AppKit');
function run(given) {
  const link = $.NSURL.URLWithString(given[0] + '://example.invalid');
  const programs = $.NSWorkspace.sharedWorkspace.URLsForApplicationsToOpenURL(link);
  return ObjC.deepUnwrap(programs.valueForKey('path')).join('\n');
}
SCRIPT
for scheme in ssh rdp vnc; do
  osascript -l JavaScript "$kept/opens.js" "$scheme" > "$kept/opens-$scheme.txt"
  grep -xF "$app" "$kept/opens-$scheme.txt" || wrong "macOS does not know that it opens $scheme links"
done

say "updates"
# A bundle that is replaced whole leaves nothing of the one before; this shows it with a file that only that one has.
touch "$app/Contents/Resources/only-before"
install
[[ ! -e $app/Contents/Resources/only-before ]] || wrong "a file of the one before was left"
start_and_end second
[[ $(cat "$data/theirs.txt") == "the user's own" ]] || wrong "the update changed what the user made"

say "is removed, and what the user made stays"
"$register" -u "$app"
rm -r '/Applications/Asya Connect.app'
[[ $(cat "$data/theirs.txt") == "the user's own" ]] || wrong "what the user made is gone"
echo "nothing is left but what the user made"
