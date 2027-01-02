#!/bin/bash
# Builds the four probes and tries every way. Run on a Mac, in this folder; needs Apple's command line tools.
# Two things need more than this script has, and are left out with a word about it unless they are given:
#   SHARE=/Volumes/…   an empty folder on an SMB share that you mounted, for the mark of a download there
#   ASK=1              opens two small scripts in Terminal and asks you whether macOS asked first
# What it says also goes to results/raw/macos-lock.txt, without the names of the user and the computer.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results/raw
program=$PWD/results/raw
minimum=-mmacosx-version-min=14.4

made=$(mktemp -d /tmp/asya-connect-lock.XXXXXX)
users=$(mktemp -d "$(getconf DARWIN_USER_TEMP_DIR)asya-connect-lock.XXXXXX")
# Below the home folder too: that is where the folders of real users are.
here=$(mktemp -d "$program/folder.XXXXXX")
disk=
shared=
clean() {
  if [ -n "$disk" ]; then hdiutil detach -quiet "$disk" || hdiutil detach -quiet -force "$disk" || true; fi
  rm -rf "$made" "$users" "$here"
  if [ -n "$shared" ]; then rm -rf "$shared"; fi
}
trap clean EXIT
if [ -n "${SHARE:-}" ]; then shared=$(mktemp -d "$SHARE/asya-connect-lock.XXXXXX"); fi
# A disk image of its own, which needs no rights.
mkdir "$here/exfat"
if hdiutil create -quiet -size 20m -fs ExFAT -volname ASYC "$made/exfat.dmg" &&
  hdiutil attach -quiet -nobrowse -mountpoint "$here/exfat" "$made/exfat.dmg"; then
  disk=$here/exfat
fi

hide() {
  LC_ALL=C sed -e "s|${SHARE:-no share}|SHARE|g" -e "s|$HOME|~|g" -e "s|$(id -un)|USER|g" -e "s|$(hostname)|HOST|g" \
    -e "s|$(hostname -s)|HOST|g"
}

unanswered=0
runs=0
# folder_probe <program> <place> <way> <name>
folder_probe() {
  runs=$((runs + 1))
  mkdir "$2/$runs"
  "$1" "$2/$runs" "$3" "$4" || { echo "  the main process ended with $?"; unanswered=$((unanswered + 1)); }
}

# mark_probe <place>
mark_probe() {
  runs=$((runs + 1))
  mkdir "$1/$runs"
  "$program/mark-$name" "$1/$runs" || { echo "  it ended with $?"; unanswered=$((unanswered + 1)); }
}

# opens <script> <what it is>
opens() {
  open "$1" || echo "  open failed with $?"
  printf 'Did macOS ask or warn before %s ran (or instead of running it)? y or n, when the windows are closed: ' "$2" > /dev/tty
  read -r answer < /dev/tty
  echo "  macOS asked before $2 ran: $answer"
}

# Whether macOS asks is something only a person sees. The file was made and marked inside the lock.
asks() {
  marked=$(find "$made/$runs" -name 'marked.command' -path '*/locked/*' | head -n 1)
  if [ -z "$marked" ]; then echo "  there is no marked file"; unanswered=$((unanswered + 1)); return; fi
  echo "  the mark as other programs see it: $(xattr -p com.apple.quarantine "$marked" || echo none)"
  if [ "${ASK:-}" != 1 ]; then echo "  NOT TRIED, whether macOS asks: run it with ASK=1"; return; fi
  plain=$made/$runs/plain.command
  printf '#!/bin/sh\necho It ran.\n' > "$plain"
  chmod 700 "$plain"
  opens "$plain" "a script without the mark"
  opens "$marked" "the script with the mark"
}

everything() {
  sw_vers
  uname -m
  shopt -s nullglob
  sdks=(/Library/Developer/CommandLineTools/SDKs/MacOSX[0-9]*.[0-9]*.sdk)
  shopt -u nullglob
  if [ ${#sdks[@]} -eq 0 ]; then sdks=("$(xcrun --sdk macosx --show-sdk-path)"); fi
  for sdk in "${sdks[@]}"; do
    name=$(basename "$sdk" .sdk)
    clang -Wall -Wextra -Wno-deprecated-declarations -isysroot "$sdk" "$minimum" probe.c -o "$program/probe-$name"
    clang -Wall -Wextra -Wno-deprecated-declarations -isysroot "$sdk" "$minimum" folder.c -o "$program/folder-$name"
    clang -Wall -Wextra -Wno-deprecated-declarations -isysroot "$sdk" "$minimum" room.c -o "$program/room-$name"
    clang -Wall -Wextra -Wno-deprecated-declarations -isysroot "$sdk" "$minimum" mark.c -o "$program/mark-$name"
    for way in none pure own parameters exec; do
      echo "== $name, $way"
      "$program/probe-$name" "$way" || echo "  the main process ended with $?"
    done
    for way in public folders; do
      echo "== $name, folder in /tmp, $way"
      folder_probe "$program/folder-$name" "$made" "$way" 0
    done
  done
  # The limit on memory: a session's 4,096 MiB and a helper's 1,024, in the product's numbers.
  for megabytes in 4096 1024; do
    for way in free limited locked; do
      echo "== $name, room for $megabytes MiB, $way"
      "$program/room-$name" "$way" "$megabytes" || { echo "  it ended with $?"; unanswered=$((unanswered + 1)); }
    done
  done
  # From here on with the newest SDK alone: what follows is about names, places and the signature.
  for number in 1 2 3 4 5 6; do
    echo "== $name, folder in /tmp, folders, name $number"
    folder_probe "$program/folder-$name" "$made" folders "$number"
  done
  echo "== $name, folder in the user's temporary folder, folders"
  folder_probe "$program/folder-$name" "$users" folders 0
  echo "== $name, folder below the home folder, folders"
  folder_probe "$program/folder-$name" "$here" folders 0

  echo "== $name, the mark of a download, on the system's disk"
  mark_probe "$made"
  asks
  echo "== $name, the mark of a download, on exFAT"
  if [ -n "$disk" ]; then mark_probe "$disk"; else echo "  NOT TRIED: no disk image"; unanswered=$((unanswered + 1)); fi
  echo "== $name, the mark of a download, on an SMB share"
  if [ -n "$shared" ]; then mark_probe "$shared"; else echo "  NOT TRIED: give it with SHARE=/Volumes/…"; fi

  # A bundle as it will be shipped: ad-hoc signature, hardened runtime, no entitlements (PORT.md 5.6).
  bundle="$here/Probe.app"
  mkdir -p "$bundle/Contents/MacOS"
  cp "$program/folder-$name" "$bundle/Contents/MacOS/folder"
  cp Info.plist "$bundle/Contents/Info.plist"
  codesign --force --sign - --options runtime "$bundle"
  codesign --display --verbose=2 "$bundle" 2>&1 | grep -E '^(CodeDirectory|Signature|TeamIdentifier)'
  for way in public folders; do
    echo "== $name, signed bundle with the hardened runtime, $way"
    folder_probe "$bundle/Contents/MacOS/folder" "$made" "$way" 0
  done
  echo "== $runs runs of the folder and mark probes, and those about memory; not answered in full: $unanswered"
  [ "$unanswered" -eq 0 ]
}

everything 2>&1 | hide | tee results/raw/macos-lock.txt
