#!/bin/bash
# Builds the three probes and tries every way. Run on a Mac, in this folder; needs Apple's command line tools.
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
trap 'rm -rf "$made" "$users" "$here"' EXIT

hide() {
  LC_ALL=C sed -e "s|$HOME|~|g" -e "s|$(id -un)|USER|g" -e "s|$(hostname)|HOST|g" \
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
  echo "== $runs runs of the folder probe and those about memory; not answered in full: $unanswered"
  [ "$unanswered" -eq 0 ]
}

everything 2>&1 | hide | tee results/raw/macos-lock.txt
