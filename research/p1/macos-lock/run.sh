#!/bin/bash
# Builds the probe with each SDK that is there and tries every way. Run on a Mac, in this folder.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results/raw
sw_vers
sdks=/Library/Developer/CommandLineTools/SDKs
for sdk in "$sdks"/MacOSX[0-9]*.[0-9]*.sdk; do
  name=$(basename "$sdk" .sdk)
  clang -Wall -Wextra -Wno-deprecated-declarations -isysroot "$sdk" -mmacosx-version-min=14.4 \
    probe.c -o "results/raw/probe-$name"
  for way in none pure own parameters exec; do
    echo "== $name, $way"
    "$PWD/results/raw/probe-$name" "$way" || echo "  the main process ended with $?"
  done
done
