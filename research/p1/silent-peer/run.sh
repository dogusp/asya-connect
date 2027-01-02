#!/bin/bash
# Builds N1 and runs it: on Windows in Git's bash started as administrator, on macOS as a user who may use
# sudo (only the filter needs it). Arguments go to the program; see src/main.rs.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked
program=(./target/release/silent-peer)
if [ "$(uname -s)" = Darwin ]; then
  # Without a question: where sudo wants a password, run `sudo -v` in the same terminal first.
  program=(sudo -n "${program[@]}")
fi
# What it says also goes to results/raw, which git does not take.
mkdir -p results/raw
"${program[@]}" "$@" 2>&1 | tee results/raw/silent-peer.txt
