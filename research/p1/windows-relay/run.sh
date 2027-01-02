#!/bin/bash
# Builds W3 and runs it, on Windows in Git's bash, in this folder. `--gib=1` carries less. No administrator is
# needed.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked --bins
# What it says also goes to results/raw, which git does not take.
mkdir -p results/raw
file=$(printf '%s' "${*:-run}" | tr -c 'a-zA-Z0-9=' '-')
./target/release/windows-relay.exe "$@" 2>&1 | tee "results/raw/$file.txt"
