#!/bin/bash
# Builds W2 and runs it, on Windows in Git's bash, in this folder. `--quick` leaves out the case that may have
# to wait for TIME_WAIT. No administrator is needed.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked --bins
# What it says also goes to results/raw, which git does not take.
mkdir -p results/raw
file=$(printf '%s' "${*:-run}" | tr -c 'a-zA-Z0-9=' '-')
./target/release/windows-socket.exe "$@" 2>&1 | tee "results/raw/$file.txt"
