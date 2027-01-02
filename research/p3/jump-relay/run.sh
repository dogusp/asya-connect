#!/bin/bash
# Builds S1 and runs it once; Linux and macOS. What it says also goes to results/raw, which git does not take.
#   ./run.sh [MiB]      how much is fetched each time, 512 if nothing is said
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
mkdir -p results/raw
./target/release/jump-relay measure "${1:-512}" 2>&1 | tee results/raw/jump-relay.txt
