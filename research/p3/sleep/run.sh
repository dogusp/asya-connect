#!/bin/bash
# Builds S8 and looks at the clocks: ./run.sh [minutes]. Linux, macOS, and Windows in Git's bash. The computer is put
# to sleep by hand meanwhile; this script never does it.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
mkdir -p results/raw
./target/release/sleep "${1:-15}" 2>&1 | tee "results/raw/$(uname -s).txt"
