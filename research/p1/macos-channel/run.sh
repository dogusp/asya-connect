#!/bin/bash
# Builds the program and runs it once. Run on a Mac, in this folder; needs Rust and Apple's command line
# tools. What it says also goes to results/raw/macos-channel.txt, without the names of the user and the computer.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results/raw
# An ssh session that is not interactive does not read the shell's profile.
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

made=$(mktemp -d /tmp/asya-connect-channel.XXXXXX)
trap 'rm -rf "$made"' EXIT

hide() {
  LC_ALL=C sed -e "s|$HOME|~|g" -e "s|$(id -un)|USER|g" -e "s|$(hostname)|HOST|g" \
    -e "s|$(hostname -s)|HOST|g"
}

everything() {
  sw_vers
  uname -m
  rustc --version
  cargo build --release --quiet
  ./target/release/p1-macos-channel "$made"
}

everything 2>&1 | hide | tee results/raw/macos-channel.txt
