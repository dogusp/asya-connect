#!/bin/bash
# Builds W1 and runs it, on Windows in Git's bash, in this folder:
#
#   ./run.sh                   the lock to the letter, and every attack
#   ./run.sh each              every part alone and left out
#   ./run.sh as-user --fixtures --clipboard    as an ordinary user made for it (needs an administrator)
#   ./run.sh as-user redirect  can C: get another meaning for our start (needs an administrator)
#
# `windows-lock.exe cleanup` takes away what a run that was killed left behind.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked --bins --examples
# What it says also goes to results/raw, which git does not take.
mkdir -p results/raw
file=$(printf '%s' "${*:-run}" | tr -c 'a-zA-Z0-9=' '-')
# Names of handles can hold the user's name, SID and the computer's name.
hide() {
  sed -u -e "s/\b$(id -un)\b/USER/g" -e "s/\b$(hostname)\b/HOST/gI" -e 's/S-1-5-21-[0-9-]*/S-1-5-21-X/g'
}
./target/release/windows-lock.exe "$@" 2>&1 | hide | tee "results/raw/$file.txt"
