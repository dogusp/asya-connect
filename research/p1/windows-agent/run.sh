#!/bin/bash
# Builds W6 and runs it, on Windows in Git's bash, in this folder:
#
#   ./run.sh                  silent: pipes, owners, what Windows says of the session, the helper's start.
#                             Once as an ordinary user and once "as administrator", and once over ssh
#   ./run.sh --dialog         SHOWS a window and two file dialogs, and asks for three clicks
#   ./run.sh --lock-screen    LOCKS the screen; unlock it again
#   ./run.sh --disconnect     DISCONNECTS this session, as switching users does; sign in again
#   ./run.sh --sign-out       SIGNS YOU OUT. Save everything first. Then, signed in again:
#   ./run.sh sign-out-result  what came before the sign-out
#   ./run.sh --watch=300      says for 300 seconds what comes, whatever you do
#
# `windows-agent.exe cleanup` takes away what a run that was killed left behind. Ctrl+C stops every run.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked --bins
# What it says also goes to results/raw, which git does not take.
mkdir -p results/raw
file=$(printf '%s' "${*:-run}" | tr -c 'a-zA-Z0-9=' '-')
# Names of pipes and programs can hold the user's name, SID and the computer's name.
hide() {
  sed -u -e "s/\b$(id -un)\b/USER/gI" -e "s/\b$(hostname)\b/HOST/gI" -e 's/S-1-5-21-[0-9-]*/S-1-5-21-X/g'
}
./target/release/windows-agent.exe "$@" 2>&1 | hide | tee "results/raw/$file.txt"
