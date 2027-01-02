#!/bin/bash
# Builds S5 and asks one agent, once. Windows: in Git's bash.
#   ./run.sh NAME            the user's own agent, as the product finds it; NAME is for the file of the answer
#   ./run.sh NAME ADDRESS    the one at this socket or pipe
#   ./run.sh openssh-own     an agent of this run with one made-up key, where OpenSSH is installed
set -euo pipefail
cd "$(dirname "$0")"
name=${1:?"say which agent this is: ./run.sh gpg-agent"}
cargo build --release
mkdir -p results/raw
program=./target/release/agents
if [ "$name" = openssh-own ]; then
  made=$(mktemp -d)
  trap 'kill "$agent" 2>/dev/null || true; rm -rf "$made"' EXIT
  ssh-agent -D -a "$made/socket" >/dev/null & agent=$!
  # It makes its socket a moment after it began.
  for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$made/socket" ] && break; sleep 0.2; done
  ssh-keygen -q -t ed25519 -N '' -C made-up -f "$made/key"
  SSH_AUTH_SOCK="$made/socket" ssh-add -q "$made/key"
  set -- "$name" "$made/socket"
fi
"$program" "${@:2}" 2>&1 | tee "results/raw/$name.txt"
