#!/bin/bash
# S6: signs with SSH keys that live on a security key. Linux, macOS, and Windows in Git's bash. Somebody has to sit
# at the computer: each kind wants one touch for making the key and two or three for the test, and its PIN.
# The keys are made for this run alone and deleted with it; nothing is stored on the security key.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results/raw
made=$(mktemp -d)
trap 'rm -rf "$made"' EXIT
for kind in ed25519-sk ecdsa-sk; do
  for option in plain verify-required; do
    file="$made/$kind-$option"
    more=()
    [ "$option" = verify-required ] && more=(-O verify-required)
    echo "== $kind, $option: touch the key to make it"
    # An older security key has no Ed25519, and Apple's ssh-keygen knows none at all. (`more` is written so for
    # macOS's bash, which takes an empty list for an unset one.)
    if ! ssh-keygen -q -t "$kind" -N '' -C made-up ${more[@]+"${more[@]}"} -f "$file"; then
      echo "NOT MADE: $kind, $option"
      continue
    fi
    if (cd ../../.. && ASYA_CONNECT_KEY=1 ASYA_CONNECT_KEY_SSH="$file" \
      cargo test -p asya-connect-fido --test live -- --ignored --nocapture --test-threads=1 ssh); then
      echo "HOLDS: $kind, $option"
    else
      echo "FAILED: $kind, $option"
    fi
  done
done 2>&1 | tee "results/raw/$(uname -s).txt"
