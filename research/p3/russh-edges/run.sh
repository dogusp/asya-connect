#!/bin/bash
# Builds S4 and runs it once, on any system; opens no port. What it says also goes to results/raw.
# The certificates are made by this computer's ssh-keygen, in a folder that is deleted at the end.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
mkdir -p results/raw
made=$(mktemp -d)
trap 'rm -rf "$made"' EXIT
ssh-keygen -q -t ed25519 -N '' -C ca -f "$made/ca"
for kind in ed25519 ecdsa rsa mldsa44-ed25519; do
  ssh-keygen -q -t "$kind" -N '' -C "$kind" -f "$made/$kind" || continue
  # One as OpenSSH makes it for a host, and one with everything that can be in it.
  cp "$made/$kind.pub" "$made/$kind-full.pub"
  ssh-keygen -q -s "$made/ca" -h -I plain -n made-up.example "$made/$kind.pub"
  ssh-keygen -q -s "$made/ca" -h -I full -n a.example,b.example -z 18446744073709551615 -V 20200101:20400101 \
    -O critical:made-up@example.com=value -O extension:made-up@example.com "$made/$kind-full.pub"
done
for text in "$made"/*-cert.pub; do
  cut -d ' ' -f 2 "$text" | base64 -d > "${text%.pub}.blob"
done
./target/release/russh-edges "$made"/*.blob 2>&1 | tee results/raw/russh-edges.txt
