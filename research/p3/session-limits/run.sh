#!/bin/bash
# Builds S3 and runs it once; Linux. What it says also goes to results/raw, which git does not take.
#   ./run.sh              301 channels with 384 descriptors
#   ./run.sh 173          with as many channels as fewer tunnel connections would be (128 and 45)
#   ./run.sh in-flight    the descriptors that are under way, as another user (podman, rootless)
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results/raw
if [ "${1:-}" = in-flight ]; then
  # The system counts them for each user. As user 1000 of the namespace they are not counted with the desktop's.
  podman unshare setpriv --reuid 1000 --regid 1000 --clear-groups \
    /usr/bin/python3 -I - < in_flight.py 2>&1 | tee results/raw/in-flight.txt
  exit
fi
cargo build --release
program=./target/release/session-limits
coproc far { exec "$program" serve; }
# Kept: bash forgets its own variable once the server has gone.
server=$far_PID
trap 'kill "$server" 2>/dev/null || true' EXIT
read -r ports <&"${far[0]}"
# shellcheck disable=SC2086  # two numbers
(ulimit -n 384 && exec "$program" hold $ports "${1:-301}") 2>&1 | tee results/raw/session-limits.txt
