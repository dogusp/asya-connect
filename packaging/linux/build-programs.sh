#!/bin/sh
# Builds the two programs of a package for Linux in release mode, without a network, in the folder of the sources. The .spec,
# the Flatpak's manifest and build-bundle.sh call it; the crates are vendored (packaging/package.py sources).
#
#   APP_LINK   arguments of the linker for the window's program only
set -eu

# Each by a call of its own: in one, Cargo would build both with the features that either asks for.
if [ -n "${APP_LINK:-}" ]; then
  # shellcheck disable=SC2086  # several arguments
  cargo rustc --release --locked --offline -p asya-connect --bin asya-connect -- $APP_LINK
else
  cargo build --release --locked --offline -p asya-connect --bin asya-connect
fi
cargo build --release --locked --offline -p asya-connect-worker --bin asya-connect-worker

# The worker of the tests does on purpose what a hostile one would. It must never be in a package.
if grep -aqF 'misbehaves on purpose; never ship' "${CARGO_TARGET_DIR:-target}/release/asya-connect-worker"; then
  echo "error: this is the worker of the tests" >&2
  exit 1
fi
