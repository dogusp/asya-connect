#!/bin/bash
# Starts an installed Asya Connect as a user does, and asks it to end: it has to open its window, find and accept its worker's
# program and keep a process of it running, answer SIGTERM, close its sources and end without an error. In a session bus of its own:
#
#   dbus-run-session -- start.sh <log> <program> [<argument>...]
#
# The process is the portal helper, which needs nothing but the bus. It is the same program as a session's worker, found and checked
# in the same way, but with a smaller lock of its own: a session's is tried by lock_is_whole (common.sh).
#
# With ASYA_CONNECT_ON_SCREEN=1 the window is shown on the Wayland display that run.sh handed in; else it stays hidden
# (CLAUDE.md, "On the computer's own screen").
set -euo pipefail

log=$1
shift
if [[ ${ASYA_CONNECT_ON_SCREEN:-} == 1 ]]; then
  : "${WAYLAND_DISPLAY:?ASYA_CONNECT_ON_SCREEN=1 needs a Wayland display}"
else
  export QT_QPA_PLATFORM=offscreen
fi

: > "$log"
"$@" 2> "$log" &
program=$!
# By its name: with Flatpak the one that was started is not Asya Connect itself. Nobody else's runs in this container.
ask() { pkill "-$1" -x asya-connect || true; }
trap 'ask KILL' EXIT
wrong() {
  echo "error: $1" >&2
  cat "$log" >&2
  exit 1
}
# `wait_for <seconds> <what is asked again and again...>`
wait_for() {
  local tries=$(($1 * 10))
  shift
  while ((tries > 0)); do
    if "$@"; then return 0; fi
    sleep 0.1
    tries=$((tries - 1))
  done
  return 1
}
says() { grep -aqF "$1" "$log"; }
opened_or_ended() { says 'the window is open' || ended; }
ended() { ! kill -0 "$program" 2> /dev/null; }
# By its command line: how a program that is started by its descriptor is called differs between kernels.
helper() { pgrep -f '/asya-connect-worker portal$'; }
helps() { helper > /dev/null; }
helps_no_more() { ! helps; }

wait_for 60 opened_or_ended || wrong "no window after 60 seconds"
says 'the window is open' || wrong "it ended without a window"
# What its worker does for the desktop starts beside the window.
wait_for 30 helps || wrong "no process of its worker runs: the program was not found, or was refused"
before=$(helper || true)
sleep 3
# One that ends is started again, as another process.
[[ $(helper) == "$before" ]] || wrong "the process of its worker did not stay"
if [[ ${ASYA_CONNECT_ON_SCREEN:-} == 1 ]]; then sleep 5; fi
ask TERM
wait_for 30 ended || wrong "it did not end 30 seconds after SIGTERM"
status=0
wait "$program" || status=$?
[[ $status == 0 ]] || wrong "it ended with $status"
says 'the sources are closed' || wrong "it did not close its sources"
wait_for 10 helps_no_more || wrong "the process of its worker is still there"
trap - EXIT
echo "starts, finds its worker and ends"
