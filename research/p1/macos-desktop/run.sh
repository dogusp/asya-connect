#!/bin/bash
# What macOS's desktop gives a bundle with an ad-hoc signature (docs/PORT.md, M6). Run on a Mac, in this folder;
# needs Rust and Apple's command line tools. Whoever runs it has to be signed in at the Mac's screen, as the
# program is started there; ssh is fine for the command itself. What it says also goes to results/raw/, without
# the names of the user and the computer.
#
#   ./run.sh                             opens no window
#   ./run.sh --ask panel                 a window and three panels, one after the other, which close by themselves
#   ./run.sh --ask notify                macOS asks whether the probe may notify; two notifications, one to click
#   ./run.sh --ask notify-applications   the same from the Applications folder, if the one above was refused
#   ./run.sh --ask lock                  by hand: lock the screen, wait 10 s, unlock it
#   ./run.sh --ask switch                by hand: go to the login window, wait 10 s, sign in again. Only where the
#                                        menu for switching users is there already; no setting is changed for it
#   ./run.sh --ask finder                by hand: a Finder window opens; double-click the probe in it
#
# Each says first what will appear, and then waits for Return; without a keyboard (ssh) it goes on after 10 s, so
# whoever sits at the Mac is told before the command is given.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
usage() { sed -n '/^#   \.\/run\.sh/p' "$0" >&2; exit 64; }
part=quiet limit=60 what="nothing"
case "$# ${1:-} ${2:-}" in
  "0  ") ;;
  "2 --ask panel") part=panel limit=120
    what="a small window, then two panels for files and one sheet, 5 seconds each. Press nothing" ;;
  "2 --ask notify" | "2 --ask notify-applications") part=$2 limit=430
    what="macOS's question whether Asya Connect Desktop Probe may notify: press Allow. Then notifications; click the one that says so" ;;
  "2 --ask lock") part=lock limit=430
    what="nothing by itself. Leave another program in front, then press Control-Command-Q, wait 10 seconds, unlock" ;;
  "2 --ask switch") part=switch limit=430
    what="nothing by itself. Choose Login Window in the menu for switching users, wait 10 seconds, sign in again" ;;
  "2 --ask finder") part=finder limit=180
    what="a Finder window with Asya Connect Desktop Probe in it: double-click that" ;;
  *) usage ;;
esac
mkdir -p results/raw
# An ssh session that is not interactive does not read the shell's profile.
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
register=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister

made=$(mktemp -d /tmp/asya-connect-desktop.XXXXXX) || exit 1
app="$made/probe.app"
installed="/Applications/Asya Connect Desktop Probe.app"
if [ "$part" = notify-applications ]; then
  if [ -e "$installed" ]; then
    echo "$installed is there already; it is left alone, and nothing was done" >&2
    rmdir "$made"
    exit 1
  fi
  app=$installed
fi
tidy() {
  "$register" -u "$app" >/dev/null 2>&1
  # Only what this run put there: it did not exist before.
  [ "$app" = "$installed" ] && rm -rf "$installed"
  rm -rf "$made"
}
trap tidy EXIT

hide() {
  # -l: line by line, as somebody waits for what it says.
  LC_ALL=C sed -l -e "s|$HOME|~|g" -e "s|$(id -un)|USER|g" -e "s|$(hostname)|HOST|g" \
    -e "s|$(hostname -s)|HOST|g"
}

# Prints what the program says as it comes. 0: every question was answered.
listen() {
  local said="$made/said.txt" shown=0 lines waited=0
  while [ "$waited" -lt "$((limit * 2))" ]; do
    lines=$(wc -l 2>/dev/null <"$said" || echo 0)
    if [ "$lines" -gt "$shown" ]; then
      sed -n "$((shown + 1)),$((lines))p" "$said"
      shown=$((lines))
    fi
    if grep -q "^== SUMMARY" "$said" 2>/dev/null; then
      grep -q "^== SUMMARY.* 0 not answered" "$said"
      return
    fi
    sleep 0.5
    waited=$((waited + 1))
  done
  echo "== SUMMARY: it said nothing more within $limit s | NOT ANSWERED"
  return 1
}

everything() {
  sw_vers
  uname -m
  rustc --version
  if [ "$(stat -f %Su /dev/console)" != "$(id -un)" ]; then
    echo "== SUMMARY: this user is not signed in at the screen, so nothing was started | NOT ANSWERED"
    return 1
  fi
  # Signed as the product's main program is (docs/PORT.md 5.6).
  cargo build --release --quiet &&
    mkdir -p "$app/Contents/MacOS" &&
    cp target/release/p1-macos-desktop "$app/Contents/MacOS/probe" &&
    cp Info.plist "$app/Contents/Info.plist" &&
    codesign -s - -f --options runtime --entitlements main.entitlements "$app" || {
    echo "== SUMMARY: it was not built"
    return 1
  }
  echo "== What will appear on the screen: $what"
  if [ "$part" != quiet ]; then
    if [ -t 0 ]; then
      echo "   Return to begin"
      read -r _
    else
      sleep 10
    fi
  fi
  if [ "$part" = finder ]; then
    /usr/bin/open -R "$app"
  else
    # Without this shell's environment, which the program would get otherwise.
    env -i /usr/bin/open -n "$app" --args run "$made" "${part%-applications}" || {
      echo "== SUMMARY: macOS did not start it | NOT ANSWERED"
      return 1
    }
  fi
  listen
}

everything 2>&1 | hide | tee "results/raw/macos-desktop-$part.txt"
exit "${PIPESTATUS[0]}"
