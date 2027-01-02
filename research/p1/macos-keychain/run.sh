#!/bin/bash
# Entries of an ad-hoc signed program in a file-based keychain (docs/PORT.md, M5). Run on a Mac, in this folder;
# needs Rust and Apple's command line tools. Whoever runs it has to be signed in at the Mac's screen, as the
# program is started there; ssh is fine for the command itself. What it says also goes to results/raw/, without
# the names of the user and the computer.
#
#   ./run.sh           opens no window; works in a keychain file of its own, in a temporary folder
#   ./run.sh --ask     seven questions of macOS about that made-up keychain appear one after the other, each
#                      announced here with what to press. The password is made up too, and is printed. Never
#                      type a real one: a question that names another keychain than "made-up" is not ours.
#   ./run.sh --login   opens no window; adds one entry with a made-up name and a made-up secret to the user's
#                      default keychain, and removes it, also after a failure
set -uo pipefail
cd "$(dirname "$0")" || exit 1
case "${1:-}" in
  "") mode=quiet limit=260 ;;
  --ask) mode=ask limit=920 ;;
  --login) mode=login limit=260 ;;
  *) echo "usage: ./run.sh [--ask|--login]" >&2; exit 64 ;;
esac
mkdir -p results/raw
# An ssh session that is not interactive does not read the shell's profile.
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
register=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
service=io.github.dogusp.AsyaConnect.probe.made-up

made=$(mktemp -d /tmp/asya-connect-keychain.XXXXXX) || exit 1
tidy() {
  # Gives back what a stopped program left: the keychain file's place in the search list, if it had one.
  [ -e "$made/made-up.keychain" ] && /usr/bin/security delete-keychain "$made/made-up.keychain" 2>/dev/null
  "$register" -u "$made/one.app" "$made/two.app" >/dev/null 2>&1
  rm -rf "$made"
}
trap tidy EXIT

hide() {
  # -l: line by line, as somebody waits for what it says.
  LC_ALL=C sed -l -e "s|$HOME|~|g" -e "s|$(id -un)|USER|g" -e "s|$(hostname)|HOST|g" \
    -e "s|$(hostname -s)|HOST|g"
}

bundle() { # name, version: signed as the product's main program is (docs/PORT.md 5.6)
  local contents="$made/$1.app/Contents"
  mkdir -p "$contents/MacOS" &&
    cp target/release/p1-macos-keychain "$contents/MacOS/probe" &&
    sed "s/VERSION/$2/" Info.plist >"$contents/Info.plist" &&
    codesign -s - -f --options runtime --entitlements main.entitlements "$made/$1.app"
}

# Starts the first version at the screen and prints what it says as it comes. 0: every question was answered.
at_the_screen() { # mode, seconds
  local said="$made/said.txt" shown=0 lines waited=0
  rm -f "$said"
  env -i /usr/bin/open -n "$made/one.app" --args run "$made" "$made/two.app/Contents/MacOS/probe" "$1" || {
    echo "== SUMMARY: macOS did not start it | NOT ANSWERED"
    return 1
  }
  while [ "$waited" -lt "$(($2 * 2))" ]; do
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
  echo "== SUMMARY: it said nothing more within $2 s | NOT ANSWERED"
  return 1
}

everything() {
  local result
  sw_vers
  uname -m
  rustc --version
  if [ "$(stat -f %Su /dev/console)" != "$(id -un)" ]; then
    echo "== SUMMARY: this user is not signed in at the screen, so nothing was started | NOT ANSWERED"
    return 1
  fi
  cargo build --release --quiet && bundle one 1 && bundle two 2 || {
    echo "== SUMMARY: it was not built"
    return 1
  }
  for one in one two; do
    codesign -d -vvv "$made/$one.app" 2>&1 | grep -E '^(CDHash|Identifier|Signature)='
  done
  at_the_screen "$mode" "$limit"
  result=$?
  if [ "$mode" = login ]; then
    # Asked by another program, and without the secret: 44 is "there is none".
    /usr/bin/security find-generic-password -s "$service" >/dev/null 2>&1
    if [ $? != 44 ]; then
      echo "  something may be left; once more:"
      at_the_screen clean 60
      /usr/bin/security find-generic-password -s "$service" >/dev/null 2>&1
      [ $? = 44 ] || echo "  STILL THERE: in Keychain Access, delete the entry $service"
      result=1
    fi
  fi
  return "$result"
}

everything 2>&1 | hide | tee "results/raw/macos-keychain-$mode.txt"
exit "${PIPESTATUS[0]}"
