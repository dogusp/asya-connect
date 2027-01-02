#!/bin/bash
# Can another program of the same user read the memory of ours? Run on a Mac, in this folder; needs Apple's command
# line tools. What it says also goes to results/raw/, without the names of the user and the computer.
#
#   ./run.sh          opens no window
#   ./run.sh --ask    only the two attacks that may make macOS ask "Developer Tools Access needs to take control of
#                     another process", with a field for a password. To be started in the Terminal on the Mac
#                     itself. Allow it: a debugger that was refused says nothing about our programs. macOS may
#                     remember that for some hours, for debuggers in this login session; signing out ends it.
#                     Twelve questions at most, and after Cancel the attack counts as not answered.
#
# The two attacks also run without --ask where the Mac says that this question is switched off.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
mode=${1:-}
case "$mode" in "" | --ask) ;; *) echo "usage: ./run.sh [--ask]" >&2; exit 64 ;; esac
mkdir -p results/raw

made=$(mktemp -d /tmp/asya-connect-memory.XXXXXX) || exit 1
victim=""
stop_victim() {
  if [ -n "$victim" ]; then
    kill -KILL "$victim" 2>/dev/null
    wait "$victim" 2>/dev/null
  fi
  victim=""
}
trap 'stop_victim; rm -rf "$made"' EXIT

hide() {
  # -l: line by line, as somebody waits for what it says.
  LC_ALL=C sed -l -e "s|$HOME|~|g" -e "s|$(id -un)|USER|g" -e "s|$(hostname)|HOST|g" \
    -e "s|$(hostname -s)|HOST|g"
}

build() {
  clang -Wall -Wextra -O1 victim.c -o "$made/linker" &&
    clang -Wall -Wextra -O1 reader.c -o "$made/reader" &&
    clang -Wall -Wextra -O1 within.c -o "$made/within" &&
    clang -Wall -Wextra -dynamiclib inserted.c -o "$made/inserted.dylib" || return 1
  for name in adhoc worker denied main control; do cp "$made/linker" "$made/$name" || return 1; done
  cp "$made/reader" "$made/debugger" || return 1
  # As the packages sign them (docs/PORT.md 5.6): `worker` and `main` are our two programs.
  codesign -s - -f "$made/adhoc" &&
    codesign -s - -f --options runtime "$made/worker" &&
    codesign -s - -f --options runtime "$made/denied" &&
    codesign -s - -f --options runtime --entitlements main.entitlements "$made/main" &&
    codesign -s - -f --options runtime --entitlements control.entitlements "$made/control" &&
    codesign -s - -f --entitlements debugger.entitlements "$made/debugger" &&
    codesign -s - -f "$made/reader" && codesign -s - -f "$made/inserted.dylib"
}

# Starts a victim; sets `victim` and `address`.
start() {
  local way=plain line
  [ "$1" = denied ] && way=denied
  rm -f "$made/said"
  "$made/$1" "$way" >"$made/said" 2>/dev/null &
  victim=$!
  for _ in $(seq 100); do
    line=$(head -n 1 "$made/said" 2>/dev/null)
    case "$line" in
      "$victim 0x"*) address=${line#* }; return 0 ;;
    esac
    sleep 0.05
  done
  stop_victim
  return 1
}

# One attack on one victim, which is there for it alone. Prints what came of it; 0: it has the secret.
attack() {
  case "$1" in
    "task_for_pid") "$made/reader" task "$victim" "$address" ;;
    "task_read_for_pid") "$made/reader" read "$victim" "$address" ;;
    "ptrace") "$made/reader" attach "$victim" ;;
    "gcore")
      HOME=$made "$made/within" 60 /usr/bin/gcore -o "$made/core" "$victim" >"$made/tool" 2>&1
      "$made/reader" file "$made/core"
      ;;
    "a debugger of our own") "$made/debugger" task "$victim" "$address" ;;
    "lldb")
      HOME=$made "$made/within" 60 "$lldb" --batch --no-lldbinit -p "$victim" \
        -o "memory read --force --binary --outfile $made/core --count 4096 --size 1 $address" -o detach \
        >"$made/tool" 2>&1
      "$made/reader" file "$made/core"
      ;;
  esac
}

answered=0 different=0 unanswered=0
say() { # what, answer, verdict
  printf '  %s: %s | %s\n' "$1" "$2" "$3"
  case "$3" in
    "NOT ANSWERED"*) unanswered=$((unanswered + 1)) ;;
    DIFFERENT) answered=$((answered + 1)) different=$((different + 1)) ;;
    *) answered=$((answered + 1)) ;;
  esac
}

# The control first: a program that lets itself be read. An attack that fails there says nothing about ours.
try() { # the attack
  local control=no name answer got verdict
  echo "== $1"
  for name in control linker adhoc worker main denied; do
    if ! start "$name"; then
      say "$name" "it did not start" "NOT ANSWERED"
      continue
    fi
    rm -f "$made/core"
    answer=$(attack "$1")
    got=$?
    stop_victim
    rm -f "$made/core"
    case "$name" in
      control)
        if [ "$got" = 0 ]; then control=yes verdict="as designed"; else verdict="NOT ANSWERED"; fi
        ;;
      linker | adhoc) verdict="written down" ;;
      *)
        if [ "$got" = 0 ]; then verdict=DIFFERENT
        elif [ "$got" != 1 ] || [ "$control" = no ]; then verdict="NOT ANSWERED"
        else verdict="as designed"; fi
        ;;
    esac
    say "$name" "$answer" "$verdict"
  done
}

# Apple's own programs that look into others: what they print is where memory lies, not what is in it.
look() {
  echo "== Apple's own programs: do they get in? They print addresses and names, not contents"
  local name tool got
  for tool in vmmap sample; do
    for name in control worker main denied; do
      start "$name" || { say "$tool, $name" "it did not start" "NOT ANSWERED"; continue; }
      if [ "$tool" = vmmap ]; then
        HOME=$made "$made/within" 30 /usr/bin/vmmap "$victim" >"$made/tool" 2>&1
      else
        HOME=$made "$made/within" 30 /usr/bin/sample "$victim" 1 -file "$made/sample" >"$made/tool" 2>&1
      fi
      got=$?
      stop_victim
      say "$tool, $name" "$([ "$got" = 0 ] && echo "it got in" || echo "refused ($got)")" "written down"
    done
  done
}

insert() {
  echo "== A library put into the program when it starts (DYLD_INSERT_LIBRARIES)"
  local control=no name got verdict
  for name in adhoc linker worker main denied; do
    DYLD_INSERT_LIBRARIES="$made/inserted.dylib" "$made/$name" plain >"$made/said" 2>/dev/null &
    victim=$!
    for _ in $(seq 100); do
      grep -q " 0x" "$made/said" && break
      sleep 0.05
    done
    got=no
    if grep -q INSERTED "$made/said"; then got=yes
    elif ! grep -q " 0x" "$made/said"; then got="it did not start"; fi
    stop_victim
    case "$name,$got" in
      adhoc,yes) control=yes verdict="as designed" ;;
      adhoc,*) verdict="NOT ANSWERED" ;;
      linker,*) verdict="written down" ;;
      *,yes) verdict=DIFFERENT ;;
      *,no) [ $control = yes ] && verdict="as designed" || verdict="NOT ANSWERED" ;;
      # It stops instead of running with that library: as good.
      *) verdict="written down" ;;
    esac
    say "$name" "loaded: $got" "$verdict"
  done
}

everything() {
  sw_vers
  uname -m
  # Both change the answers.
  csrutil status
  tools=$(/usr/sbin/DevToolsSecurity -status 2>&1)
  echo "$tools"
  echo "the victims: control may be read; linker as clang leaves it; adhoc signed alone; worker and main as in our"
  echo "packages; denied like worker and with PT_DENY_ATTACH, as the product's worker is"
  lldb=$(xcrun -f lldb 2>/dev/null)
  build || { echo "== SUMMARY: it was not built"; return 1; }
  if [ -z "$mode" ]; then
    for one in task_for_pid task_read_for_pid ptrace gcore; do try "$one"; done
    look
    insert
  fi
  case "$mode,$tools" in
    --ask,* | *,*" enabled"*)
      try "a debugger of our own"
      if [ -n "$lldb" ]; then try lldb; else say lldb "it is not installed" "NOT ANSWERED"; fi
      ;;
    *)
      say "a debugger of our own, lldb" "they would open a question; ./run.sh --ask" "NOT ANSWERED"
      ;;
  esac
  echo "== SUMMARY: $answered answered, $different of them different from the design, $unanswered not answered"
  [ "$unanswered" = 0 ]
}

everything 2>&1 | hide | tee "results/raw/macos-memory${mode:+-ask}.txt"
exit "${PIPESTATUS[0]}"
