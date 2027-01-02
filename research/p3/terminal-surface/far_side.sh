#!/bin/bash
# S7, the far side: runs in a terminal of Asya Connect, on the server. It writes much, and then asks the terminal where
# its cursor is: the answer comes only once the terminal has taken everything before it, so it says when the prompt
# would stand there. One run of one thing:
#   ./far_side.sh flood     writes until Ctrl+C is pressed
#   ./far_side.sh file      100 MB of text
#   ./far_side.sh colours   100 MB with a colour for every word
set -u
saved=$(stty -g)
trap 'stty "$saved"' EXIT

# Microseconds.
now() { local time=$EPOCHREALTIME; echo "${time/[.,]/}"; }

# Waits for the terminal's answer.
taken() {
  local answer
  stty -icanon -echo
  printf '\033[6n'
  if ! IFS= read -r -s -t 120 -d R answer; then
    stty "$saved"
    echo "the terminal gave no answer within 120 s"
    exit 1
  fi
  stty "$saved"
}

text='The quick brown fox jumps over the lazy dog 0123456789 - and once more, so that the line is long enough'
case "${1:-}" in
  flood)
    pressed=0
    # The system ends `yes`; this shell notes when.
    trap 'pressed=$(now)' INT
    yes "$text"
    trap - INT
    [ "$pressed" -gt 0 ] || { echo "it ended without Ctrl+C"; exit 1; }
    taken
    printf '\nfrom Ctrl+C (as it came here) to the prompt: %d ms\n' $((($(now) - pressed) / 1000))
    ;;
  file | colours)
    if [ "$1" = colours ]; then
      coloured=''
      number=0
      for word in $text; do
        number=$(((number + 1) % 256))
        coloured+=$(printf '\033[38;5;%dm%s ' "$number" "$word")
      done
      text="$coloured"$'\033[0m'
    fi
    taken
    began=$(now)
    yes "$text" | head -c 100000000
    printf '\033[0m'
    taken
    printf '\n100 MB, until the terminal had taken all: %d ms\n' $((($(now) - began) / 1000))
    ;;
  *)
    sed -n '5,7p' "$0"
    exit 64
    ;;
esac
