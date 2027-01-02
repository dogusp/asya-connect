# What the trials of the packages share. Sourced by them, as root in a container that is thrown away.
# shellcheck shell=bash disable=SC2034  # some of it is for those who source it

tests=/packaging/linux/tests
version=$(< /sources/VERSION)
home=/home/tester
say() { printf '\n== %s\n' "$*"; }
wrong() { echo "error: $*" >&2; exit 1; }

install -d -o tester -g tester -m 0700 /run/user/1001

# Runs a command as the user `tester`, with nothing of root's environment.
as_tester() {
  local screen=()
  if [[ ${ASYA_CONNECT_ON_SCREEN:-} == 1 ]]; then
    screen=(ASYA_CONNECT_ON_SCREEN=1 WAYLAND_DISPLAY=/opt/display/wayland-0)
  fi
  (cd "$home" && setpriv --reuid=tester --regid=tester --init-groups env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$home" \
    USER=tester LANG=C.UTF-8 XDG_RUNTIME_DIR=/run/user/1001 "${screen[@]}" "$@")
}

# What the user made, which no update and no removal may touch.
make_data() {
  as_tester mkdir -p "$1"
  as_tester sh -c 'echo "the user'\''s own" > "$1/theirs"' sh "$1"
}
data_is_there() { [[ $(cat "$1/theirs") == "the user's own" ]] || wrong "what the user made is gone"; }

# The worker ends with 64 when it is started by hand. Any other answer, such as the loader's, means it can't run here.
worker_loads() {
  local status=0
  as_tester "$1" < /dev/null > /dev/null 2>&1 || status=$?
  [[ $status == 64 ]] || wrong "$1 ended with $status, not 64"
}

# `needs_are_here <folder of our libraries or nothing> <place>...`: every program and library there finds what it needs on this
# system. The folder is named because Rocky's libraries don't say where they look: the program does that for them.
needs_are_here() {
  local file libraries=$1
  shift
  while IFS= read -r -d '' file; do
    if [[ $(head -c 4 "$file" | tr -d '\0') == $'\x7fELF' ]] &&
      LD_LIBRARY_PATH=$libraries ldd "$file" | grep -F 'not found'; then
      wrong "$file needs what is not there"
    fi
  done < <(find -L "$@" -type f -print0)
}
