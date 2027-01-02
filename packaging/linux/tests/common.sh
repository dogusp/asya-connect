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

# The worker ends with 64 when it is started by hand. Any other answer, such as the loader's, means it can't run here. That it loads
# is all this says: lock_is_whole tries its lock.
worker_loads() {
  local status=0
  as_tester "$1" < /dev/null > /dev/null 2>&1 || status=$?
  [[ $status == 64 ]] || wrong "$1 ended with $status, not 64"
}

# `lock_is_whole <what it says of the namespaces> <how the program is started>...`: starts a session's process as a connection does,
# which has to be locked in completely. The namespaces come on top of Landlock, which alone is a whole lock from Linux 6.7 on, so what
# is expected of them is named: where they are missing, for that reason and no other.
lock_is_whole() {
  local said status=0 namespaces=$1
  shift
  said=$(as_tester "$@" --check-isolation) || status=$?
  printf '%s\n' "$said"
  [[ $status == 0 ]] || wrong "the check of the isolation ended with $status"
  grep -qxF 'isolation: full' <<< "$said" || wrong "a session is not locked in completely"
  if grep -q '^gap: ' <<< "$said"; then wrong "a wall is missing"; fi
  grep -qxF 'seccomp: yes' <<< "$said" || wrong "there is no filter of system calls"
  grep -qxF "namespaces: $namespaces" <<< "$said" || wrong "it says something else of the namespaces than '$namespaces'"
}

# `needs_are_here <folder of our libraries or nothing> <place>...`: every program and library there finds what it needs on this
# system. The folder is named because Rocky's libraries don't say where they look: the program does that for them.
needs_are_here() {
  local file says libraries=$1 count=0
  shift
  find -L "$@" -type f -print0 > /tmp/looked-at
  while IFS= read -r -d '' file; do
    [[ $(head -c 4 "$file" | tr -d '\0') == $'\x7fELF' ]] || continue
    # No answer is no good answer.
    says=$(LD_LIBRARY_PATH=$libraries ldd "$file" 2>&1) || wrong "$file can't be looked at: $says"
    [[ $says != *'not found'* ]] || wrong "$file needs what is not there: $says"
    count=$((count + 1))
  done < /tmp/looked-at
  # The window's program and the worker at the least.
  ((count >= 2)) || wrong "only $count programs and libraries were found in $*"
  echo "$count programs and libraries find all they need"
}
