#!/bin/bash
# Installs, starts, updates and removes Asya Connect on Windows, in Git's bash.
#
#   packaging/windows/test.sh <folder of build.sh> <folder for logs>
#
# It uses the user's own folders and registry, so it runs only on a machine that is thrown away or kept for tests, with
# ASYA_CONNECT_THROWAWAY_MACHINE=yes, and refuses one where Asya Connect is already. Its window is shown on that machine. No process
# of the worker runs without a connection on Windows, so its lock is tried with --check-isolation.
set -euo pipefail

[[ ${ASYA_CONNECT_THROWAWAY_MACHINE:-} == yes ]] || { echo "error: see the top of $0" >&2; exit 2; }
packages=$(cd "$1" && pwd)
mkdir -p "$2"
kept=$(cd "$2" && pwd)
export MSYS2_ARG_CONV_EXCL='*'
version=$(basename "$packages"/asya-connect-*-x86_64-setup.exe -x86_64-setup.exe)
version=${version#asya-connect-}
local=$(cygpath -u "${LOCALAPPDATA:?}")
place="$local/Programs/Asya Connect"
data="$local/Asya Connect"
menu="$(cygpath -u "${APPDATA:?}")/Microsoft/Windows/Start Menu/Programs/Asya Connect.lnk"
id=io.github.dogusp.AsyaConnect
say() { printf '\n== %s\n' "$*"; }
wrong() { echo "error: $*" >&2; exit 1; }

registered() { reg.exe query "HKCU\\Software\\$1" > /dev/null 2>&1; }
# `setup <installer> <name of its log> [<option>...]`
setup() {
  "$1" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART "/LOG=$(cygpath -w "$kept/$2.log")" "${@:3}"
}
ended() { [[ $(tasklist.exe /fi 'imagename eq asya-connect.exe' /nh) != *asya-connect.exe* ]]; }
# `wait_for <seconds> <command>...`
wait_for() {
  local left=$1
  shift
  while ((left > 0)); do
    if "$@"; then return 0; fi
    sleep 1
    left=$((left - 1))
  done
  return 1
}
opened() { grep -aqF 'the window is open' "$kept/$1.log"; }
start() {
  "$place/asya-connect.exe" 2> "$kept/$1.log" &
  wait_for 60 opened "$1" || { cat "$kept/$1.log" >&2; wrong "no window after 60 seconds"; }
  sleep 3
}
closed_its_sources() {
  grep -aqF 'the sources are closed' "$kept/$1.log" || { cat "$kept/$1.log" >&2; wrong "it did not close its sources"; }
}
uninstaller_is_gone() { [[ ! -e $place/unins000.exe ]]; }
remove() {
  "$place/unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART "/LOG=$(cygpath -w "$kept/$1.log")"
  # It goes on in a copy of itself, and deletes the one here last.
  wait_for 60 uninstaller_is_gone || wrong "it is still installed"
  sleep 1
}

[[ ! -e $data && ! -e $place ]] || wrong "Asya Connect is here already"
(cd "$packages" && tr -d '\r' < SHA256SUMS | sha256sum --check)
new=("$packages"/asya-connect-*-setup.exe) old=("$packages"/older/asya-connect-*-setup.exe)
# The schemes' own keys, which belong to whoever has them: as they are now.
theirs() { for scheme in ssh rdp vnc; do reg.exe query "HKCU\\Software\\Classes\\$scheme" /s 2>&1 || true; done; }
theirs > "$kept/schemes-before.txt"

say "refuses a folder with other files, and its own data's"
elsewhere=$local/Programs/asya-connect-elsewhere
mkdir -p "$elsewhere"
echo theirs > "$elsewhere/Qt6Core.dll"
if setup "${new[0]}" refused-other "/DIR=$(cygpath -w "$elsewhere")"; then wrong "it was installed over other files"; fi
[[ $(ls -A "$elsewhere") == Qt6Core.dll && $(< "$elsewhere/Qt6Core.dll") == theirs ]] || wrong "it changed other files"
if setup "${new[0]}" refused-data "/DIR=$(cygpath -w "$data")"; then wrong "it was installed where the vault belongs"; fi
[[ ! -e $data ]] || wrong "it made the folder of the data"

say "refuses a folder that is not this user's own"
# Its disk lets every user make files in such a folder.
shared=$(cygpath -u "${SYSTEMDRIVE:?}\\")asya-connect-shared
[[ ! -e $shared ]] || wrong "$shared is here already"
if setup "${new[0]}" refused-shared "/DIR=$(cygpath -w "$shared")"; then wrong "it was installed where others may change it"; fi
[[ ! -e $shared ]] || wrong "it made $shared"
# The same folder by a way that looks like the user's.
mkdir "$shared"
way=$local/Programs/asya-connect-way
cmd.exe /d /c mklink /j "$(cygpath -w "$way")" "$(cygpath -w "$shared")"
if setup "${new[0]}" refused-link "/DIR=$(cygpath -w "$way/inner")"; then wrong "it was installed through a link"; fi
[[ -z $(ls -A "$shared") ]] || wrong "it wrote through a link"
cmd.exe /d /c rmdir "$(cygpath -w "$way")"
rmdir "$shared"

say "installs an older version, for this user"
setup "${old[0]}" install-older
[[ -x $place/asya-connect.exe && -e $place/gone/gone.txt ]] || wrong "it is not there"
if reg.exe query 'HKLM\Software\AsyaConnect' > /dev/null 2>&1; then wrong "it wrote to the whole computer"; fi

say "updates it while it runs"
start before-the-update
[[ -d $data ]] || wrong "it made no folder for its data"
echo "the user's own" > "$data/theirs.txt"
setup "${new[0]}" update
wait_for 30 ended || wrong "the one before still runs"
closed_its_sources before-the-update
[[ ! -e $place/gone ]] || wrong "a file of the older version was left behind"
reg.exe query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${id}_is1" /v DisplayVersion | grep -F "$version"

say "has all it needs"
# Nothing of the machine that built it, but Microsoft's C++ runtime may be in System32 here: that ours is in the folder, imports.py
# looked at when it was built.
system=$(cygpath -u "$SYSTEMROOT")
export PATH=/usr/bin:$system/System32:$system:$system/System32/WindowsPowerShell/v1.0
unset QT QMAKE
[[ $("$place/asya-connect.exe" --version | tr -d '\r') == "Asya Connect $version" ]] || wrong "--version says something else"
for program in asya-connect-worker asya-connect-dialogs; do
  status=0
  "$place/$program.exe" < /dev/null || status=$?
  # Started by hand it ends with 64. Anything else means that it can't run here.
  [[ $status == 64 ]] || wrong "$program ended with $status, not 64"
done
[[ -s $menu ]] || wrong "there is no entry in the Start menu"
for scheme in ssh rdp vnc; do
  command=$(reg.exe query "HKCU\\Software\\Classes\\AsyaConnect.$scheme\\shell\\open\\command" /ve | tr -d '\r')
  [[ $command == *"\"$(cygpath -w "$place")\\asya-connect.exe\" -- \"%1\"" ]] || wrong "the command for $scheme is $command"
  reg.exe query 'HKCU\Software\AsyaConnect\Capabilities\URLAssociations' /v "$scheme"
done
reg.exe query 'HKCU\Software\RegisteredApplications' /v AsyaConnect
theirs | diff "$kept/schemes-before.txt" - || wrong "it took links from another program"

say "locks a session in"
# A program with a window has no console. It writes into the streams it is given, which are a pipe and a file here, and bash waits for
# it. There is no reduced lock on Windows: it is whole, or nothing starts.
status=0
said=$("$place/asya-connect.exe" --check-isolation 2> "$kept/isolation.log" | tr -d '\r') || status=$?
printf '%s\n' "$said" | tee "$kept/isolation.txt"
[[ $status == 0 ]] || { cat "$kept/isolation.log" >&2; wrong "the check of the isolation ended with $status"; }
for line in 'isolation: full' 'container: yes' 'capabilities: 0' 'restricted token: yes' 'job: yes'; do
  grep -qxF "$line" "$kept/isolation.txt" || wrong "it should say: $line"
done

say "starts and ends"
start started
taskkill.exe /im asya-connect.exe
wait_for 30 ended || wrong "it did not end"
closed_its_sources started

say "is removed, and what the user made stays"
excluded='HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications'
containers='HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
no_reports() { [[ $(reg.exe query "$excluded" 2> /dev/null || true) == *asya-connect* ]]; }
has_container() {
  local there
  there=$(reg.exe query "$containers" /s 2> /dev/null || true)
  # Windows may write names in small letters.
  [[ ${there,,} == *"${id,,}.worker"* ]]
}
# Both have to be there first, or that they are gone says nothing.
no_reports || wrong "Asya Connect did not ask Windows for no crash reports of its programs"
# The first session's process makes the workers' container (crates/sandbox, made.rs): the check above did.
has_container || wrong "the workers' container is not where this looks for it"
remove remove
[[ ! -e $place ]] || { find "$place" >&2; wrong "this was left behind"; }
[[ ! -e $menu ]] || wrong "the entry in the Start menu was left behind"
for key in AsyaConnect 'Classes\AsyaConnect.ssh' 'Classes\AsyaConnect.rdp' 'Classes\AsyaConnect.vnc' \
  "Microsoft\\Windows\\CurrentVersion\\Uninstall\\${id}_is1"; do
  if registered "$key"; then wrong "$key was left in the registry"; fi
done
if reg.exe query 'HKCU\Software\RegisteredApplications' /v AsyaConnect > /dev/null 2>&1; then wrong "it is still registered"; fi
if no_reports; then wrong "Windows still has its programs on the list of those without crash reports"; fi
if has_container; then wrong "the workers' container was left behind"; fi
theirs | diff "$kept/schemes-before.txt" - || wrong "it changed another program's links"
[[ $(< "$data/theirs.txt") == "the user's own" ]] || wrong "what the user made is gone"
echo "nothing is left but what the user made"
