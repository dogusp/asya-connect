#!/bin/bash
# In the container of flatpak.Containerfile, as root: builds the Flatpak from /sources as the user `tester`, looks at its
# permissions, installs an older one for that user, updates, starts and removes it, installs it once more for the whole computer
# and starts it from there, and puts the package into /out.
set -euo pipefail
id=io.github.dogusp.AsyaConnect

if [[ ${1:-} == build ]]; then
  cd "$HOME/work"
  version=$(< /sources/VERSION)
  sum() { sha256sum < "$1" | cut -d ' ' -f 1; }
  cp "/sources/asya-connect-$version.tar.xz" "/sources/asya-connect-$version-vendor.tar.xz" .
  sed -e "s/@VERSION@/$version/" -e "s/@SOURCE@/$(sum "asya-connect-$version.tar.xz")/" \
    -e "s/@CRATES@/$(sum "asya-connect-$version-vendor.tar.xz")/" "/packaging/flatpak/$id.yml" > "$id.yml"
  flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
  while read -r commit ref; do
    case $commit in '' | '#'*) continue ;; esac
    flatpak install --user --noninteractive flathub "runtime/$ref"
    if [[ $(flatpak info --user --show-commit "$ref") != "$commit" ]]; then
      flatpak update --user --noninteractive --commit="$commit" "runtime/$ref"
    fi
    [[ $(flatpak info --user --show-commit "$ref") == "$commit" ]] || { echo "error: $ref is not $commit" >&2; exit 1; }
  done < /packaging/flatpak/runtimes.txt
  # It fetches nothing now: with another version of a runtime in the manifest than in the list, it stops.
  flatpak-builder --user --disable-rofiles-fuse --disable-download --jobs="${JOBS:-4}" \
    --override-source-date-epoch="$(< /sources/SOURCE_DATE_EPOCH)" --repo=repo --force-clean built "$id.yml"
  bundle() {
    flatpak build-bundle "$1" "$2" "$id" --runtime-repo=https://dl.flathub.org/repo/flathub.flatpakrepo
  }
  bundle repo "$id-$version-x86_64.flatpak"
  # The same files under another commit, for the trial of an update.
  flatpak build-commit-from --src-repo=repo --subject='an older version' --timestamp=2020-01-01T00:00:00Z --force older \
    "app/$id/x86_64/master"
  bundle older older.flatpak
  exit 0
fi

install -d -o tester -g tester /home/tester/work
# shellcheck source=packaging/linux/tests/common.sh
source /packaging/linux/tests/common.sh
as_tester env JOBS="${JOBS:-4}" dbus-run-session -- bash "$0" build
cp "$home/work/$id-$version-x86_64.flatpak" /out/
# In a run that shows its windows, root in here is not the one who owns the folder outside.
chown --reference=/out /out/*.flatpak
[[ ${BUILD_ONLY:-0} == 0 ]] || exit 0

say "installs an older version"
as_tester dbus-run-session -- flatpak install --user --noninteractive work/older.flatpak
older=$(as_tester flatpak info --user --show-commit "$id")
data=$home/.var/app/$id/data/asya-connect
make_data "$data"

say "updates"
as_tester dbus-run-session -- flatpak install --user --noninteractive "work/$id-$version-x86_64.flatpak"
[[ $(as_tester flatpak info --user --show-commit "$id") != "$older" ]] || wrong "it is still the older one"
data_is_there "$data"

say "has these permissions and no other"
as_tester flatpak info --user --show-permissions "$id" | tee /dev/stderr | python3 -I "$tests/flatpak-permissions.py"

say "starts"
[[ $(as_tester dbus-run-session -- flatpak run "$id" --version) == "Asya Connect $version" ]] || wrong "--version says something else"
as_tester dbus-run-session -- "$tests/start.sh" /tmp/asya-connect.log flatpak run "$id"
exported=$home/.local/share/flatpak/exports/share
grep -F 'x-scheme-handler/ssh' "$exported/applications/$id.desktop"
[[ -e $exported/icons/hicolor/scalable/apps/$id.svg ]] || wrong "the icon is not exported"

# Started by hand as in common.sh, inside its own sandbox.
status=0
as_tester dbus-run-session -- flatpak run --command=asya-connect-worker "$id" < /dev/null > /dev/null 2>&1 || status=$?
[[ $status == 64 ]] || wrong "the worker ended with $status, not 64"

say "locks a session in"
# Flatpak's own filter of system calls refuses new user namespaces (EPERM, 1), which are the first thing the namespaces need. So both
# walls have to be Landlock's, and exactly this has to be missing.
refused='no (the map writer entering a new user namespace: error 1)'
lock_is_whole "$refused" dbus-run-session -- flatpak run "$id"

say "is removed"
as_tester dbus-run-session -- flatpak uninstall --user --noninteractive "$id"
[[ ! -e $exported/applications/$id.desktop ]] || wrong "its entry was left behind"
data_is_there "$data"
echo "nothing is left but what the user made"

say "starts from an installation for the whole computer"
# Its files are root's, and in Flatpak's sandbox, where only the user is known, they belong to nobody that is: the one case in which
# the worker's program is accepted with an unknown owner (docs/ARCHITECTURE.md 2.2; crates/sandbox, prisoner/linux/unmapped.rs).
# The user's own runtime goes first, so that everything comes from root's.
rm -rf "${home:?}/.local/share/flatpak"
flatpak remote-add --system --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
dbus-run-session -- flatpak install --system --noninteractive "$home/work/$id-$version-x86_64.flatpak"
installed=$(flatpak info --system --show-location "$id")/files/bin
for program in asya-connect asya-connect-worker; do
  [[ $(stat --format=%u "$installed/$program") == 0 ]] || wrong "$program is not root's"
done
owner=$(as_tester dbus-run-session -- flatpak run --command=stat "$id" --format=%u /app/bin/asya-connect-worker)
[[ $owner == "$(< /proc/sys/kernel/overflowuid)" ]] || wrong "the worker belongs to $owner inside, so this trial shows nothing"
lock_is_whole "$refused" dbus-run-session -- flatpak run "$id"
as_tester dbus-run-session -- "$tests/start.sh" /tmp/for-everybody.log flatpak run "$id"
data_is_there "$data"
flatpak uninstall --system --noninteractive "$id"
