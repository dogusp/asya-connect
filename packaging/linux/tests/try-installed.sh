#!/bin/bash
# In a container of its own distribution, as root: installs the package of an older version, updates it, starts it, and removes
# it, as the system's own tool does. /packages has the new one, /work/older the old one.
set -euo pipefail
# shellcheck source=packaging/linux/tests/common.sh
source /packaging/linux/tests/common.sh

if command -v apt-get > /dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  new=(/packages/asya-connect_*_amd64.deb) old=(/work/older/asya-connect_*_amd64.deb)
  apt-get update
  add() { apt-get install --yes --no-install-recommends "$1"; }
  take_away() { apt-get purge --yes asya-connect; }
  unchanged() { dpkg --verify asya-connect; }
  files() { dpkg-query --listfiles asya-connect; }
  worker=/opt/asya-connect/bin/asya-connect-worker ours=(/opt/asya-connect) libraries=/opt/asya-connect/lib
else
  new=(/packages/asya-connect-*.x86_64.rpm) old=(/work/older/asya-connect-*.x86_64.rpm)
  add() { dnf install --assumeyes --setopt=install_weak_deps=False "$1"; }
  take_away() { dnf remove --assumeyes asya-connect; }
  # Times and the like are as they were, and the files too.
  unchanged() { rpm --verify asya-connect; }
  files() { rpm --query --list asya-connect; }
  worker=/usr/libexec/asya-connect/asya-connect-worker ours=(/usr/bin/asya-connect /usr/libexec/asya-connect) libraries=''
fi
data=$home/.local/share/asya-connect

say "installs an older version"
add "${old[0]}"
files > /tmp/files-of-the-older
make_data "$data"

say "updates"
add "${new[0]}"
unchanged
files > /tmp/files
data_is_there "$data"

say "starts"
[[ $(as_tester asya-connect --version) == "Asya Connect $version" ]] || wrong "--version says something else"
worker_loads "$worker"
needs_are_here "$libraries" "${ours[@]}"
# The container has the kernel of the computer it runs on, which has to let users make namespaces. AppArmor is off in it, so
# that the .deb's profile gives them on an Ubuntu that restricts them is tried by hand (packaging/README.md).
lock_is_whole yes asya-connect
as_tester dbus-run-session -- "$tests/start.sh" /tmp/asya-connect.log asya-connect

say "is offered for links, and takes none"
grep -F 'x-scheme-handler/ssh' /usr/share/applications/io.github.dogusp.AsyaConnect.desktop
if grep -rsF io.github.dogusp.AsyaConnect /etc/xdg/mimeapps.list /usr/share/applications/mimeapps.list "$home/.config/mimeapps.list"; then
  wrong "the package made itself the default"
fi

say "is removed"
take_away
while read -r file; do
  # A folder of ours has our name; the others belong to the system.
  if [[ -f $file || -L $file || ($file == *asya-connect* && -e $file) ]]; then wrong "$file was left behind"; fi
done < <(sort -u /tmp/files /tmp/files-of-the-older)
[[ ! -e /etc/apparmor.d/asya-connect-worker ]] || wrong "the profile was left behind"
data_is_there "$data"
echo "nothing is left but what the user made"
