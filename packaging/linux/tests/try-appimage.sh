#!/bin/bash
# In a container, as root, which may mount: starts the AppImage as a user does who made it executable and double-clicked it,
# and as one without FUSE does.
set -euo pipefail
# shellcheck source=packaging/linux/tests/common.sh
source /packaging/linux/tests/common.sh

image=(/packages/Asya-Connect-*-x86_64.AppImage)
install -d -o tester -g tester "$home/Applications"
install -o tester -g tester -m 0755 "${image[0]}" "$home/Applications/Asya-Connect.AppImage"
data=$home/.local/share/asya-connect
make_data "$data"

say "says its version, and unpacks"
[[ $(as_tester Applications/Asya-Connect.AppImage --version) == "Asya Connect $version" ]] || wrong "--version says something else"
as_tester Applications/Asya-Connect.AppImage --appimage-extract > /dev/null
needs_are_here "$home/squashfs-root/usr/lib" "$home/squashfs-root/usr/"{bin,lib,plugins,qml}
worker_loads "$home/squashfs-root/usr/bin/asya-connect-worker"

say "locks a session in, unpacked and as it is"
lock_is_whole yes squashfs-root/AppRun
lock_is_whole yes Applications/Asya-Connect.AppImage

say "starts unpacked"
as_tester dbus-run-session -- "$tests/start.sh" /tmp/unpacked.log squashfs-root/AppRun

say "starts as it is"
as_tester dbus-run-session -- "$tests/start.sh" /tmp/mounted.log Applications/Asya-Connect.AppImage
if grep -F .mount_ /proc/mounts; then wrong "it is still mounted"; fi
data_is_there "$data"
