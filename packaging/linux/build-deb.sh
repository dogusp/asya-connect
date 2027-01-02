#!/bin/bash
# In the container of deb.Containerfile, as root and without a network: wraps /work/bundle into the .deb in /out, and into an
# older one in /work/older, for the trial of an update.
set -euo pipefail

here=/packaging/linux
version=$(< /sources/NATIVE_VERSION)
SOURCE_DATE_EPOCH=$(< /sources/SOURCE_DATE_EPOCH)
export SOURCE_DATE_EPOCH
id=io.github.dogusp.AsyaConnect
maintainer="dogusp <dogusp@users.noreply.github.com>"
depends=$(python3 "$here/depends.py" "$here/deb/depends.txt" /work/system.txt)

# `wrap <version> <folder>`
wrap() {
  local root=/tmp/deb-$1 size script
  mkdir -p "$root"/{DEBIAN,opt,usr/bin,usr/share/doc/asya-connect} "$2"
  cp -a /work/bundle "$root/opt/asya-connect"
  ln -s /opt/asya-connect/bin/asya-connect "$root/usr/bin/asya-connect"
  install -D -m 0644 "$here/asya-connect-worker.apparmor" "$root/opt/asya-connect/share/apparmor/asya-connect-worker"
  install -D -m 0644 "/data/$id.desktop" "$root/usr/share/applications/$id.desktop"
  install -D -m 0644 "/data/$id.metainfo.xml" "$root/usr/share/metainfo/$id.metainfo.xml"
  install -D -m 0644 "/data/icons/$id.svg" "$root/usr/share/icons/hicolor/scalable/apps/$id.svg"
  install -D -m 0644 "/data/icons/$id-symbolic.svg" "$root/usr/share/icons/hicolor/symbolic/apps/$id-symbolic.svg"
  cat > "$root/usr/share/doc/asya-connect/copyright" <<COPYRIGHT
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Asya Connect
Source: https://github.com/dogusp/asya-connect
Comment: What others wrote of it, Qt among them, is listed with its licences in /opt/asya-connect/licences.

Files: *
Copyright: dogusp and the contributors to Asya Connect
License: GPL-3+
 On Debian systems the text is in /usr/share/common-licenses/GPL-3.
COPYRIGHT
  gzip -9n > "$root/usr/share/doc/asya-connect/changelog.Debian.gz" <<CHANGES
asya-connect ($1) stable; urgency=medium

  * What is new: https://github.com/dogusp/asya-connect/blob/main/CHANGELOG.md

 -- $maintainer  $(date --utc --date="@$SOURCE_DATE_EPOCH" --rfc-email)
CHANGES
  for script in postinst prerm; do install -m 0755 "$here/deb/$script" "$root/DEBIAN/$script"; done
  find "$root/usr" "$root/opt" -type d -exec chmod 0755 {} +
  size=$(du --apparent-size -sk "$root/usr" "$root/opt" | awk '{ sum += $1 } END { print sum }')
  cat > "$root/DEBIAN/control" <<CONTROL
Package: asya-connect
Version: $1
Architecture: amd64
Maintainer: $maintainer
Installed-Size: $size
Depends: xkb-data, $depends
Recommends: ca-certificates, gnome-keyring | org.freedesktop.secrets, xdg-desktop-portal
Section: net
Priority: optional
Homepage: https://github.com/dogusp/asya-connect
Description: connection manager for SSH, RDP and VNC
 Asya Connect keeps your remote connections in folders and opens them in tabs
 of one window: terminals, files and tunnels over SSH, and remote desktops over
 RDP and VNC. Passwords and keys stay in an encrypted vault on this computer, or
 in your HashiCorp Vault or OpenBao. Every session runs in a process of its own
 that can't reach your files, your vault or the other sessions.
 .
 This package brings its own Qt in /opt/asya-connect, because Debian and Ubuntu
 have older ones. It does not update itself: look for a new version from time
 to time.
CONTROL
  (cd "$root" && find usr opt -type f -print0 | sort -z | xargs -0 md5sum) > "$root/DEBIAN/md5sums"
  find "$root" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +
  # xz, which every dpkg reads.
  dpkg-deb --root-owner-group -Zxz --build "$root" "$2/asya-connect_${1}_amd64.deb"
}

desktop-file-validate "/data/$id.desktop"
appstreamcli validate --no-net "/data/$id.metainfo.xml"
wrap "$version-1" /out
wrap 0.0.1-1 /work/older
lintian --suppress-tags-from-file "$here/deb/lintian.txt" --fail-on error,warning "/out/asya-connect_$version-1_amd64.deb"
