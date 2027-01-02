#!/bin/sh
# Puts what was built into a tree, for the .spec and the Flatpak.
#
#   packaging/linux/install.sh <root> <prefix> <folder of the worker below it>
#
# The worker stands where crates/core/src/locate looks: beside the program, or in <prefix>/libexec/asya-connect.
set -eu
to=$1$2
built=${CARGO_TARGET_DIR:-target}/release
id=io.github.dogusp.AsyaConnect
icons=$to/share/icons/hicolor
install -D -m 0755 "$built/asya-connect" "$to/bin/asya-connect"
install -D -m 0755 "$built/asya-connect-worker" "$to/$3/asya-connect-worker"
install -D -m 0644 "data/$id.desktop" "$to/share/applications/$id.desktop"
install -D -m 0644 "data/$id.metainfo.xml" "$to/share/metainfo/$id.metainfo.xml"
install -D -m 0644 "data/icons/$id.svg" "$icons/scalable/apps/$id.svg"
install -D -m 0644 "data/icons/$id-symbolic.svg" "$icons/symbolic/apps/$id-symbolic.svg"
