#!/bin/bash
# S9: opens a small window, to drop files on by hand. Close it to end.
#   ./run.sh            with this computer's Qt 6 (QML=/path/of/qml, if it is not found)
#   ./run.sh flatpak    Linux: in a sandbox that sees no files, as the product's Flatpak (needs org.kde.Sdk//6.12)
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results/raw
# Otherwise Qt writes to the journal as soon as its output is no terminal, and the key of a drop is not for it.
export QT_FORCE_STDERR_LOGGING=1
if [ "${1:-}" != flatpak ]; then
  qml=${QML:-$(command -v qml-qt6 || command -v qml6 || command -v qml)}
  QML_XHR_ALLOW_FILE_READ=1 "$qml" drop.qml 2>&1 | grep --line-buffered -v 'KEY ' | tee "results/raw/$(uname -s).txt"
  exit
fi
sandbox=(flatpak run --socket=wayland --socket=fallback-x11 --share=ipc --device=dri "--filesystem=$PWD/drop.qml:ro"
  --env=QML_XHR_ALLOW_FILE_READ=1 --env=QT_FORCE_STDERR_LOGGING=1)
"${sandbox[@]}" --command=qml org.kde.Sdk//6.12 "$PWD/drop.qml" 2>&1 | while IFS= read -r line; do
  case "$line" in
    *'KEY '*)
      # Asked by the same program, as the portal opens the files for whoever asks.
      echo "the portal gives: $("${sandbox[@]}" --command=gdbus org.kde.Sdk//6.12 call --session \
        --dest org.freedesktop.portal.Documents --object-path /org/freedesktop/portal/documents \
        --method org.freedesktop.portal.FileTransfer.RetrieveFiles "${line##*KEY }" '{}' < /dev/null 2>&1 \
        | sed -E "s#'(/run/[^']*/doc/)[^']*/([^'/]*)'#'\1…/\2'#g; s#'/(home|media|mnt|var)/[^']*/#'/…/#g")"
      ;;
    *) printf '%s\n' "$line" ;;
  esac
done | tee results/raw/flatpak.txt
