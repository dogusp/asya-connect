#!/bin/bash
# Fetches Qt for this system (programs.txt) and unpacks it into a folder that is not there yet.
#
#   packaging/qt/get.sh <folder>
#
# At GitHub it also sets QT and QMAKE for the steps after it, and on Windows puts Qt's libraries on the path. Windows needs
# 7z, the others a tar that reads 7z: bsdtar on Linux, the system's own on a Mac. macOS has bash 3.2.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
folder=${1:?usage: $0 <folder>}
[[ ! -e $folder ]] || { echo "error: $folder exists already" >&2; exit 1; }
mkdir -p "$folder"
folder=$(cd "$folder" && pwd)
program='' place=$folder
case $(uname -s) in
  Linux) system=linux ;;
  Darwin) system=macos ;;
  MINGW* | MSYS*) system=windows program=.exe place=$(cygpath -m "$folder") ;;
  *) echo "error: no Qt is named for this system" >&2; exit 1 ;;
esac

fetched=$(mktemp -d)
trap 'rm -rf "${fetched:?}"' EXIT
number=0
while read -r whose checksum address; do
  if [[ $whose != "$system" ]]; then continue; fi
  number=$((number + 1))
  echo "$checksum https://download.qt.io/${address%$'\r'} $number.7z" >> "$fetched/list"
done < "$here/programs.txt"
"$here/../fetch.sh" "$fetched/list" "$fetched"
for archive in "$fetched"/*.7z; do
  case $system in
    windows) 7z x -y -bso0 -bsp0 "-o$place" "$(cygpath -m "$archive")" ;;
    linux) bsdtar -xf "$archive" -C "$folder" ;;
    macos) tar -xf "$archive" -C "$folder" ;;
  esac
done
# ICU's archive has its libraries at the top.
if [[ $system == linux ]]; then mv "$folder"/libicu* "$folder/lib/"; fi

"$folder/bin/qmake$program" -query
if [[ -n ${GITHUB_ENV:-} ]]; then
  printf 'QT=%s\nQMAKE=%s\n' "$place" "$place/bin/qmake$program" >> "$GITHUB_ENV"
  if [[ $system == windows ]]; then cygpath -w "$folder/bin" >> "$GITHUB_PATH"; fi
fi
