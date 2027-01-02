#!/bin/bash
# Keeps every archive that is fetched for a release, by its checksum, so that the release can be built again after an address is gone:
# Qt deletes its programs of older versions, and nobody promises the others.
#
#   packaging/keep.sh <folder>
#
# <folder> may hold those of earlier versions. fetch.sh takes from it what it finds there, with the same look at the checksum:
#
#   ASYA_CONNECT_KEPT=<folder> packaging/linux/run.sh ...
#
# packaging/README.md, "What is kept of a release", says what else is kept and what can't be. About 1.5 GB for a version.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:?usage: $0 <folder>}"
folder=$(cd "$1" && pwd)
# Here, as /tmp may be memory.
made=$(mktemp -d "$folder/new.XXXXXX")
trap 'rm -rf "${made:?}"' EXIT

{
  cat "$here"/*/tools.txt "$here/linux/appimage-sources.txt" "$here/qt/sources.txt"
  # Its lines begin with the system, and have only the end of the address.
  sed -n 's|^[a-z][a-z]* \([0-9a-f]\{64\}\) |\1 https://download.qt.io/|p' "$here/qt/programs.txt"
} | tr -d '\r' | while read -r checksum address _; do
  case $checksum in '' | '#'*) continue ;; esac
  echo "$checksum $address $checksum"
done | sort -u > "$made/list"
# What is there is taken from there, and looked at again.
ASYA_CONNECT_KEPT=$folder "$here/fetch.sh" "$made/list" "$made/fetched"
cp "$made/fetched"/* "$folder/"
echo "$(wc -l < "$made/list") archives are in $folder"
