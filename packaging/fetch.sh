#!/bin/bash
# Fetches the files of a list, each checked by its SHA-256. At a file with another checksum it stops, and deletes that file.
#
#   packaging/fetch.sh <list> <folder>     lines of the list: <SHA-256> <address> [<name>]
#
#   ASYA_CONNECT_KEPT   a folder of keep.sh: what is there, under its checksum, is taken from there and not from its address
#
# Runs on Linux, in Git's bash on Windows, and in macOS' bash 3.2.
set -euo pipefail

list=${1:?usage: $0 <list> <folder>}
mkdir -p "${2:?usage: $0 <list> <folder>}"
folder=$(cd "$2" && pwd)

checksum_of() {
  if command -v sha256sum > /dev/null; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d ' ' -f 1
}

count=0
while read -r wanted address name || [[ -n $wanted ]]; do
  case $wanted in '' | '#'*) continue ;; esac
  name=${name%$'\r'}
  name=${name:-$(basename "$address")}
  if [[ -n ${ASYA_CONNECT_KEPT:-} && -f $ASYA_CONNECT_KEPT/$wanted ]]; then
    cp "$ASYA_CONNECT_KEPT/$wanted" "$folder/$name"
  else
    # In the folder: on Windows curl may be the system's own, which does not know the paths of Git's bash.
    (cd "$folder" && curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -fsSL -o "$name" "$address")
  fi
  seen=$(checksum_of "$folder/$name")
  if [[ $seen != "$wanted" ]]; then
    rm -f "${folder:?}/${name:?}"
    echo "error: $address has the checksum $seen, not $wanted" >&2
    exit 1
  fi
  echo "$name: as expected"
  count=$((count + 1))
done < "$list"
if [[ $count == 0 ]]; then
  echo "error: $list names no file" >&2
  exit 1
fi
