#!/bin/bash
# Fetches Rust for the packages of this system, as <system>/tools.txt names it with its checksums, into a folder that is not there
# yet. Rust's own archives and not rustup, which would fetch the compiler without a checksum of ours. Nothing in them is run to
# unpack them, and nothing is installed on this computer.
#
#   packaging/rust.sh <folder>
#
# At GitHub it is first on the path for the steps after it. Windows needs 7z. macOS has bash 3.2.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
folder=${1:?usage: $0 <folder>}
[[ ! -e $folder ]] || { echo "error: $folder exists already" >&2; exit 1; }
case $(uname -s) in
  Linux) system=linux ;;
  Darwin) system=macos ;;
  MINGW* | MSYS*) system=windows ;;
  *) echo "error: no Rust is named for this system" >&2; exit 1 ;;
esac
mkdir -p "$folder"
folder=$(cd "$folder" && pwd)

fetched=$(mktemp -d)
trap 'rm -rf "${fetched:?}"' EXIT
mkdir "$fetched/archives"
grep -E ' (rustc|cargo|rust-std(-[a-z0-9_]+)?)\.tar\.xz[[:space:]]*$' "$here/$system/tools.txt" > "$fetched/list"
"$here/fetch.sh" "$fetched/list" "$fetched/archives"
for archive in "$fetched"/archives/*.tar.xz; do
  part=$fetched/$(basename "$archive" .tar.xz)
  mkdir "$part"
  if [[ $system == windows ]]; then
    7z x -y -bso0 -bsp0 "-o$(cygpath -m "$part")" "$(cygpath -m "$archive")"
    7z x -y -bso0 -bsp0 "-o$(cygpath -m "$part")" "$(cygpath -m "${part}/$(basename "$archive" .xz)")"
    rm "$part/$(basename "$archive" .xz)"
  else
    tar -xJf "$archive" -C "$part"
  fi
  # One folder, with a folder for each thing that `components` names, laid out as it is installed.
  while read -r component || [[ -n $component ]]; do
    cp -R "$part"/*/"${component%$'\r'}"/. "$folder/"
  done < "$(echo "$part"/*/components)"
  rm -rf "${part:?}"
done
rm -f "$folder/manifest.in"

"$folder/bin/rustc" --version --verbose
"$folder/bin/cargo" --version
if [[ -n ${GITHUB_PATH:-} ]]; then
  if [[ $system == windows ]]; then cygpath -w "$folder/bin" >> "$GITHUB_PATH"; else echo "$folder/bin" >> "$GITHUB_PATH"; fi
else
  echo "export PATH=\"$folder/bin:\$PATH\""
fi
