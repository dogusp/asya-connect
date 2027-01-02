#!/bin/bash
# Builds W7 and runs it, on Windows in Git's bash, in this folder. Nothing is shown.
#
#   ./run.sh                          the folder for temporary files, and a made-up cloud of our own in it
#   ./run.sh --folder='D:\some\where' another folder: a share, OneDrive, a stick. It makes a folder of its own
#                                     in there and takes it away again. May be given more than once
#   ./run.sh --cloud-file='C:\…'      READS a file of a real cloud, which fetches it: one that is only in the
#                                     cloud ("Free up space"). Its content is not shown
#   ./run.sh --fat                    a FAT disk in a file (needs an administrator)
#   ./run.sh --share                  the folder for temporary files through this computer's own SMB server
#                                     (\\127.0.0.1\C$; needs an administrator)
#
# `windows-folder.exe cleanup` takes away what a run that was killed left behind.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --locked --bins
# Paths can hold the user's name and the computer's name.
hide() {
  sed -u -e "s/\b$(id -un)\b/USER/gI" -e "s/\b$(hostname)\b/HOST/gI" -e 's/S-1-5-21-[0-9-]*/S-1-5-21-X/g'
}
# What it says also goes to results/raw, which git does not take.
mkdir -p results/raw
file=$(printf '%s\n' "${*:-run}" | hide | tr -d '\n' | tr -c 'a-zA-Z0-9=' '-')
./target/release/windows-folder.exe "$@" 2>&1 | hide | tee "results/raw/$file.txt"
