#!/bin/bash
# Builds, checks and tries the packages for Linux, each in containers of its own distribution. packages.yml runs this same
# script. It installs nothing on this computer, needs no root, and signs and publishes nothing.
#
#   packaging/linux/run.sh [--build-only] <folder> <target>...
#
#   fedora    the .rpm
#   bundle    the .deb and the AppImage, which share one folder with Qt in it
#   flatpak   the Flatpak
#
# <folder>/sources holds what `package.py sources` made of the last commit, and is used again when it is there: what is not
# committed is never packaged. <folder>/<target> receives the packages with their SHA256SUMS, and must not be there. Needs podman,
# git, cargo, tar, xz and Python 3.11.
#
#   JOBS                       how many compilers run at once (4)
#   ASYA_CONNECT_KEPT          a folder of keep.sh, whose archives are used instead of fetching them
#   ASYA_CONNECT_ON_SCREEN=1   the windows of the trials are shown on this computer's Wayland desktop; else they are hidden
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
packaging=$(dirname "$here")
build_only=0
if [[ ${1:-} == --build-only ]]; then build_only=1; shift; fi
[[ $# -ge 2 ]] || { sed -n '/^#   packaging/,/^#   flatpak/p' "$0" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
shift
for target in "$@"; do
  case $target in fedora | bundle | flatpak) ;; *) echo "error: there is no target $target" >&2; exit 2 ;; esac
  [[ ! -e $out/$target ]] || { echo "error: $out/$target exists already" >&2; exit 1; }
done

# By their content, refreshed by hand with ci.yml's. What the bundle carries of Rocky Linux is what was looked at.
declare -A bases=(
  [fedora]=registry.fedoraproject.org/fedora:45@sha256:6cda55b92dd85975f68361e6be124ba5e2ff87264ddfebd778ef0bf07931db2b
  [rocky9]=docker.io/rockylinux/rockylinux@sha256:7b2eba7b6bf1c5c93f343c5f03a582e4e32ffd7c19187010c6aa2a848bce295a
  [debian12]=docker.io/library/debian@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
  [debian13]=docker.io/library/debian@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
  [ubuntu2204]=docker.io/library/ubuntu@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
  [ubuntu2404]=docker.io/library/ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
  [ubuntu2604]=docker.io/library/ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
)

# The desktop's Wayland socket and nothing else of the session. As this user's, whose the socket is.
screen=()
if [[ ${ASYA_CONNECT_ON_SCREEN:-} == 1 ]]; then
  socket=${WAYLAND_DISPLAY:?ASYA_CONNECT_ON_SCREEN=1 needs a Wayland desktop}
  [[ $socket == /* ]] || socket=${XDG_RUNTIME_DIR:?}/$socket
  [[ -S $socket ]] || { echo "error: there is no Wayland socket $socket" >&2; exit 1; }
  # shellcheck disable=SC2054  # the comma is podman's
  screen=(--env ASYA_CONNECT_ON_SCREEN=1 --volume "$socket:/opt/display/wayland-0"
    --userns=keep-id:uid=1001,gid=1001 --user root)
fi

[[ -d $out/sources ]] || python3 -I "$packaging/package.py" sources "$out/sources"
work=$(mktemp -d "$out/work.XXXXXX")
# Files of the containers' other users are this user's only inside.
trap 'podman unshare rm -rf "${work:?}"' EXIT

# `image <name> <Containerfile> <system of bases>`: says the image's name.
image() {
  local name=localhost/asya-connect-$1 kept=()
  if [[ -n ${ASYA_CONNECT_KEPT:-} && $2 == bundle ]]; then
    kept=(--volume "$(cd "$ASYA_CONNECT_KEPT" && pwd):/kept:ro" --security-opt label=disable --build-arg ASYA_CONNECT_KEPT=/kept)
  fi
  podman build --quiet --pull=missing --tag "$name" "${kept[@]}" --build-arg "BASE=${bases[$3]}" \
    --file "$here/containers/$2.Containerfile" "$packaging" > /dev/null
  echo "$name"
}
# The folders are read as they are, not labelled anew for SELinux. podman's own filters would be tried instead of the
# system's: they refuse what the worker's lock is made of.
options=(--rm --init --security-opt label=disable --security-opt seccomp=unconfined --security-opt apparmor=unconfined
  --env "JOBS=${JOBS:-4}" --volume "$packaging:/packaging:ro" --volume "$packaging/../data:/data:ro"
  --volume "$out/sources:/sources:ro" --volume "$work:/work")
build() { podman run "${options[@]}" --network=none --volume "$out/$target:/out" "$1" bash "/packaging/linux/$2"; }
try() {
  ((build_only)) || podman run "${options[@]}" "${@:3}" "${screen[@]}" --volume "$out/$target:/packages:ro" "$1" \
    bash "/packaging/linux/tests/$2"
}

for target in "$@"; do
  mkdir "$out/$target"
  podman unshare rm -rf "${work:?}/older"
  case $target in
    fedora)
      name=$(image build-rpm rpm fedora)
      build "$name" build-rpm.sh
      name=$(image try-fedora try-rpm fedora)
      try "$name" try-installed.sh
      ;;
    bundle)
      name=$(image build-bundle bundle rocky9)
      build "$name" build-bundle.sh
      name=$(image build-deb deb debian13)
      build "$name" build-deb.sh
      # All that the .deb is for.
      for system in debian12 debian13 ubuntu2204 ubuntu2404 ubuntu2604; do
        echo "== the .deb on $system"
        name=$(image "try-$system" try-deb "$system")
        try "$name" try-installed.sh
      done
      for system in ubuntu2204 ubuntu2604; do
        echo "== the AppImage on $system"
        name=$(image "try-appimage-$system" try-appimage "$system")
        # It mounts itself.
        try "$name" try-appimage.sh --privileged
      done
      ;;
    flatpak)
      name=$(image build-flatpak flatpak fedora)
      # flatpak-builder makes a sandbox of its own in the container, and the runtime comes from Flathub; the build in that
      # sandbox has no network. The home is a volume: a container's own file system is slow with the runtime's many files.
      podman run "${options[@]}" --privileged --volume /home/tester --volume /var/lib/flatpak "${screen[@]}" \
        --volume "$out/$target:/out" --env "BUILD_ONLY=$build_only" "$name" bash /packaging/linux/build-flatpak.sh
      ;;
  esac
  (cd "$out/$target" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z |
    xargs -0 sha256sum > "$work/sums" && cp "$work/sums" SHA256SUMS && cat SHA256SUMS)
done
echo "the packages are in $out"
