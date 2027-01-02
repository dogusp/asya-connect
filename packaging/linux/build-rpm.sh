#!/bin/bash
# In the container of rpm.Containerfile, as root and without a network: builds the .rpm as the user `builder` from
# /sources into /out, and the same as an older release into /work/older, for the trial of an update.
set -euo pipefail

version=$(< /sources/VERSION)
native=$(< /sources/NATIVE_VERSION)
top=/home/builder/rpm
install -d -o builder -g builder "$top" "$top/SOURCES" /home/builder/target
install -o builder -g builder -m 0644 /sources/*.tar.xz "$top/SOURCES/"

# The commit's time everywhere and no name of a host. The folder of the build is outside rpm's, so the second run only packs.
build() {
  setpriv --reuid=builder --regid=builder --init-groups env --chdir="$top" HOME=/home/builder USER=builder \
    SOURCE_DATE_EPOCH="$(< /sources/SOURCE_DATE_EPOCH)" CARGO_TARGET_DIR=/home/builder/target \
    rpmbuild --define "_topdir $top" --define "_buildhost localhost" --define "_smp_build_ncpus ${JOBS:-4}" \
    --define "use_source_date_epoch_as_buildtime 1" --define "build_mtime_policy clamp_to_source_date_epoch" \
    --define "full_version $version" --define "native_version $native" "$@" /packaging/linux/asya-connect.spec
}

build -bb
cp "$top"/RPMS/*/asya-connect-"$native"-*.rpm /out/
mkdir -p /work/older
build -bb --define 'trial_release 0'
cp "$top"/RPMS/*/asya-connect-"$native"-0.*.rpm /work/older/

# Warnings fail too; what is right as it is stands in rpmlint.toml.
rpmlint --strict --config /packaging/linux/rpmlint.toml /out/*.x86_64.rpm
