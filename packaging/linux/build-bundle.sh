#!/bin/bash
# In the container of bundle.Containerfile, as root and without a network: builds the programs as the user `builder` from
# /sources, lays them out with Qt into /work/bundle (the .deb takes it from there), and packs the AppImage into /out.
set -euo pipefail

if [[ $(id -u) == 0 ]]; then
  install -d -o builder -g builder /home/builder/work /home/builder/out
  setpriv --reuid=builder --regid=builder --init-groups env -i PATH="$PATH" HOME=/home/builder USER=builder LC_ALL=C.UTF-8 \
    JOBS="${JOBS:-4}" bash "$0"
  cp -a /home/builder/work/bundle /home/builder/work/system.txt /work/
  cp /home/builder/out/* /out/
  exit 0
fi

version=$(< /sources/VERSION)
SOURCE_DATE_EPOCH=$(< /sources/SOURCE_DATE_EPOCH)
export SOURCE_DATE_EPOCH
id=io.github.dogusp.AsyaConnect
cd /home/builder/work
tar -xf "/sources/asya-connect-$version.tar.xz"
tar -xf "/sources/asya-connect-$version-vendor.tar.xz"
cd "asya-connect-$version"
mv "../asya-connect-$version-vendor/vendor" vendor
mkdir -p .cargo
mv "../asya-connect-$version-vendor/cargo-vendor.toml" .cargo/config.toml

echo "== licences"
# First, as it takes a second and the rest many minutes.
python3 packaging/licences.py ../licences --target x86_64-unknown-linux-gnu --qt /opt/qt \
  --qt-source /opt/qt-sources/qtbase-everywhere-src-6.12.1.tar.xz \
  --also packaging/linux/SOURCES.txt --also packaging/licences/icu.txt

echo "== the programs"
export QMAKE=/opt/qt/bin/qmake CARGO_BUILD_JOBS="$JOBS"
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2" CXXFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
export RUSTFLAGS="-C link-arg=-Wl,-z,relro,-z,now -C strip=symbols --remap-path-prefix=$PWD=."
# lay_out.py says why the old kind of path.
# shellcheck disable=SC2016  # $ORIGIN is the loader's
APP_LINK='-C link-arg=-Wl,--disable-new-dtags -C link-arg=-Wl,-rpath,$ORIGIN/../lib' sh packaging/linux/build-programs.sh

echo "== the folder"
python3 packaging/linux/lay_out.py /opt/qt target/release ../bundle ../system.txt
cp -R ../licences/. ../bundle/licences/
[[ $(../bundle/bin/asya-connect --version) == "Asya Connect $version" ]]

echo "== the AppImage"
app=/home/builder/work/AppDir
mkdir "$app"
cp -a ../bundle "$app/usr"
mkdir "$app/usr/licences/appimage"
cp packaging/licences/appimage/*.txt "$app/usr/licences/appimage/"
install -m 0755 packaging/linux/AppRun "$app/AppRun"
install -m 0644 "data/$id.desktop" "data/icons/$id.svg" "$app/"
ln -s "$id.svg" "$app/.DirIcon"
install -D -m 0644 "data/$id.desktop" "$app/usr/share/applications/$id.desktop"
install -D -m 0644 "data/$id.metainfo.xml" "$app/usr/share/metainfo/$id.metainfo.xml"
install -D -m 0644 "data/icons/$id.svg" "$app/usr/share/icons/hicolor/scalable/apps/$id.svg"
install -D -m 0644 "data/icons/$id-symbolic.svg" "$app/usr/share/icons/hicolor/symbolic/apps/$id-symbolic.svg"
find "$app" ../bundle -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +
cd /home/builder/out
name=Asya-Connect-$version-x86_64.AppImage
# The address is for tools that update AppImages when the user starts them, by the .zsync beside it. Asya Connect never asks it.
ARCH=x86_64 /opt/appimagetool/AppRun --no-appstream --comp zstd --runtime-file /opt/tools/appimage-runtime \
  --updateinformation "gh-releases-zsync|dogusp|asya-connect|latest|Asya-Connect-*-x86_64.AppImage.zsync" "$app" "$name"
[[ -s $name.zsync ]] || { echo "error: there is no $name.zsync" >&2; exit 1; }
