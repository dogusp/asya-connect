#!/bin/bash
# Builds the installer for Windows, in Git's bash on a Windows with Visual Studio 2022's C++ tools, Python and 7-Zip, and with the
# Rust of packaging/rust.sh.
#
#   packaging/windows/build.sh <folder>
#
# <folder> must not be there. It receives asya-connect-<version>-x86_64-setup.exe with its SHA256SUMS, and in older/ an installer of
# an older version, for test.sh. QT and QMAKE say where Qt is (packaging/qt/get.sh). Nothing is published.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:?usage: $0 <folder>}
[[ ! -e $out ]] || { echo "error: $out exists already" >&2; exit 1; }
: "${QT:?}" "${QMAKE:?}"
mkdir -p "$out/work/bundle"
out=$(cd "$out" && pwd)
work=$out/work
bundle=$work/bundle
cd "$root"
python=${PYTHON:-python}
version=$("$python" packaging/package.py version | tr -d '\r')
numbers=$("$python" packaging/package.py version numbers | tr -d '\r').0
windows() { cygpath -w "$1"; }
# Options that begin with one slash stay as they are.
export MSYS2_ARG_CONV_EXCL='*' MSYS2_ENV_CONV_EXCL=RUSTFLAGS
qt=$(cygpath -u "$QT")
target=x86_64-pc-windows-msvc
rust=$(sed -n 's/^channel = "\(.*\)"$/\1/p' <(tr -d '\r' < rust-toolchain.toml))
[[ $(rustc --version) == "rustc $rust "* ]] || { echo "error: this is not Rust $rust: $(rustc --version)" >&2; exit 1; }

echo "== licences, icons and Inno Setup"
# First, as they take a minute and the rest many.
"$python" packaging/icons/convert.py --check
grep ' innosetup\.exe' packaging/windows/tools.txt > "$work/tools.txt"
packaging/fetch.sh "$work/tools.txt" "$work/tools"
packaging/fetch.sh packaging/qt/sources.txt "$work/qt-sources"
"$python" packaging/licences.py "$(windows "$bundle/licences")" --target "$target" --qt "$QT" \
  --qt-source "$(windows "$work/qt-sources/qtbase-everywhere-src-6.12.1.tar.xz")" --also packaging/windows/SOURCES.txt
"$work/tools/innosetup.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /NOICONS "/DIR=$(windows "$work/inno")"
[[ -x $work/inno/ISCC.exe ]] || { echo "error: Inno Setup was not installed" >&2; exit 1; }

echo "== the programs"
# No path of this machine in them, and no time. A target that is named keeps these from what only builds.
flags="--remap-path-prefix=$(windows "$root")=. --remap-path-prefix=$(windows "${CARGO_HOME:-$HOME/.cargo}")=cargo -C link-arg=-Brepro"
# Its assembler comes with the crate as well, already assembled.
export AWS_LC_SYS_PREBUILT_NASM=1
CARGO_TARGET_DIR=$(windows "$root/target")
export CARGO_TARGET_DIR
built=$root/target/$target/release
kits=("$(cygpath -u 'C:\Program Files (x86)')/Windows Kits/10/bin/"10.*/x64/rc.exe)
# `resource <program> <what it is>`: its icon, version and manifest.
resource() {
  printf '#define PROGRAM "%s"\n#define SAYS "%s"\n#define VERSION_NUMBERS %s\n#define VERSION_TEXT "%s"\n' \
    "$1" "$2" "${numbers//./,}" "$version" > "$work/version.h"
  (cd "$here" && "${kits[${#kits[@]} - 1]}" /nologo "/i$(windows "$work")" "/fo$(windows "$work/$1.res")" program.rc)
}
resource asya-connect "Asya Connect"
resource asya-connect-dialogs "Asya Connect, file dialogs"
# Each by a call of its own: in one, Cargo would build all with the features that any asks for.
for program in asya-connect asya-connect-dialogs; do
  RUSTFLAGS=$flags cargo rustc --release --locked --target "$target" -p "$program" --bin "$program" -- \
    -C "link-arg=$(windows "$work/$program.res")"
  cp "$built/$program.exe" "$bundle/"
done
# The worker has the C runtime inside (docs/PORT.md 3.1): locked in, it can read nothing of its folder.
RUSTFLAGS="$flags -C target-feature=+crt-static" \
  cargo build --release --locked --target "$target" -p asya-connect-worker --bin asya-connect-worker
cp "$built/asya-connect-worker.exe" "$bundle/"
if grep -aqF 'misbehaves on purpose; never ship' "$bundle/asya-connect-worker.exe"; then
  echo "error: this is the worker of the tests" >&2
  exit 1
fi

echo "== Qt"
# Qt's own tool finds the libraries and the QML modules. It changes nothing in them, so they keep the Qt Company's signature;
# qt.conf says where they are. Our controls draw everything and Rust reaches the network: no other plugin is used.
"$qt/bin/windeployqt.exe" --release --no-patchqt --no-translations --no-compiler-runtime --no-system-d3d-compiler \
  --no-system-dxc-compiler --no-opengl-sw \
  --skip-plugin-types generic,iconengines,imageformats,networkinformation,platforminputcontexts,qmltooling,sqldrivers,styles,tls \
  --qmldir "$(windows "$root/app/qml")" --plugindir "$(windows "$bundle/plugins")" \
  --qml-deploy-dir "$(windows "$bundle/qml")" "$(windows "$bundle/asya-connect.exe")"
cp "$here/qt.conf" "$bundle/"
plugins=$(cd "$bundle/plugins" && find . -type f | sort | tr '\n' ' ')
[[ $plugins == './platforms/qwindows.dll ' ]] || { echo "error: these plugins came along: $plugins" >&2; exit 1; }

echo "== Microsoft's libraries"
# Beside the program, which needs no administrator: "local deployment"
# (https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files).
studio=$("$(cygpath -u 'C:\Program Files (x86)')/Microsoft Visual Studio/Installer/vswhere.exe" -latest -products '*' \
  -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | tr -d '\r')
runtimes=("$(cygpath -u "$studio")"/VC/Redist/MSVC/14.*/x64/Microsoft.VC*.CRT)
cp "${runtimes[${#runtimes[@]} - 1]}"/{vcruntime140,vcruntime140_1,msvcp140,msvcp140_1,msvcp140_2}.dll "$bundle/"

echo "== what is in it"
"$python" packaging/windows/imports.py "$(windows "$bundle")"
# A part that is missing gives no error before it is needed.
for part in Qt6Core.dll Qt6Gui.dll Qt6Quick.dll Qt6QuickShapes.dll Qt6QuickTemplates2.dll qml/QtQuick/qmldir qml/QtQml/qmldir \
  qml/QtQuick/Shapes/qmldir qml/QtQuick/Templates/qmldir qt.conf licences/LICENSE licences/THIRD-PARTY-LICENSES \
  licences/Qt/texts/LGPL-3.0-only.txt; do
  [[ -s $bundle/$part ]] || { echo "error: $part is not there" >&2; exit 1; }
done

# `installer <version> <its numbers> <folder to install> <where to>`
installer() {
  # The list of its files, which the next version reads (asya-connect.iss).
  echo io.github.dogusp.AsyaConnect > "$work/files"
  (cd "$3" && find . -type f ! -name asya-connect.files -printf '%P\n' | sort | sed 's|/|\\|g') >> "$work/files"
  mv "$work/files" "$3/asya-connect.files"
  "$work/inno/ISCC.exe" /Qp "/DVersion=$1" "/DNumbers=$2" "/DBundle=$(windows "$3")" "/O$(windows "$4")" \
    "$(windows "$here/asya-connect.iss")"
}
echo "== the installer"
installer "$version" "$numbers" "$bundle" "$out"
# The same programs as version 0.0.1, with a file and a folder that the new version has not.
mkdir "$work/older"
cp -R "$bundle/." "$work/older/"
mkdir "$work/older/gone"
echo "only in the older version" > "$work/older/gone/gone.txt"
installer 0.0.1 0.0.1.0 "$work/older" "$out/older"
(cd "$out" && sha256sum -- *-setup.exe > SHA256SUMS && cat SHA256SUMS)
