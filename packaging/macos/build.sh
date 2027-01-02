#!/bin/bash
# Builds the disk image for macOS, for both kinds of Mac in one, on a Mac with Apple silicon, Xcode's
# command line tools and the Rust of packaging/rust.sh.
#
#   packaging/macos/build.sh <folder>
#
# <folder> must not be there. It receives asya-connect-<version>-universal.dmg with its SHA256SUMS. QT and QMAKE say where Qt is,
# which is for both processors (packaging/qt/get.sh). Nothing is installed on this Mac, and nothing is published.
#
# Everything in the bundle is signed "ad hoc", without a certificate: Apple silicon starts nothing without a signature, and a
# paid one is not used (CLAUDE.md, "Packages"), so the user allows Asya Connect once. Both programs run in the hardened runtime,
# the window's with one exception (main.entitlements), the worker with none, and neither lets a debugger in (docs/PORT.md 5.6).
#
# macOS has bash 3.2.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${1:?usage: $0 <folder>}
[[ ! -e $out ]] || { echo "error: $out exists already" >&2; exit 1; }
: "${QT:?}" "${QMAKE:?}"
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$out/work
app="$work/image/Asya Connect.app"
contents=$app/Contents
mkdir -p "$contents/MacOS" "$contents/Resources"
cd "$root"
number() { sed -n "s/^$1 = \"\(.*\)\"\$/\1/p" Cargo.toml | head -1; }
# Not by package.py: Xcode's Python is older than it needs. packaging/tests compares the two.
version=$(number version)
numbers=${version%%-*}
# The oldest for Qt 6.12.
export MACOSX_DEPLOYMENT_TARGET=14.4
rust=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
[[ $(rustc --version) == "rustc $rust "* ]] || { echo "error: this is not Rust $rust: $(rustc --version)" >&2; exit 1; }
for target in aarch64-apple-darwin x86_64-apple-darwin; do
  [[ -d $(rustc --print sysroot)/lib/rustlib/$target/lib ]] || { echo "error: Rust has no library for $target" >&2; exit 1; }
done

echo "== licences and the icon"
# First, as they take a minute and the rest many.
python3 packaging/icons/convert.py --check
packaging/fetch.sh packaging/qt/sources.txt "$work/qt-sources"
python3 packaging/licences.py "$contents/Resources/licences" --target aarch64-apple-darwin,x86_64-apple-darwin --qt "$QT" \
  --qt-source "$work/qt-sources/qtbase-everywhere-src-6.12.1.tar.xz" --also packaging/macos/SOURCES.txt

echo "== the programs"
# No path of this machine in them, and room for the places that macdeployqt writes.
export RUSTFLAGS="--remap-path-prefix=$root=. --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo -C strip=symbols -C link-arg=-Wl,-headerpad_max_install_names"
export CARGO_TARGET_DIR=$root/target
for program in asya-connect asya-connect-worker; do
  # Each by a call of its own: in one, Cargo would build both with the features that either asks for.
  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    cargo build --release --locked --target "$target" -p "$program" --bin "$program"
  done
  lipo -create "$CARGO_TARGET_DIR"/{aarch64,x86_64}-apple-darwin/release/"$program" -output "$contents/MacOS/$program"
done
if grep -aqF 'misbehaves on purpose; never ship' "$contents/MacOS/asya-connect-worker"; then
  echo "error: this is the worker of the tests" >&2
  exit 1
fi

echo "== the bundle"
sed "s/@VERSION@/$numbers/" "$here/Info.plist" > "$contents/Info.plist"
plutil -lint "$contents/Info.plist"
cp "$here/asya-connect.icns" "$contents/Resources/"
# Qt's own tool: it copies the libraries and the QML modules, and writes into them where they find each other.
"$QT/bin/macdeployqt" "$app" -qmldir="$root/app/qml" -verbose=1 -no-codesign
# It takes more plugins than are used: our controls draw everything, and Rust reaches the network.
for plugins in "$contents/PlugIns"/*; do
  case $(basename "$plugins") in
    platforms | quick) ;;
    generic | iconengines | imageformats | networkinformation | platforminputcontexts | printsupport | \
      qmltooling | sqldrivers | styles | tls)
      rm -r "${plugins:?}" ;;
    *) echo "error: nobody decided about Qt's plugins $plugins" >&2; exit 1 ;;
  esac
done

# And the libraries that only those plugins needed.
loaded_by_others() {
  local file
  while IFS= read -r -d '' file; do
    [[ $file != */"$1".framework/* ]] || continue
    if grep -qF "/$1.framework/" <<< "$(otool -L "$file" 2> /dev/null | tail -n +2)"; then return 0; fi
  done < <(find "$contents/MacOS" "$contents/Frameworks" "$contents/PlugIns" -type f \( -perm -u+x -o -name '*.dylib' \) -print0)
  return 1
}
removed=yes
while [[ $removed == yes ]]; do
  removed=no
  for framework in "$contents"/Frameworks/*.framework; do
    if ! loaded_by_others "$(basename "$framework" .framework)"; then
      echo "nothing loads $(basename "$framework")"
      rm -r "${framework:?}"
      removed=yes
    fi
  done
done

echo "== signatures"
# From the inside out, as what is signed holds the signatures of what is in it
# (https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac).
find "$contents" -type f -name '*.dylib' -print0 | xargs -0 -n 50 codesign --force --sign -
for framework in "$contents"/Frameworks/*.framework; do
  codesign --force --sign - "$framework/Versions/A"
done
codesign --force --options runtime --identifier io.github.dogusp.AsyaConnect.worker --sign - "$contents/MacOS/asya-connect-worker"
codesign --force --options runtime --entitlements "$here/main.entitlements" --sign - "$app"

echo "== what is in it"
"$here/check.sh" "$app"

echo "== the image"
# Dragging one onto the other installs it.
ln -s /Applications "$work/image/Applications"
cp "$here/Open Asya Connect the first time.txt" "$work/image/"
hdiutil create -volname 'Asya Connect' -srcfolder "$work/image" -fs HFS+ -format ULFO "$out/asya-connect-$version-universal.dmg"
(cd "$out" && shasum -a 256 -- *.dmg > SHA256SUMS && cat SHA256SUMS)
