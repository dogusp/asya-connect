#!/bin/bash
# Looks at a bundle without starting it: both processors, what the programs load, and how they are signed.
#
#   packaging/macos/check.sh <Asya Connect.app>
#
# build.sh runs it on what it made and test.sh on what it installed. macOS has bash 3.2.
set -euo pipefail

app=${1:?usage: $0 <Asya Connect.app>}
contents=$app/Contents
wrong() { echo "error: $*" >&2; exit 1; }

for part in Frameworks/QtCore.framework Frameworks/QtQuick.framework Frameworks/QtQuickShapes.framework \
  Frameworks/QtQuickTemplates2.framework PlugIns/platforms/libqcocoa.dylib Resources/qml/QtQuick/qmldir \
  Resources/qml/QtQuick/Shapes/qmldir Resources/qml/QtQuick/Templates/qmldir Resources/asya-connect.icns \
  Resources/licences/LICENSE Resources/licences/THIRD-PARTY-LICENSES Resources/licences/Qt/texts/LGPL-3.0-only.txt; do
  [[ -e $contents/$part ]] || wrong "$part is not there"
done

for program in asya-connect asya-connect-worker; do
  file=$contents/MacOS/$program
  lipo "$file" -verify_arch arm64 x86_64 || wrong "$program is not for both kinds of Mac"
  # The first line of each part names the file itself.
  loads=$(otool -arch all -L "$file" | grep '^	' | awk '{ print $1 }' | sort -u)
  others=$(grep -vE '^(/usr/lib/|/System/Library/)' <<< "$loads" || true)
  if [[ $program == asya-connect-worker ]]; then
    [[ -z $others ]] || wrong "the worker loads $others"
  else
    others=$(grep -vE '^@(rpath|executable_path/\.\./Frameworks)/Qt' <<< "$others" || true)
    [[ -z $others ]] || wrong "asya-connect loads $others"
    places=$(otool -arch all -l "$file" | awk '$1 == "path" { print $2 }' | sort -u)
    [[ $places == @executable_path/../Frameworks ]] || wrong "asya-connect looks for libraries in $places"
  fi
  oldest=$(otool -arch all -l "$file" | awk '$1 == "minos" { print $2 }' | sort -u)
  [[ $oldest == 14.4 ]] || wrong "$program is for macOS $oldest, not 14.4"
done

codesign --verify --deep --strict --verbose=2 "$app"
# `signed <file> <how many exceptions>`
signed() {
  local says rights
  says=$(codesign --display --verbose=2 "$1" 2>&1)
  grep -q 'flags=.*runtime' <<< "$says" || wrong "$1 is not in the hardened runtime"
  # Without any it says nothing, and that is no error.
  rights=$(codesign --display --entitlements - --xml "$1" 2> /dev/null) || wrong "codesign does not say what $1 may do"
  [[ $(grep -o '<key>' <<< "$rights" | wc -l | tr -d ' ') == "$2" ]] || wrong "$1 has other exceptions: $rights"
}
signed "$app" 1
rights=$(codesign --display --entitlements - --xml "$app" 2> /dev/null)
[[ $rights == *com.apple.security.cs.disable-library-validation* ]] ||
  wrong "asya-connect could not load Qt"
signed "$contents/MacOS/asya-connect-worker" 0
echo "$app is as it should be"
