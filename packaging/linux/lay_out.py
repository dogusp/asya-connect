#!/usr/bin/env python3
"""Lays out the folder that the AppImage and the .deb share: the two programs, the parts of Qt the window uses, and the
libraries these need.

    lay_out.py <Qt> <programs> <folder> <system.txt>

It follows what each file says it needs, and stops at a library that no list below names: what is carried is decided here
and not found out by a user who lacks it. What is left to the system is written into <system.txt>.

Runs in the container that builds (Rocky Linux 9, Python 3.9). Tests: packaging/tests/test_lay_out.py.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

LICENCES = Path(__file__).resolve().parents[1] / "licences"

# The worker stands beside the window's program (crates/core/src/locate).
PROGRAMS = ("asya-connect", "asya-connect-worker")
# Where the window's program looks for libraries. Of the old kind, DT_RPATH: that one also counts for the libraries of a
# library, and Rocky's own name no place.
PLACE = "$ORIGIN/../lib"

PLUGINS = (
    "platforms/libqwayland.so",
    "platforms/libqxcb.so",
    # The hidden window of the trials (tests/start.sh).
    "platforms/libqoffscreen.so",
    # Accents, and scripts that are typed through an input method.
    "platforminputcontexts/libcomposeplatforminputcontextplugin.so",
    "platforminputcontexts/libibusplatforminputcontextplugin.so",
    "wayland-shell-integration/libxdg-shell.so",
    # What draws, on Wayland and X11.
    "wayland-graphics-integration-client/libqt-plugin-wayland-egl.so",
    "wayland-graphics-integration-client/libdmabuf-server.so",
    "wayland-graphics-integration-client/libdrm-egl-server.so",
    "wayland-graphics-integration-client/libshm-emulation-server.so",
    "wayland-graphics-integration-client/libvulkan-server.so",
    "xcbglintegrations/libqxcb-egl-integration.so",
    "xcbglintegrations/libqxcb-glx-integration.so",
)
# Left out on purpose: the desktops' themes (our controls draw everything), images (ours are paths), tls and
# networkinformation (Qt never reaches the network here, Rust does), sqldrivers, printing, QML's debugger.

# What app/qml imports, and what those modules import. packaging/tests/test_lay_out.py compares them.
QML = ("QML", "QtQml", "QtQml/Models", "QtQml/WorkerScript", "QtQuick", "QtQuick/Shapes", "QtQuick/Templates",
       "QtQuick/Window")

# Every desktop has them, and its graphics driver uses them too: an older one of ours, loaded first, would break that.
SYSTEM = frozenset((
    "ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libresolv.so.2", "libgcc_s.so.1", "libstdc++.so.6",
    "libEGL.so.1", "libGL.so.1", "libX11.so.6", "libX11-xcb.so.1", "libxcb.so.1", "libxcb-glx.so.0", "libxcb-randr.so.0",
    "libxcb-shm.so.0", "libxcb-sync.so.1", "libxcb-xfixes.so.0", "libwayland-client.so.0", "libdbus-1.so.3",
    "libfontconfig.so.1", "libfreetype.so.6", "libglib-2.0.so.0", "libgthread-2.0.so.0", "libgssapi_krb5.so.2",
    "libbrotlicommon.so.1", "libbrotlidec.so.1", "libz.so.1", "libzstd.so.1",
))
# Not on every computer, and shared with nothing of the system: taken from Rocky Linux.
CARRIED = frozenset((
    "libwayland-cursor.so.0", "libwayland-egl.so.1", "libxcb-cursor.so.0", "libxcb-icccm.so.4", "libxcb-image.so.0",
    "libxcb-keysyms.so.1", "libxcb-render.so.0", "libxcb-render-util.so.0", "libxcb-shape.so.0", "libxcb-util.so.1",
    "libxcb-xkb.so.1",
    # These two share their insides, so they come together.
    "libxkbcommon.so.0", "libxkbcommon-x11.so.0",
))


class Refused(Exception):
    """The folder can't be made like this; the text says why."""


class Needs(NamedTuple):
    libraries: tuple[str, ...]
    rpath: str


def read_needs(text: str) -> Needs:
    """From what `readelf --dynamic --wide` says."""
    def of(tag: str) -> list[str]:
        return re.findall(rf"\({tag}\)[^\[\n]*\[(.*)\]$", text, re.MULTILINE)
    return Needs(tuple(of("NEEDED")), ":".join(of("RPATH")))


def output(*command: str) -> str:
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout


def needs_of(file: Path) -> Needs:
    return read_needs(output("readelf", "--dynamic", "--wide", str(file)))


def of_rocky(name: str) -> Path:
    """Where the container has the library."""
    for line in output("ldconfig", "-p").splitlines():
        found = re.match(r"\s*(\S+) \(libc6,x86-64[^)]*\) => (/\S+)$", line)
        if found and found[1] == name:
            return Path(found[2]).resolve()
    raise Refused(f"{name} is not installed here")


def lay_out(qt: Path, programs: Path, folder: Path, needs: Callable[[Path], Needs] = needs_of,
            rocky: Callable[[str], Path] = of_rocky) -> tuple[dict[str, Path], set[str]]:
    """Fills `folder`. Gives back the libraries taken from Rocky, each with where it was, and those left to the system."""
    waiting: list[Path] = []

    def put(file: Path, place: str, mode: int = 0o644) -> None:
        if not file.is_file():
            raise Refused(f"{file} is not there")
        to = folder / place
        to.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file, to)
        to.chmod(mode)

    def take(file: Path, place: str, mode: int = 0o644) -> None:
        put(file, place, mode)
        waiting.append(folder / place)

    for name in PROGRAMS:
        take(programs / name, f"bin/{name}", 0o755)
    if needs(folder / "bin/asya-connect").rpath != PLACE:
        raise Refused(f"asya-connect does not look for its libraries in {PLACE} alone")
    for name in PLUGINS:
        take(qt / "plugins" / name, f"plugins/{name}")
    for name in QML:
        module = qt / "qml" / name
        if not (module / "qmldir").is_file():
            raise Refused(f"Qt has no QML module {name}")
        words = (module / "qmldir").read_text(encoding="utf-8")
        wanted = re.findall(r"^(?:optional |default )?(?:import|depends) (\S+)", words, re.MULTILINE)
        missing = sorted({one.replace(".", "/") for one in wanted} - set(QML))
        if missing:
            raise Refused(f"the QML module {name} needs {', '.join(missing)}, which QML does not name")
        for file in sorted(module.iterdir()):
            if file.suffix == ".so":
                take(file, f"qml/{name}/{file.name}")
            elif file.is_file() and file.suffix != ".qmltypes":
                put(file, f"qml/{name}/{file.name}")

    carried: dict[str, Path] = {}
    system: set[str] = set()
    unknown: dict[str, str] = {}
    done: set[str] = set()
    while waiting:
        file = waiting.pop()
        for name in needs(file).libraries:
            if name in done:
                continue
            done.add(name)
            if name in SYSTEM:
                system.add(name)
            elif (qt / "lib" / name).is_file():
                take(qt / "lib" / name, f"lib/{name}")
            elif name in CARRIED:
                carried[name] = rocky(name)
                take(carried[name], f"lib/{name}")
            else:
                unknown[name] = file.name
    if unknown:
        raise Refused("on no list of lay_out.py: "
                      + ", ".join(f"{name} (for {file})" for name, file in sorted(unknown.items())))
    worker = [name for name in needs(folder / "bin/asya-connect-worker").libraries if name not in SYSTEM]
    if worker:
        raise Refused(f"the worker needs {', '.join(worker)}: it is to need nothing but the system's C library")
    return carried, system


def write_licences(carried: dict[str, Path], folder: Path) -> None:
    """The package and the licence of each library from Rocky. Where its package has no text, ours is in LICENCES."""
    lines = []
    for library, file in sorted(carried.items()):
        name, version, licence = output(
            "rpm", "--query", "--queryformat", "%{NAME}\n%{VERSION}-%{RELEASE}\n%{LICENSE}\n", "--file", str(file)
        ).splitlines()[:3]
        lines.append(f"{library}: {name} {version} ({licence})\n")
        texts = [Path(line) for line in output("rpm", "--query", "--licensefiles", name).splitlines()
                 if line.startswith("/") and Path(line).is_file()]
        if not texts:
            # Packages that are made from one source: only one of them has the text.
            instead = {"libwayland-cursor": "libwayland-client", "libwayland-egl": "libwayland-client",
                       "libxkbcommon-x11": "libxkbcommon"}.get(name)
            if instead:
                texts = [Path(line) for line in output("rpm", "--query", "--licensefiles", instead).splitlines()
                         if line.startswith("/") and Path(line).is_file()]
        if not texts:
            texts = [LICENCES / f"{name}.txt"]
        if not texts[0].is_file():
            raise Refused(f"the package {name} has no licence text, and packaging/licences neither")
        to = folder / "libraries" / name
        to.mkdir(parents=True, exist_ok=True)
        for text in texts:
            shutil.copyfile(text, to / text.name)
    (folder / "libraries.txt").write_text("".join(lines), encoding="utf-8")


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    qt, programs, folder, system_list = map(Path, sys.argv[1:])
    try:
        carried, system = lay_out(qt, programs, folder)
        write_licences(carried, folder / "licences")
        system_list.write_text("".join(f"{name}\n" for name in sorted(system)), encoding="utf-8")
    except (Refused, OSError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
