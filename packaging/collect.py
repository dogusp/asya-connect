#!/usr/bin/env python3
"""Collects the files of a release, and writes one list of their checksums.

    collect.py <packages> <sources> <release>

<packages> has the folders of the jobs that built, each with the SHA256SUMS its job wrote; every file is compared with that
list after its way here. <sources> has archives alone. <release> must not be there; it receives every package, every source
and SHA256SUMS. A package that is missing is an error: a release has all of them.

GitHub writes a dot for a `~` in the name of a file: the list names what people download.
Python 3.9 or later; only its standard library.
"""

from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

PACKAGES = ("*.flatpak", "*.AppImage", "*.AppImage.zsync", "*.rpm", "*.deb", "*-setup.exe", "*.dmg")
SOURCES = (".tar.xz", ".tar.gz", ".tgz")


class Wrong(Exception):
    """This can't be released; the text says why."""


def checksum(file: Path) -> str:
    digest = hashlib.sha256()
    with file.open("rb") as content:
        while part := content.read(1 << 20):
            digest.update(part)
    return digest.hexdigest()


def listed(folder: Path) -> dict[str, str]:
    lines = (line.split(None, 1) for line in (folder / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if line)
    return {name.strip().lstrip("*"): wanted for wanted, name in lines}


def collect(packages: Path, sources: Path, release: Path) -> list[str]:
    release.mkdir(parents=True)
    names: list[str] = []

    def take(file: Path) -> None:
        name = file.name.replace("~", ".")
        if (release / name).exists():
            raise Wrong(f"two files are called {name}")
        shutil.copyfile(file, release / name)
        names.append(name)

    for pattern in PACKAGES:
        found = sorted(packages.rglob(pattern))
        if len(found) != 1:
            raise Wrong(f"there are {len(found)} of {pattern}, not 1")
        file = found[0]
        wanted = listed(file.parent).get(file.name)
        if wanted is None:
            raise Wrong(f"no job wrote a checksum of {file.name}")
        if checksum(file) != wanted:
            raise Wrong(f"{file.name} is not what its job built")
        take(file)
    archives = sorted(file for file in sources.iterdir() if file.name.endswith(SOURCES))
    for start in ("asya-connect-", "qtbase-", "qtdeclarative-", "icu4c-", "appimage-fuse-"):
        if not any(file.name.startswith(start) for file in archives):
            raise Wrong(f"there is no source {start}*")
    for file in archives:
        take(file)
    names.sort()
    (release / "SHA256SUMS").write_bytes("".join(f"{checksum(release / name)}  {name}\n" for name in names).encode())
    return names


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print("\n".join(collect(*map(Path, sys.argv[1:]))))
    except (Wrong, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
