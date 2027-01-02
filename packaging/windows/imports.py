#!/usr/bin/env python3
"""The libraries that the programs for Windows load at their start, read from the files themselves.

    imports.py <the folder that is installed>

The worker loads nothing of windows, drawing and the shell, and no C runtime but the one inside it (docs/PORT.md 3.1, 3.2):
where it is locked in, it can read nothing of this folder. Everything else finds Qt and Microsoft's C++ runtime in the folder,
so that nothing has to be installed first. Python 3.9 or later; only its standard library.
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

WORKER = "asya-connect-worker.exe"
NOT_FOR_THE_WORKER = re.compile(
    r"(user32|win32u|gdi32|gdi32full|shell32|ole32|comctl32|uxtheme|ucrtbase|vcruntime\d+.*|msvcp\d+.*|msvcrt|qt6.*"
    r"|api-ms-win-crt-.*|ext-ms-.*)\.dll")
BROUGHT = re.compile(r"(qt6.*|vcruntime\d+.*|msvcp\d+.*|concrt\d+|icu.*\d+)\.dll")


def imports(pe: bytes) -> set[str]:
    """The names in the lists of imports and of those that are loaded at their first use, in small letters."""
    def number(form: str, at: int) -> int:
        return struct.unpack_from(f"<{form}", pe, at)[0]

    header = number("I", 0x3C)
    if pe[:2] != b"MZ" or pe[header:header + 4] != b"PE\0\0" or number("H", header + 24) != 0x20B:
        raise ValueError("not a 64-bit program for Windows")
    first = header + 24 + number("H", header + 20)
    sections = [struct.unpack_from("<4I", pe, first + index * 40 + 8) for index in range(number("H", header + 6))]

    def place(address: int) -> int:
        for size, start, raw_size, raw in sections:
            if start <= address < start + max(size, raw_size):
                return raw + address - start
        raise ValueError("an address outside of every section")

    found = set()
    # (directory, length of an entry, where its name is)
    for directory, length, name in ((1, 20, 12), (13, 32, 4)):
        address = number("I", header + 24 + 112 + directory * 8)
        at = place(address) if address else None
        while at is not None and number("I", at + name):
            start = place(number("I", at + name))
            found.add(pe[start:pe.index(b"\0", start)].decode("ascii").lower())
            at += length
    return found


def wrong(folder: Path) -> list[str]:
    files = [file for file in sorted(folder.rglob("*")) if file.suffix.lower() in (".exe", ".dll")]
    there = {file.name.lower() for file in files if file.parent == folder}
    if WORKER not in there:
        return [f"there is no {WORKER}"]
    found = []
    for file in files:
        for name in sorted(imports(file.read_bytes())):
            if file.name == WORKER and NOT_FOR_THE_WORKER.fullmatch(name):
                found.append(f"{WORKER} loads {name}")
            elif BROUGHT.fullmatch(name) and name not in there:
                found.append(f"{file.relative_to(folder)} loads {name}, which is not in the folder")
    return found


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    problems = wrong(Path(sys.argv[1]))
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    sys.exit(1 if problems else 0)
