#!/usr/bin/env python3
"""Makes the icons of Windows and macOS from data/icons/io.github.dogusp.AsyaConnect.svg, with ImageMagick 7 (`magick`).

    packaging/icons/convert.py          writes windows/asya-connect.ico and macos/asya-connect.icns
    packaging/icons/convert.py --check  they were made from the picture as it is now (needs nothing but Python)

Both are in the repository, so that no build machine needs ImageMagick. Run it after a change of the picture.
"""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PICTURE = HERE.parents[1] / "data/icons/io.github.dogusp.AsyaConnect.svg"
MADE_FROM = HERE / "made-from.txt"
ICO = HERE.parent / "windows/asya-connect.ico"
ICNS = HERE.parent / "macos/asya-connect.icns"
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 256)
# Apple's names for PNG pictures of these sizes; those of 32, 64, 256 and 512 also as the double of a smaller one.
ICNS_KINDS = ((b"icp4", 16), (b"icp5", 32), (b"ic11", 32), (b"ic12", 64), (b"ic07", 128), (b"ic08", 256), (b"ic13", 256),
              (b"ic09", 512), (b"ic14", 512), (b"ic10", 1024))


def icns(pictures: dict[int, bytes]) -> bytes:
    parts = b"".join(kind + struct.pack(">I", 8 + len(pictures[size])) + pictures[size] for kind, size in ICNS_KINDS)
    return b"icns" + struct.pack(">I", 8 + len(parts)) + parts


def bitmap(size: int, pixels: bytes) -> bytes:
    """A picture as an .ico has it: a header that counts the rows twice, the rows from the bottom up, and an empty mask."""
    row = size * 4
    rows = [pixels[at:at + row] for at in range(0, len(pixels), row)]
    mask = bytes((size + 31) // 32 * 4 * size)
    return struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, len(pixels) + len(mask), 0, 0, 0, 0) \
        + b"".join(reversed(rows)) + mask


def ico(pictures: dict[int, bytes], pixels: dict[int, bytes]) -> bytes:
    """Bitmaps, and a PNG for the largest, as Windows' own programs have them."""
    parts = [pictures[size] if size == 256 else bitmap(size, pixels[size]) for size in ICO_SIZES]
    at = 6 + 16 * len(parts)
    heads = struct.pack("<HHH", 0, 1, len(parts))
    for size, part in zip(ICO_SIZES, parts):
        heads += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(part), at)
        at += len(part)
    return heads + b"".join(parts)


def made_from() -> str:
    lines = [f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}" for file in (PICTURE, ICO, ICNS)]
    return "\n".join(lines) + "\n"


def main() -> int:
    if sys.argv[1:] == ["--check"]:
        if MADE_FROM.read_text(encoding="utf-8") != made_from():
            print("error: the picture or an icon changed: run packaging/icons/convert.py", file=sys.stderr)
            return 1
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    pictures: dict[int, bytes] = {}
    pixels: dict[int, bytes] = {}
    with tempfile.TemporaryDirectory() as folder:
        for size in sorted({*ICO_SIZES, *(size for _, size in ICNS_KINDS)}):
            file = Path(folder) / f"{size}.png"
            subprocess.run(["magick", "-background", "none", "-density", str(96 * 1024 // 128), str(PICTURE), "-resize",
                            f"{size}x{size}", "-strip", "-define", "png:exclude-chunks=date,time",
                            f"PNG32:{file}"], check=True)
            pictures[size] = file.read_bytes()
            pixels[size] = subprocess.run(["magick", str(file), "-depth", "8", "BGRA:-"], check=True,
                                          stdout=subprocess.PIPE).stdout
    ICO.write_bytes(ico(pictures, pixels))
    ICNS.write_bytes(icns(pictures))
    MADE_FROM.write_text(made_from(), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
