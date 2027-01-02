#!/usr/bin/env python3
"""What the .deb depends on, from the libraries its programs are really linked to.

    depends.py <depends.txt> <system.txt of lay_out.py>
"""

from __future__ import annotations

import sys
from pathlib import Path


def depends(table: str, libraries: list[str]) -> str:
    known = {}
    for line in table.splitlines():
        if line.strip() and not line.startswith("#"):
            library, package = line.split(" ", 1)
            known[library] = package.strip()
    unknown = sorted(set(libraries) - set(known))
    if unknown:
        raise ValueError(f"no package is named for {', '.join(unknown)}")
    idle = sorted(set(known) - set(libraries))
    if idle:
        raise ValueError(f"not needed any more: {', '.join(idle)}")
    return ", ".join(sorted(set(known.values())))


if __name__ == "__main__":
    try:
        print(depends(Path(sys.argv[1]).read_text(encoding="utf-8"), Path(sys.argv[2]).read_text(encoding="utf-8").split()))
    except ValueError as error:
        sys.exit(f"error: {error}")
