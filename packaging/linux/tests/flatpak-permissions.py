#!/usr/bin/env python3
"""The permissions of the built Flatpak are these and no others. Reads what `flatpak info --show-permissions` says."""

from __future__ import annotations

import configparser
import sys

# flatpak/io.github.dogusp.AsyaConnect.yml has the reason of each.
WANTED = {
    ("Context", "shared"): {"network", "ipc"},
    ("Context", "sockets"): {"wayland", "fallback-x11", "ssh-auth"},
    ("Context", "devices"): {"dri"},
    ("Context", "filesystems"): {"~/.ssh:ro"},
    ("Session Bus Policy", "org.freedesktop.secrets"): {"talk"},
    ("Session Bus Policy", "org.freedesktop.ScreenSaver"): {"talk"},
    ("System Bus Policy", "org.freedesktop.login1"): {"talk"},
}


def given(text: str) -> dict[tuple[str, str], set[str]]:
    parser = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read_string(text)
    found = {}
    for section in parser.sections():
        # Variables of the runtime.
        if section == "Environment":
            continue
        for key, value in parser[section].items():
            # `!` and `none` take a permission away.
            values = {item for item in value.split(";") if item and not item.startswith("!")} - {"none"}
            if values:
                found[section, key] = values
    return found


def differences(text: str) -> list[str]:
    found = given(text)
    return [f"[{section}] {key}: {sorted(found.get((section, key), set()))}, not {sorted(WANTED.get((section, key), set()))}"
            for section, key in sorted(set(found) | set(WANTED))
            if found.get((section, key), set()) != WANTED.get((section, key), set())]


if __name__ == "__main__":
    wrong = differences(sys.stdin.read())
    for line in wrong:
        print(f"error: {line}", file=sys.stderr)
    sys.exit(1 if wrong else 0)
