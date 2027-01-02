#!/usr/bin/env python3
"""The licences of what a package carries, made while it is built.

    licences.py <folder> --target <triple>[,<triple>] [--qt <Qt> --qt-source <qtbase archive>] [--also <text>]...

writes into <folder>, which must not be there:

    LICENSE                    Asya Connect's own
    THIRD-PARTY-LICENSES       every crate that is linked into the programs for these targets, by Cargo.lock, with its
                               texts; Rust's standard library; the fonts
    <text>                     each file given with --also
    Qt/                        with --qt: the lists of Qt's parts, who wrote them and under what, and every text

It stops when a crate has no text: who adds one finds the text at its source and puts it into packaging/licences/crates.
Run it in the repository, with the crates fetched or vendored. Python 3.9 or later; only its standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TEXTS = HERE / "licences"
PROGRAMS = ("asya-connect", "asya-connect-worker", "asya-connect-dialogs")
IS_A_TEXT = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense|patents)", re.IGNORECASE)
IS_A_FOLDER = re.compile(r"licen[cs]es?", re.IGNORECASE)
NO_TEXT = {".rs", ".py", ".sh", ".toml", ".html"}
LIBRARIES = {"lib", "rlib", "dylib", "cdylib", "staticlib"}
# Crates whose archive has no text, by the repository they come from.
WITHOUT = {"https://github.com/KDAB/cxx-qt": "cxx-qt.txt", "https://github.com/madsmtm/objc2": "objc2.txt"}


class Missing(Exception):
    """A licence can't be given; the text says which."""


def linked(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """The crates of others that are linked into our programs: their normal dependencies, and those of these. What only
    builds (build scripts, procedural macros) and what only tests is in no program."""
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    waiting = [key for key, package in packages.items() if package["name"] in PROGRAMS and package["source"] is None]
    if len(waiting) != len(PROGRAMS):
        raise Missing(f"not all of {', '.join(PROGRAMS)} are in the workspace")
    seen = set(waiting)
    while waiting:
        for dependency in nodes[waiting.pop()]["deps"]:
            key = dependency["pkg"]
            kinds = {kind for target in packages[key]["targets"] for kind in target["kind"]}
            if key in seen or not kinds & LIBRARIES or all(kind["kind"] is not None for kind in dependency["dep_kinds"]):
                continue
            seen.add(key)
            waiting.append(key)
    return sorted((packages[key] for key in seen if packages[key]["source"] is not None),
                  key=lambda package: (package["name"], package["version"]))


def texts_of(package: dict[str, Any]) -> list[Path]:
    folder = Path(package["manifest_path"]).parent
    found = {file for file in folder.glob("*") if file.is_file() and IS_A_TEXT.match(file.name)}
    found |= {file for file in folder.glob("*/*") if file.is_file()
              and (IS_A_TEXT.match(file.name) or IS_A_FOLDER.fullmatch(file.parent.name))}
    found = {file for file in found if file.suffix not in NO_TEXT}
    if package.get("license_file"):
        found.add(folder / package["license_file"])
    if not found:
        known = WITHOUT.get((package.get("repository") or "").rstrip("/"))
        if known is None:
            raise Missing(f"{package['name']} {package['version']} ({package.get('license')}) brings no licence text")
        found = {TEXTS / "crates" / known}
    return sorted(found)


def third_party(packages: list[dict[str, Any]]) -> str:
    """One text for all, with each licence text once, however many crates have the same."""
    numbers: dict[str, int] = {}
    lines = ["What others wrote and Asya Connect's programs are made of, each with its licence. The texts follow, by "
             "number.\n\n"]

    def entry(name: str, licence: str, where: str, files: list[Path]) -> None:
        mine = set()
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").strip() + "\n"
            mine.add(numbers.setdefault(text, len(numbers) + 1))
        lines.append(f"{name}\n    {licence}\n    {where}\n    texts: {', '.join(map(str, sorted(mine)))}\n")

    for package in packages:
        entry(f"{package['name']} {package['version']}", package.get("license") or "see its text",
              package.get("repository") or f"https://crates.io/crates/{package['name']}", texts_of(package))
    entry("The Rust standard library", "MIT OR Apache-2.0", "https://github.com/rust-lang/rust", [TEXTS / "rust-std.txt"])
    fonts = ROOT / "app/resources/fonts"
    entry("The fonts Ubuntu Sans and Ubuntu Sans Mono", "see their text", "https://design.ubuntu.com/font",
          [fonts / name for name in ("LICENCE.txt", "COPYRIGHT.txt", "TRADEMARKS.txt")])
    for text, number in numbers.items():
        lines.append(f"\n{'=' * 100}\nText {number}\n{'=' * 100}\n\n{text}")
    return "".join(lines)


def qt_parts(qt: Path, source: Path, folder: Path) -> None:
    """What Qt says its libraries are made of, and the texts of the licences it names there."""
    (folder / "texts").mkdir(parents=True)
    lists = [file for file in sorted((qt / "sbom").glob("*.spdx")) if not file.name.endswith(".source.spdx")]
    if not lists:
        raise Missing(f"{qt} has no lists of its parts (sbom)")
    with tarfile.open(source) as archive:
        for member in archive:
            found = re.fullmatch(r"[^/]+/LICENSES/([A-Za-z0-9.+-]+\.txt)", member.name)
            text = archive.extractfile(member) if found and member.isfile() else None
            if found and text is not None:
                (folder / "texts" / found[1]).write_bytes(text.read())
    # The one that Qt names without giving its text.
    shutil.copyfile(TEXTS / "HPND-sell-variant.txt", folder / "texts/HPND-sell-variant.txt")
    named: set[str] = set()
    for file in lists:
        shutil.copyfile(file, folder / file.name)
        for licence in re.findall(r"^PackageLicenseConcluded: (.*)$", file.read_text(encoding="utf-8"), re.MULTILINE):
            named |= set(re.findall(r"[A-Za-z0-9.+-]+", licence))
    named -= {"AND", "OR", "WITH", "NOASSERTION", "NONE"}
    without = sorted(name for name in named if not (folder / "texts" / f"{name}.txt").is_file())
    if without:
        raise Missing(f"no text for what Qt's lists name: {', '.join(without)}")


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("folder", type=Path)
    parser.add_argument("--target", required=True)
    parser.add_argument("--qt", type=Path)
    parser.add_argument("--qt-source", type=Path)
    parser.add_argument("--also", type=Path, action="append", default=[])
    given = parser.parse_args()
    if (given.qt is None) != (given.qt_source is None):
        parser.error("--qt and --qt-source come together")
    try:
        given.folder.mkdir(parents=True)
        shutil.copyfile(ROOT / "LICENSE", given.folder / "LICENSE")
        command = ["cargo", "metadata", "--format-version", "1", "--locked"]
        for target in given.target.split(","):
            command += ["--filter-platform", target]
        metadata = json.loads(subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout)
        # Bytes: as text, Windows would give it other line ends.
        (given.folder / "THIRD-PARTY-LICENSES").write_bytes(third_party(linked(metadata)).encode())
        for text in given.also:
            shutil.copyfile(text, given.folder / text.name)
        if given.qt:
            qt_parts(given.qt, given.qt_source, given.folder / "Qt")
    except (Missing, OSError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
