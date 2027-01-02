#!/usr/bin/env python3
"""The version of Asya Connect's packages, and the sources they are built from.

The version is written in one place, `[workspace.package] version` in Cargo.toml. Everything else is made from it here, or
compared with it by `check`: Cargo.lock, CHANGELOG.md, the releases in the AppStream file, the tag of a release.

    package.py version [semver|native|numbers]   1.0.0-dev, 1.0.0~dev (.rpm and .deb), 1.0.0 (Windows, macOS)
    package.py check [--tag vX.Y.Z]              all of them agree; with --tag, as a release asks
    package.py notes X.Y.Z                       the text of its page: its section of CHANGELOG.md, then release-notes.md
    package.py sources <folder> [--commit REV]   the two source archives and what the package jobs read

`sources` needs git, cargo, tar and xz. Only committed files go in, and every time stamp is the commit's.
Python 3.11 or later; only its standard library.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_ID = "io.github.dogusp.AsyaConnect"
VERSION = re.compile(r"(\d+\.\d+\.\d+)(?:-([0-9A-Za-z.]+))?")
HEADING = re.compile(r"^## \[([^\]]+)\](?: - (\d{4}-\d{2}-\d{2}))?$")


class Wrong(Exception):
    """Something does not agree, or cannot be made; the text says what."""


def split(version: str) -> tuple[str, str | None]:
    found = VERSION.fullmatch(version)
    if not found:
        raise Wrong(f"not a version as this project writes them (X.Y.Z or X.Y.Z-word): {version!r}")
    return found[1], found[2]


def form(version: str, kind: str) -> str:
    numbers, word = split(version)
    if kind == "numbers":
        return numbers
    # `~` sorts before the release itself, as `-` does in Semantic Versioning.
    return f"{numbers}~{word}" if kind == "native" and word else version


def version_of(root: Path) -> str:
    version = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    split(version)
    return version


def sections(changelog: str) -> list[tuple[str, str | None, str]]:
    """(version, date, text) of each section, as they stand in the file."""
    found: list[tuple[str, str | None, list[str]]] = []
    for line in changelog.splitlines():
        if line.startswith("## "):
            heading = HEADING.fullmatch(line)
            if not heading:
                raise Wrong(f"CHANGELOG.md: not a heading of Keep a Changelog: {line}")
            found.append((heading[1], heading[2], []))
        elif found and not re.match(r"\[[^\]]+\]: \S+$", line):
            found[-1][2].append(line)
    return [(name, date, "\n".join(lines).strip()) for name, date, lines in found]


def appstream_releases(text: str) -> list[tuple[str, str]]:
    return re.findall(r'<release version="([^"]+)" date="([^"]+)"', re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL))


def notes(root: Path, version: str) -> str:
    for name, _, text in sections((root / "CHANGELOG.md").read_text(encoding="utf-8")):
        if name == version:
            if not text:
                raise Wrong(f"CHANGELOG.md says nothing about {version}")
            return text
    raise Wrong(f"CHANGELOG.md has no section {version}")


def page(root: Path, version: str) -> str:
    """What the page of a release says: what is new, how to start it, how to check it."""
    always = (root / "packaging/release-notes.md").read_text(encoding="utf-8")
    return f"{notes(root, version)}\n\n{always.replace('@VERSION@', version).strip()}"


def check(root: Path, tag: str | None = None) -> str:
    version = version_of(root)
    lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
    others = sorted(package["name"] for package in lock["package"]
                    if "source" not in package and package["version"] != version)
    if others:
        raise Wrong(f"Cargo.lock has another version than {version} for {', '.join(others)}")
    known = sections((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    if not known or known[0][0] != "Unreleased":
        raise Wrong("CHANGELOG.md does not begin with [Unreleased]")
    released = [(name, date) for name, date, _ in known[1:]]
    if any(date is None for _, date in released):
        raise Wrong("CHANGELOG.md has a version without its date")
    shown = appstream_releases((root / f"data/{APP_ID}.metainfo.xml").read_text(encoding="utf-8"))
    if shown != released:
        raise Wrong(f"the releases in the AppStream file {shown} are not those of CHANGELOG.md {released}")
    if tag is not None:
        if split(version)[1] is not None:
            raise Wrong(f"{version} is not a version to release")
        if tag != f"v{version}":
            raise Wrong(f"the tag is {tag}, and Cargo.toml says {version}")
        if not released or released[0][0] != version:
            raise Wrong(f"the newest version in CHANGELOG.md is not {version}")
        notes(root, version)
    return version


def sources(root: Path, folder: Path, commit: str) -> None:
    def run(*command: str, where: Path = root) -> str:
        return subprocess.run(command, cwd=where, check=True, stdout=subprocess.PIPE, text=True).stdout

    folder = folder.resolve()
    folder.mkdir(parents=True)
    time = run("git", "show", "--no-patch", "--format=%ct", commit).strip()
    with tempfile.TemporaryDirectory(dir=folder) as made:
        work = Path(made)
        archive = work / "tree.tar"
        run("git", "archive", "--format=tar", f"--output={archive}", commit)
        tree = work / "tree"
        tree.mkdir()
        run("tar", "-xf", str(archive), where=tree)
        version = check(tree)
        # Measurements of the design: neither built nor packaged.
        shutil.rmtree(tree / "research", ignore_errors=True)
        config = run("cargo", "vendor", "--locked", "--versioned-dirs", "vendor", where=tree)
        vendor = work / f"asya-connect-{version}-vendor"
        vendor.mkdir()
        shutil.move(tree / "vendor", vendor / "vendor")
        (vendor / "cargo-vendor.toml").write_text(config, encoding="utf-8")
        tree = tree.rename(work / f"asya-connect-{version}")
        for what in (tree, vendor):
            run("tar", "--create", "--xz", "--sort=name", f"--mtime=@{time}", "--owner=0", "--group=0",
                "--numeric-owner", "--mode=go=rX,u+rw,a-s", "--format=gnu",
                f"--file={folder / what.name}.tar.xz", what.name, where=work)
    (folder / "VERSION").write_text(f"{version}\n", encoding="utf-8")
    (folder / "NATIVE_VERSION").write_text(f"{form(version, 'native')}\n", encoding="utf-8")
    (folder / "SOURCE_DATE_EPOCH").write_text(f"{time}\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("version")
    one.add_argument("kind", nargs="?", default="semver", choices=["semver", "native", "numbers"])
    one = commands.add_parser("check")
    one.add_argument("--tag")
    one = commands.add_parser("notes")
    one.add_argument("version")
    one = commands.add_parser("sources")
    one.add_argument("folder", type=Path)
    one.add_argument("--commit", default="HEAD")
    given = parser.parse_args()
    try:
        if given.command == "version":
            print(form(version_of(ROOT), given.kind))
        elif given.command == "check":
            print(f"{check(ROOT, given.tag)}: everything agrees")
        elif given.command == "notes":
            print(page(ROOT, given.version))
        else:
            sources(ROOT, given.folder, given.commit)
    except (Wrong, OSError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
