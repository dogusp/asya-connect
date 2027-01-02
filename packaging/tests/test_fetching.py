"""Rust is laid out from its archives, and the archives of a release are kept. Nothing is fetched here: every address leads nowhere,
and what is used was kept before."""

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import PACKAGING  # noqa: E402


def archive(name: str, component: str, files: dict[str, str]) -> bytes:
    """As Rust's own: one folder, the list of its components, and a folder for each."""
    made = io.BytesIO()
    with tarfile.open(fileobj=made, mode="w:xz") as tar:
        for path, content in {"components": f"{component}\n", "install.sh": "exit 1\n", f"{component}/manifest.in": "file:x\n",
                              **{f"{component}/{path}": content for path, content in files.items()}}.items():
            entry = tarfile.TarInfo(f"{name}/{path}")
            entry.size = len(content)
            entry.mode = 0o755
            tar.addfile(entry, io.BytesIO(content.encode()))
    return made.getvalue()


@unittest.skipUnless(sys.platform == "linux", "the names of Linux's archives are used")
class Fetching(unittest.TestCase):
    def setUp(self) -> None:
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.root = Path(made.name)
        self.scripts = self.root / "packaging"
        self.kept = self.root / "kept"
        self.kept.mkdir()
        for folder in ("linux", "windows", "macos", "qt"):
            (self.scripts / folder).mkdir(parents=True)
        for script in ("fetch.sh", "rust.sh", "keep.sh"):
            shutil.copy(PACKAGING / script, self.scripts / script)
        program = "#!/bin/sh\necho made up\n"
        self.tools = [
            self.keep(archive("rustc-1", "rustc", {"bin/rustc": program, "lib/a.so": "a"}), "rustc.tar.xz"),
            self.keep(archive("cargo-1", "cargo", {"bin/cargo": program}), "cargo.tar.xz"),
            self.keep(archive("rust-std-1", "rust-std-x", {"lib/rustlib/x/lib/std.rlib": "std"}), "rust-std.tar.xz"),
        ]
        self.write("linux/tools.txt", [*self.tools, self.keep(b"another tool", "tool")])

    def keep(self, content: bytes, name: str) -> str:
        checksum = hashlib.sha256(content).hexdigest()
        (self.kept / checksum).write_bytes(content)
        return f"{checksum} https://address.invalid/{name} {name}"

    def write(self, name: str, lines: list[str]) -> None:
        (self.scripts / name).write_text("\n".join(["# <SHA-256> <address> <name>", *lines, ""]))

    def run_it(self, script: str, folder: Path) -> subprocess.CompletedProcess[str]:
        given = {key: value for key, value in os.environ.items() if not key.startswith("GITHUB_")}
        return subprocess.run(["bash", self.scripts / script, folder], capture_output=True, text=True, check=False,
                              env={**given, "ASYA_CONNECT_KEPT": str(self.kept)})

    def test_the_parts_of_rust_come_into_one_folder(self) -> None:
        rust = self.root / "rust"
        done = self.run_it("rust.sh", rust)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual({str(file.relative_to(rust)) for file in rust.rglob("*") if file.is_file()},
                         {"bin/rustc", "bin/cargo", "lib/a.so", "lib/rustlib/x/lib/std.rlib"})
        self.assertIn(f'export PATH="{rust}/bin:$PATH"', done.stdout)
        again = self.run_it("rust.sh", rust)
        self.assertEqual(again.returncode, 1)
        self.assertIn("exists already", again.stderr)

    def test_every_list_is_kept_by_its_checksums(self) -> None:
        self.write("windows/tools.txt", [self.keep(b"for windows", "a.exe")])
        self.write("macos/tools.txt", [self.tools[0]])
        self.write("linux/appimage-sources.txt", [self.keep(b"a source", "s.tgz")])
        self.write("qt/sources.txt", [self.keep(b"qt's source", "q.tar.xz")])
        qt = self.keep(b"qt's programs", "q.7z").split()[0]
        self.write("qt/programs.txt", [f"linux {qt} online/q.7z"])
        before = {file.name for file in self.kept.iterdir()}
        done = self.run_it("keep.sh", self.kept)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual({file.name for file in self.kept.iterdir()}, before)
        self.assertIn(f"{len(before)} archives are in", done.stdout)
        # What was changed since is found.
        (self.kept / qt).write_bytes(b"changed")
        self.assertEqual(self.run_it("keep.sh", self.kept).returncode, 1)


if __name__ == "__main__":
    unittest.main()
