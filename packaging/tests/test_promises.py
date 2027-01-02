"""What the packages promise about rights and links is the same in every file that says it."""

import hashlib
import os
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import PACKAGING, ROOT, load  # noqa: E402

permissions = load("linux/tests/flatpak-permissions.py")
imports = load("windows/imports.py")
MANIFEST = (PACKAGING / "flatpak/io.github.dogusp.AsyaConnect.yml").read_text(encoding="utf-8")
SCHEMES = ["ssh", "rdp", "vnc"]


class Flatpak(unittest.TestCase):
    def test_the_manifest_gives_what_the_trial_wants(self) -> None:
        given: dict[tuple[str, str], set[str]] = {}
        for name, value in re.findall(r"^  - --([a-z-]+)=(\S+)$", MANIFEST, re.MULTILINE):
            key = {"share": ("Context", "shared"), "socket": ("Context", "sockets"), "device": ("Context", "devices"),
                   "filesystem": ("Context", "filesystems"), "talk-name": ("Session Bus Policy", value),
                   "system-talk-name": ("System Bus Policy", value)}.get(name)
            if key is None:
                self.assertTrue(name.startswith("no"), f"--{name} gives something the trial does not know")
                continue
            given.setdefault(key, set()).add("talk" if "talk" in name else value)
        self.assertEqual(given, permissions.WANTED)

    def test_more_or_less_is_told(self) -> None:
        exact = {}
        for (section, key), values in permissions.WANTED.items():
            exact.setdefault(section, []).append(f"{key}={';'.join(sorted(values))};")
        text = "\n".join(f"[{section}]\n" + "\n".join(lines) for section, lines in exact.items())
        self.assertEqual(permissions.differences(text + "\n[Environment]\nA=b\n"), [])
        self.assertEqual(permissions.differences(text.replace("~/.ssh:ro", "~/.ssh:ro;!xdg-config/kdeglobals")), [])
        self.assertEqual(len(permissions.differences(text.replace("~/.ssh:ro", "home"))), 1)
        self.assertEqual(len(permissions.differences(text.replace("devices=dri", "devices=all"))), 1)


class Links(unittest.TestCase):
    def test_all_three_systems_offer_the_same_links(self) -> None:
        desktop = (ROOT / "data/io.github.dogusp.AsyaConnect.desktop").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"x-scheme-handler/(\w+);", desktop), SCHEMES)
        with (PACKAGING / "macos/Info.plist").open("rb") as file:
            bundle = plistlib.load(file)
        self.assertEqual([scheme for kind in bundle["CFBundleURLTypes"] for scheme in kind["CFBundleURLSchemes"]], SCHEMES)
        installer = (PACKAGING / "windows/asya-connect.iss").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'URLAssociations"; ValueType: string; ValueName: "(\w+)"', installer), SCHEMES)
        for scheme in SCHEMES:
            self.assertIn(f'AsyaConnect.{scheme}\\shell\\open\\command"; ValueType: string; '
                          'ValueData: """{app}\\{#Program}.exe"" -- ""%1"""', installer)
            self.assertNotIn(f'Classes\\{scheme}"', installer, "a scheme's own key belongs to whoever has it")

    def test_only_the_window_s_program_has_an_exception_on_a_mac(self) -> None:
        with (PACKAGING / "macos/main.entitlements").open("rb") as file:
            self.assertEqual(plistlib.load(file), {"com.apple.security.cs.disable-library-validation": True})

    def test_the_uninstaller_takes_back_what_the_program_asked_of_windows(self) -> None:
        installer = (PACKAGING / "windows/asya-connect.iss").read_text(encoding="utf-8")
        asked = re.search(r"const PROGRAMS: \[&str; \d\] = \[(.*?)\];",
                          (ROOT / "app/src/process/windows.rs").read_text(encoding="utf-8"), re.DOTALL)
        assert asked is not None
        self.assertEqual(re.findall(r"WerRemoveExcludedApplication\('([^']+)'", installer), re.findall(r'"([^"]+)"', asked[1]))
        made = (ROOT / "crates/sandbox/src/windows/made.rs").read_text(encoding="utf-8")
        self.assertIn('"io.github.dogusp.AsyaConnect.worker"', made)


def program(*names: str) -> bytes:
    """As little of a 64-bit program for Windows as says which libraries it loads."""
    header = 64
    start = header + 24 + 240
    table = 0x1000
    texts = table + 20 * (len(names) + 1)
    entries, words = b"", b""
    for name in names:
        entries += struct.pack("<5I", 1, 0, 0, texts + len(words), 1)
        words += name.encode() + b"\0"
    content = entries + bytes(20) + words
    options = bytearray(240)
    struct.pack_into("<H", options, 0, 0x20B)
    struct.pack_into("<2I", options, 112 + 8, table, len(content))
    section = struct.pack("<8s4I16x", b".rdata", len(content), table, len(content), start + 40)
    return (b"MZ" + bytes(58) + struct.pack("<I", header) + b"PE\0\0" + struct.pack("<2H12x2H", 0x8664, 1, 240, 0)
            + bytes(options) + section + content)


class Imports(unittest.TestCase):
    def wrong(self, **files: bytes) -> list[str]:
        with tempfile.TemporaryDirectory() as made:
            for name, content in files.items():
                (Path(made) / name.replace("__", "-").replace("_dot_", ".")).write_bytes(content)
            return imports.wrong(Path(made))

    def test_the_names_are_read(self) -> None:
        self.assertEqual(imports.imports(program("KERNEL32.dll", "Qt6Core.dll")), {"kernel32.dll", "qt6core.dll"})
        self.assertEqual(imports.imports(program()), set())
        with self.assertRaises(ValueError):
            imports.imports(b"MZ" + bytes(100))

    def test_the_worker_loads_no_windows_and_no_c_runtime(self) -> None:
        for name in ("USER32.dll", "gdi32.dll", "VCRUNTIME140.dll", "api-ms-win-crt-heap-l1-1-0.dll"):
            with self.subTest(name):
                self.assertEqual(self.wrong(asya__connect__worker_dot_exe=program("kernel32.dll", name)),
                                 [f"asya-connect-worker.exe loads {name.lower()}"])

    def test_what_comes_with_the_program_is_there(self) -> None:
        worker = program("kernel32.dll", "bcryptprimitives.dll")
        window = program("Qt6Core.dll", "user32.dll")
        self.assertEqual(self.wrong(asya__connect__worker_dot_exe=worker, a_dot_exe=window, Qt6Core_dot_dll=program()), [])
        self.assertEqual(self.wrong(asya__connect__worker_dot_exe=worker, a_dot_exe=window),
                         ["a.exe loads qt6core.dll, which is not in the folder"])
        self.assertEqual(self.wrong(a_dot_exe=window), ["there is no asya-connect-worker.exe"])


TOOLS = ("linux/tools.txt", "windows/tools.txt", "macos/tools.txt")


def lines_of(name: str) -> list[str]:
    return [line for line in (PACKAGING / name).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


class Downloads(unittest.TestCase):
    def test_everything_fetched_has_a_checksum_and_https(self) -> None:
        for name in ("qt/sources.txt", *TOOLS, "linux/appimage-sources.txt"):
            self.assertTrue(lines_of(name), name)
            for line in lines_of(name):
                with self.subTest(line):
                    self.assertRegex(line, r"^[0-9a-f]{64} https://\S+( \S+)?$")

    def test_every_system_builds_with_the_rust_of_this_repository(self) -> None:
        version = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+$", "a name such as stable is another compiler every six weeks")
        oldest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["rust-version"]
        self.assertGreaterEqual([int(part) for part in version.split(".")], [int(part) for part in oldest.split(".")])
        for name, hosts, libraries in (
            (TOOLS[0], "x86_64-unknown-linux-gnu", ["x86_64-unknown-linux-gnu"]),
            (TOOLS[1], "x86_64-pc-windows-msvc", ["x86_64-pc-windows-msvc"]),
            (TOOLS[2], "aarch64-apple-darwin", ["aarch64-apple-darwin", "x86_64-apple-darwin"]),
        ):
            with self.subTest(name):
                found = [re.search(r"static\.rust-lang\.org/dist/[\d-]+/(\S+)\.tar\.xz (\S+)$", line) for line in lines_of(name)]
                archives = {archive[1]: archive[2] for archive in found if archive}
                self.assertEqual(sorted(archives), sorted([f"rustc-{version}-{hosts}", f"cargo-{version}-{hosts}",
                                                           *(f"rust-std-{version}-{library}" for library in libraries)]))
                for kept in archives.values():
                    # What rust.sh looks for.
                    self.assertRegex(kept, r"^(rustc|cargo|rust-std(-[a-z0-9_]+)?)\.tar\.xz$")

    def test_the_flatpak_is_built_with_runtimes_by_their_commits(self) -> None:
        pinned = {}
        for line in lines_of("flatpak/runtimes.txt"):
            found = re.fullmatch(r"([0-9a-f]{64}) ([\w.-]+)/x86_64/([\d.]+)", line)
            assert found is not None, line
            pinned[found[2]] = found[3]
        branch = re.search(r"^runtime-version: '(.+)'$", MANIFEST, re.MULTILINE)
        assert branch is not None
        extensions = re.findall(r"^  - (org\.freedesktop\.Sdk\.Extension\.\S+)$", MANIFEST, re.MULTILINE)
        self.assertTrue(extensions)
        self.assertEqual(set(pinned), {"org.kde.Platform", "org.kde.Sdk", *extensions})
        self.assertEqual({pinned["org.kde.Platform"], pinned["org.kde.Sdk"]}, {branch[1]})

    def fetch(self, content: bytes, kept: bytes) -> tuple[int, str, bytes | None]:
        """fetch.sh with one archive that was kept, under the checksum of `content`. Its address leads nowhere."""
        wanted = hashlib.sha256(content).hexdigest()
        with tempfile.TemporaryDirectory() as made:
            root = Path(made)
            (root / "kept").mkdir()
            (root / "kept" / wanted).write_bytes(kept)
            (root / "list").write_text(f"# a list\n{wanted} https://address.invalid/a.tar a.tar\n")
            done = subprocess.run(["bash", PACKAGING / "fetch.sh", root / "list", root / "got"], capture_output=True, text=True,
                                  env={**os.environ, "ASYA_CONNECT_KEPT": str(root / "kept")}, check=False)
            got = root / "got/a.tar"
            return done.returncode, done.stderr, got.read_bytes() if got.exists() else None

    def test_what_was_kept_is_used_and_looked_at_again(self) -> None:
        self.assertEqual(self.fetch(b"as it was", b"as it was"), (0, "", b"as it was"))
        status, says, got = self.fetch(b"as it was", b"changed")
        self.assertEqual((status, got), (1, None))
        self.assertIn("has the checksum", says)


class Advice(unittest.TestCase):
    def test_nobody_is_told_to_let_an_appimage_unpack_itself_into_tmp(self) -> None:
        # Its start program takes a folder there that somebody else may have made (packaging/README.md, "An AppImage without FUSE").
        option = "extract-and-" + "run"
        for folder in ("packaging", ".github", "data", "app", "docs", ".claude/skills"):
            for file in (ROOT / folder).rglob("*"):
                if not file.is_file() or file.suffix in {".pyc", ".png", ".ttf", ".icns", ".ico"}:
                    continue
                for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
                    if option in line.lower().replace("_", "-"):
                        with self.subTest(f"{file.relative_to(ROOT)}: {line}"):
                            self.assertIn("**Never**", line)


class Isolation(unittest.TestCase):
    TRIALS = ("linux/tests/common.sh", "windows/test.sh", "macos/test.sh")

    def test_the_trials_look_for_lines_that_the_program_writes(self) -> None:
        words = (ROOT / "app/src/view/isolation.rs").read_text(encoding="utf-8")
        names = set(re.findall(r'\bline\(\s*"([a-z ]+)"', words))
        self.assertTrue({"isolation", "gap", "seccomp", "namespaces", "container", "profile"} <= names, names)
        for trial in self.TRIALS:
            text = (PACKAGING / trial).read_text(encoding="utf-8")
            wanted = set(re.findall(r"""['"]\^?([a-z ]+): (?:full|yes|0|\$namespaces|)['"]""", text))
            with self.subTest(trial):
                self.assertIn("isolation", wanted)
                self.assertEqual(wanted - names, set())
                self.assertIn(" --check-isolation", text)
        self.assertIn('"--check-isolation"', (ROOT / "app/src/cli.rs").read_text(encoding="utf-8"))

    def test_every_package_for_linux_is_tried(self) -> None:
        for trial, times in (("tests/try-installed.sh", 1), ("tests/try-appimage.sh", 2), ("build-flatpak.sh", 2)):
            with self.subTest(trial):
                text = (PACKAGING / "linux" / trial).read_text(encoding="utf-8")
                self.assertEqual(len(re.findall(r"^lock_is_whole ", text, re.MULTILINE)), times)

    def test_the_step_that_flatpak_refuses_has_the_sandbox_s_name(self) -> None:
        text = (PACKAGING / "linux/build-flatpak.sh").read_text(encoding="utf-8")
        refused = re.search(r"^refused='no \((.+): error 1\)'$", text, re.MULTILINE)
        assert refused is not None
        self.assertIn(f'"{refused[1]}",', (ROOT / "crates/sandbox/src/facts.rs").read_text(encoding="utf-8"))


class Worker(unittest.TestCase):
    def test_the_builds_look_for_the_mark_that_the_worker_of_the_tests_has(self) -> None:
        mark = "misbehaves on purpose; never ship"
        self.assertIn(mark, (ROOT / "crates/worker/src/test_worker/main.rs").read_text(encoding="utf-8"))
        for script in ("linux/build-programs.sh", "windows/build.sh", "macos/build.sh"):
            with self.subTest(script):
                self.assertIn(f"grep -aqF '{mark}'", (PACKAGING / script).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
