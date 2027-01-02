"""What the packages promise about rights and links is the same in every file that says it."""

import plistlib
import re
import struct
import sys
import tempfile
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


class Downloads(unittest.TestCase):
    def test_everything_fetched_has_a_checksum_and_https(self) -> None:
        lists = ["qt/sources.txt", "linux/tools.txt", "linux/appimage-sources.txt", "windows/tools.txt"]
        for name in lists:
            lines = [line for line in (PACKAGING / name).read_text(encoding="utf-8").splitlines()
                     if line.strip() and not line.startswith("#")]
            self.assertTrue(lines, name)
            for line in lines:
                with self.subTest(line):
                    self.assertRegex(line, r"^[0-9a-f]{64} https://\S+( \S+)?$")


if __name__ == "__main__":
    unittest.main()
