"""A release has every package and every source, each as its job built it."""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import load  # noqa: E402

collect = load("collect.py")
PACKAGES = {
    "package-fedora": ["asya-connect-1.0.0~rc-1.fc45.x86_64.rpm"],
    "package-bundle": ["asya-connect_1.0.0-1_amd64.deb", "A.AppImage", "A.AppImage.zsync"],
    "package-flatpak": ["a.flatpak"],
    "package-windows": ["a-setup.exe"],
    "package-macos": ["a.dmg"],
}
SOURCES = ["asya-connect-1.tar.xz", "qtbase-1.tar.xz", "qtdeclarative-1.tar.xz", "icu4c-1.tgz", "appimage-fuse-1.tar.xz"]


class Collect(unittest.TestCase):
    def setUp(self) -> None:
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.root = Path(made.name)
        for folder, names in PACKAGES.items():
            place = self.root / "packages" / folder
            place.mkdir(parents=True)
            sums = ""
            for name in names:
                (place / name).write_text(name)
                sums += f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n"
            (place / "SHA256SUMS").write_text(sums)
        (self.root / "sources").mkdir()
        for name in [*SOURCES, "VERSION"]:
            (self.root / "sources" / name).write_text(name)

    def run_it(self) -> list[str]:
        return collect.collect(self.root / "packages", self.root / "sources", self.root / "release")

    def test_everything_is_there_once_and_in_the_list(self) -> None:
        names = self.run_it()
        self.assertEqual(len(names), 12)
        self.assertIn("asya-connect-1.0.0.rc-1.fc45.x86_64.rpm", names)
        self.assertEqual({file.name for file in (self.root / "release").iterdir()}, {*names, "SHA256SUMS"})
        for name, wanted in collect.listed(self.root / "release").items():
            self.assertEqual(collect.checksum(self.root / "release" / name), wanted)

    def test_a_changed_package_is_refused(self) -> None:
        dmg = self.root / "packages/package-macos/a.dmg"
        dmg.write_text("changed")
        with self.assertRaisesRegex(collect.Wrong, "not what its job built"):
            self.run_it()

    def test_a_missing_package_is_refused(self) -> None:
        (self.root / "packages/package-macos/a.dmg").unlink()
        with self.assertRaisesRegex(collect.Wrong, r"0 of \*\.dmg"):
            self.run_it()

    def test_two_of_a_kind_are_refused(self) -> None:
        (self.root / "packages/package-macos/b.dmg").write_text("b")
        with self.assertRaisesRegex(collect.Wrong, r"2 of \*\.dmg"):
            self.run_it()

    def test_a_package_on_no_list_is_refused(self) -> None:
        (self.root / "packages/package-macos/SHA256SUMS").write_text("")
        with self.assertRaisesRegex(collect.Wrong, "no job wrote a checksum"):
            self.run_it()

    def test_a_missing_source_is_refused(self) -> None:
        (self.root / "sources/qtbase-1.tar.xz").unlink()
        with self.assertRaisesRegex(collect.Wrong, "no source qtbase-"):
            self.run_it()


if __name__ == "__main__":
    unittest.main()
