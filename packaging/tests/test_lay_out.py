"""What the folder of the .deb and the AppImage carries, what it leaves to the system, and what the .deb depends on."""

import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import PACKAGING, ROOT, load  # noqa: E402

lay_out = load("linux/lay_out.py")
depends = load("linux/depends.py")
Needs = lay_out.Needs


class LayOut(unittest.TestCase):
    def setUp(self) -> None:
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.root = Path(made.name)
        self.needs: dict[str, Needs] = {"asya-connect": Needs(("libQt6Core.so.6", "libc.so.6"), lay_out.PLACE)}
        for name in lay_out.PROGRAMS:
            self.file(f"programs/{name}")
        for name in lay_out.PLUGINS:
            self.file(f"qt/plugins/{name}")
        for name in lay_out.QML:
            self.file(f"qt/qml/{name}/qmldir", "module x\n")
        self.file("qt/lib/libQt6Core.so.6")
        self.file("rocky/libxcb-util.so.1")

    def file(self, name: str, text: str = "") -> None:
        (self.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.root / name).write_text(text)

    def run_it(self) -> tuple[dict[str, Path], set[str]]:
        return lay_out.lay_out(self.root / "qt", self.root / "programs", self.root / "out",
                               lambda file: self.needs.get(file.name, Needs((), "")), lambda name: self.root / "rocky" / name)

    def test_it_follows_what_each_library_needs(self) -> None:
        self.needs["libQt6Core.so.6"] = Needs(("libxcb-util.so.1", "libz.so.1"), "")
        carried, system = self.run_it()
        self.assertEqual(carried, {"libxcb-util.so.1": self.root / "rocky/libxcb-util.so.1"})
        self.assertEqual(system, {"libc.so.6", "libz.so.1"})
        self.assertTrue((self.root / "out/lib/libQt6Core.so.6").is_file())

    def test_a_library_nobody_decided_about_is_refused(self) -> None:
        self.needs["libqxcb.so"] = Needs(("libnew.so.1",), "")
        with self.assertRaisesRegex(lay_out.Refused, r"libnew\.so\.1 \(for libqxcb\.so\)"):
            self.run_it()

    def test_the_worker_needs_only_the_system(self) -> None:
        self.needs["asya-connect-worker"] = Needs(("libQt6Core.so.6",), "")
        with self.assertRaisesRegex(lay_out.Refused, "the worker needs"):
            self.run_it()

    def test_another_place_for_libraries_is_refused(self) -> None:
        self.needs["asya-connect"] = Needs((), f"{lay_out.PLACE}:/home/somebody/qt/lib")
        with self.assertRaises(lay_out.Refused):
            self.run_it()

    def test_a_module_that_needs_another_is_refused(self) -> None:
        self.file("qt/qml/QtQuick/qmldir", "module QtQuick\nimport QtQuick.Controls auto\n")
        with self.assertRaisesRegex(lay_out.Refused, "QtQuick/Controls"):
            self.run_it()

    def test_readelf_is_read(self) -> None:
        said = (" 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
                " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN/../lib]\n")
        self.assertEqual(lay_out.read_needs(said), Needs(("libc.so.6",), "$ORIGIN/../lib"))

    def test_every_module_the_window_imports_is_carried(self) -> None:
        imported = set()
        for file in (ROOT / "app/qml").rglob("*.qml"):
            imported |= set(re.findall(r"^\s*import (Qt[A-Za-z.]*)", file.read_text(encoding="utf-8"), re.MULTILINE))
        self.assertTrue(imported)
        self.assertEqual({name.replace(".", "/") for name in imported} - set(lay_out.QML), set())

    def test_nothing_is_both_carried_and_left_to_the_system(self) -> None:
        self.assertEqual(lay_out.CARRIED & lay_out.SYSTEM, set())


class Depends(unittest.TestCase):
    def test_every_library_of_the_system_has_its_package(self) -> None:
        table = (PACKAGING / "linux/deb/depends.txt").read_text(encoding="utf-8")
        named = [line.split(" ", 1)[0] for line in table.splitlines() if line.strip() and not line.startswith("#")]
        self.assertEqual(set(named) - lay_out.SYSTEM, set())
        self.assertIn("libc6", depends.depends(table, named))

    def test_unknown_and_idle_lines_are_refused(self) -> None:
        for libraries in (["a", "b"], []):
            with self.subTest(libraries), self.assertRaises(ValueError):
                depends.depends("a liba1\n", libraries)


if __name__ == "__main__":
    unittest.main()
