"""Every linked crate comes with a licence text, and what only builds is not named."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import load  # noqa: E402

licences = load("licences.py")
OURS = licences.PROGRAMS


def package(name: str, folder: Path, source: str | None = "registry", kind: str = "lib", repository: str = "") -> dict[str, object]:
    return {"id": name, "name": name, "version": "1.0.0", "source": source, "license": "MIT", "repository": repository,
            "manifest_path": str(folder / name / "Cargo.toml"), "targets": [{"kind": [kind]}]}


class Licences(unittest.TestCase):
    def setUp(self) -> None:
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.root = Path(made.name)

    def crate(self, name: str, *files: str) -> dict[str, object]:
        for file in files:
            (self.root / name / file).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name / file).write_text(f"the text of {file}\n")
        return package(name, self.root)

    def test_only_what_is_linked_is_named(self) -> None:
        packages = [package(name, self.root, None, "bin") for name in OURS]
        packages += [package("linked", self.root), package("deeper", self.root), package("builds", self.root),
                     package("tests", self.root), package("macro", self.root, kind="proc-macro")]

        def dependency(name: str, kind: str | None = None) -> dict[str, object]:
            return {"pkg": name, "dep_kinds": [{"kind": kind}]}
        edges = {OURS[0]: [dependency("linked"), dependency("builds", "build"), dependency("tests", "dev"), dependency("macro")],
                 "linked": [dependency("deeper")]}
        metadata = {"packages": packages,
                    "resolve": {"nodes": [{"id": one["id"], "deps": edges.get(str(one["id"]), [])} for one in packages]}}
        self.assertEqual([one["name"] for one in licences.linked(metadata)], ["deeper", "linked"])
        with self.assertRaises(licences.Missing):
            licences.linked({**metadata, "packages": packages[1:]})

    def test_texts_are_found_and_code_is_none(self) -> None:
        one = self.crate("one", "LICENSE-MIT", "LICENSES/0BSD.txt", "license.rs", "README.md")
        self.assertEqual([file.name for file in licences.texts_of(one)], ["LICENSE-MIT", "0BSD.txt"])

    def test_a_crate_without_a_text_is_refused_unless_its_text_is_here(self) -> None:
        (self.root / "bare").mkdir()
        with self.assertRaises(licences.Missing):
            licences.texts_of(package("bare", self.root))
        for repository in licences.WITHOUT:
            self.assertTrue(licences.texts_of(package("bare", self.root, repository=repository))[0].is_file())

    def test_a_text_that_many_share_is_there_once(self) -> None:
        said = licences.third_party([self.crate("one", "LICENSE"), self.crate("two", "LICENSE")])
        self.assertEqual(said.count("the text of LICENSE"), 1)
        for name in ("one 1.0.0", "two 1.0.0", "The Rust standard library", "Ubuntu Sans"):
            self.assertIn(name, said)


if __name__ == "__main__":
    unittest.main()
