"""The version is the same everywhere, and a release is refused when it is not."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import ROOT, load  # noqa: E402

package = load("package.py")
APPSTREAM = f"data/{package.APP_ID}.metainfo.xml"


class Version(unittest.TestCase):
    def setUp(self) -> None:
        made = tempfile.TemporaryDirectory()
        self.addCleanup(made.cleanup)
        self.root = Path(made.name)
        (self.root / "data").mkdir()
        self.write()

    def write(self, version: str = "1.2.0", lock: str | None = None, changelog: str | None = None,
              appstream: str = '<release version="1.2.0" date="2027-05-01"/>') -> None:
        (self.root / "Cargo.toml").write_text(f'[workspace.package]\nversion = "{version}"\n')
        (self.root / "Cargo.lock").write_text(
            f'[[package]]\nname = "asya-connect"\nversion = "{lock or version}"\n'
            '[[package]]\nname = "other"\nversion = "9.9.9"\nsource = "registry"\n')
        (self.root / "CHANGELOG.md").write_text(
            changelog or "# Changelog\n\n## [Unreleased]\n\n## [1.2.0] - 2027-05-01\n\n- New.\n")
        (self.root / APPSTREAM).write_text(f'<!-- <release version="0" date="0"/> -->\n{appstream}\n')

    def test_this_repository_agrees(self) -> None:
        package.check(ROOT)

    def test_the_forms_of_a_version(self) -> None:
        for given, native, numbers in (("1.0.0-dev", "1.0.0~dev", "1.0.0"), ("1.2.3", "1.2.3", "1.2.3")):
            self.assertEqual([package.form(given, kind) for kind in ("semver", "native", "numbers")], [given, native, numbers])
        for given in ("1.0", "v1.0.0", "1.0.0-a b", "1.0.0;x"):
            with self.subTest(given), self.assertRaises(package.Wrong):
                package.split(given)

    def test_a_version_that_agrees_may_be_released(self) -> None:
        self.assertEqual(package.check(self.root, "v1.2.0"), "1.2.0")
        self.assertEqual(package.notes(self.root, "1.2.0"), "- New.")

    def test_the_page_of_a_release_says_what_is_new_and_how_to_check_it(self) -> None:
        (self.root / "packaging").mkdir()
        (self.root / "packaging/release-notes.md").write_bytes((ROOT / "packaging/release-notes.md").read_bytes())
        page = package.page(self.root, "1.2.0")
        self.assertTrue(page.startswith("- New.\n\n## The first start\n"))
        self.assertIn("gh attestation verify <file> --repo dogusp/asya-connect --source-ref refs/tags/v1.2.0\n", page)
        self.assertNotIn("@", page)

    def test_what_does_not_agree_is_refused(self) -> None:
        for wrong in (
            {"lock": "1.1.0"},
            {"appstream": ""},
            {"changelog": "## [1.2.0] - 2027-05-01\n- New.\n"},
            {"changelog": "## [Unreleased]\n## [1.2.0]\n- New.\n"},
            {"changelog": "## [Unreleased]\n## 1.2.0\n- New.\n"},
        ):
            with self.subTest(wrong), self.assertRaises(package.Wrong):
                self.write(**wrong)
                package.check(self.root)

    def test_a_tag_must_be_the_newest_finished_version(self) -> None:
        for tag in ("1.2.0", "v1.2.1", "v1.2.0-dev"):
            with self.subTest(tag), self.assertRaises(package.Wrong):
                package.check(self.root, tag)
        self.write(version="1.2.0-dev")
        with self.assertRaises(package.Wrong):
            package.check(self.root, "v1.2.0-dev")
        self.write(changelog="## [Unreleased]\n\n## [1.2.0] - 2027-05-01\n")
        with self.assertRaises(package.Wrong):
            package.check(self.root, "v1.2.0")

    def test_the_build_on_a_mac_reads_the_same_version(self) -> None:
        # macos/build.sh takes the first line that begins like this, without package.py.
        lines = [line for line in (ROOT / "Cargo.toml").read_text().splitlines() if line.startswith('version = "')]
        self.assertEqual(lines[0], f'version = "{package.version_of(ROOT)}"')


if __name__ == "__main__":
    unittest.main()
