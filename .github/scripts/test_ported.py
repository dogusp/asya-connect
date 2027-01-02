"""Every crate of the workspace is built, linted and tested on Windows and macOS: `PORTED` in ports.yml names them all.

    python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' -v
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ports.yml"
# Crates that are not ported yet, each with its reason. A crate comes here only on purpose, and leaves with its port.
NOT_YET: dict[str, str] = {}


def members(root: Path) -> set[str]:
    """The names of the workspace's crates, by `members` in Cargo.toml."""
    workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    left_out = set(workspace.get("exclude", []))
    names = set()
    for pattern in workspace["members"]:
        for folder in root.glob(pattern):
            manifest = folder / "Cargo.toml"
            if manifest.is_file() and folder.relative_to(root).as_posix() not in left_out:
                names.add(tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["name"])
    return names


def ported(workflow: str) -> list[str]:
    """The names after `-p` in the value of PORTED, on one line or folded (`>-`)."""
    value = re.search(r"^( *)PORTED:(.*\n(?:\1 +.*\n)*)", workflow, re.MULTILINE)
    return re.findall(r"-p ([\w-]+)", value[2]) if value else []


class Ported(unittest.TestCase):
    def test_every_crate_of_the_workspace_is_tested_on_windows_and_macos(self) -> None:
        named = ported(WORKFLOW.read_text(encoding="utf-8"))
        self.assertEqual(len(named), len(set(named)), "a crate is named twice")
        workspace = members(ROOT)
        self.assertGreater(len(workspace), 20)
        self.assertEqual(workspace - set(named) - set(NOT_YET), set(), "not in PORTED of ports.yml")
        self.assertEqual(set(named) - workspace, set(), "in PORTED, and no crate of the workspace")
        self.assertEqual(set(NOT_YET) & set(named), set(), "ported, and still in NOT_YET")
        self.assertEqual(set(NOT_YET) - workspace, set(), "in NOT_YET, and no crate of the workspace")

    def test_both_ways_to_write_the_list_are_read(self) -> None:
        for text in ("env:\n  PORTED: -p one -p two-b\n  OTHER: -p three\n",
                     "env:\n  PORTED: >-\n    -p one\n    -p two-b\n  OTHER: -p three\n"):
            with self.subTest(text):
                self.assertEqual(ported(text), ["one", "two-b"])
        self.assertEqual(ported("env:\n  OTHER: -p one\n"), [])


if __name__ == "__main__":
    unittest.main()
