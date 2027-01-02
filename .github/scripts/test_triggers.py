"""No workflow runs for a pull request: nobody else's code runs before the owner has read and taken
it (CLAUDE.md, "A pull request starts no tests").

    python3 -I -m unittest discover -s .github/scripts -p 'test_*.py' -v
"""

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
# Every trigger with which somebody without write access could start a workflow.
STARTED_BY_OTHERS = re.compile(
    r"\b(pull_request(_target|_review|_review_comment)?|issues|issue_comment|discussion(_comment)?"
    r"|fork|watch|workflow_run)\b"
)
OWN_MACHINE = re.compile(r"\bOWN_MACHINES\b|\bself-hosted\b")


def code(text: str) -> list[str]:
    """The lines of a workflow without its comments."""
    lines = (re.sub(r"(^|\s)#.*", "", line).rstrip() for line in text.splitlines())
    return [line for line in lines if line]


def triggers(text: str) -> list[str]:
    """The lines of the top-level `on:` of a workflow."""
    found: list[str] = []
    inside = False
    for line in code(text):
        if not line[0].isspace() and not line.startswith("-"):
            inside = re.match(r"""["']?on["']?\s*:""", line) is not None
        if inside:
            found.append(line)
    return found


def refused(text: str) -> list[str]:
    return [line for line in triggers(text) if STARTED_BY_OTHERS.search(line)]


class Triggers(unittest.TestCase):
    def workflows(self) -> list[Path]:
        found = sorted(WORKFLOWS.glob("*.y*ml"))
        self.assertTrue(found)
        return found

    def test_no_workflow_starts_for_a_pull_request(self) -> None:
        for workflow in self.workflows():
            with self.subTest(workflow.name):
                text = workflow.read_text(encoding="utf-8")
                self.assertTrue(triggers(text), "its triggers were not found")
                self.assertEqual(refused(text), [])

    def test_only_the_build_of_the_dmg_may_go_to_the_owners_mac(self) -> None:
        for workflow in self.workflows():
            lines = code(workflow.read_text(encoding="utf-8"))
            there = [line.strip() for line in lines if OWN_MACHINE.search(line)]
            with self.subTest(workflow.name):
                self.assertLessEqual(len(there), 1 if workflow.name == "installers.yml" else 0, there)

    def test_every_way_to_write_a_trigger_is_found(self) -> None:
        for text in (
            "on:\n  pull_request:\n    branches: [main]\n",
            "on: pull_request\n",
            "on: [push, pull_request_target]\n",
            "on:\n  - 'workflow_run'\n",
            "on:\n- issue_comment\n",
            '"on":\n  pull_request_review:\n',
        ):
            with self.subTest(text):
                self.assertEqual(len(refused(text)), 1)

    def test_comments_and_other_keys_are_no_triggers(self) -> None:
        text = "on:\n  # Not on pull_request.\n  push: # not pull_request\njobs:\n  issues:\n"
        self.assertEqual(refused(text), [])


if __name__ == "__main__":
    unittest.main()
