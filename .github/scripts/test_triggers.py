"""No workflow of this repository runs for a pull request (CLAUDE.md, "A pull request starts no tests"),
only a release's .dmg is built on the owner's Mac, and only a release may attest or write.

That is what our own files do, and no wall against others: a fork can bring a workflow file of its own,
with `pull_request` in it and the label of the Mac. What keeps that from running is a setting of the
repository, "Require approval for all external contributors", which no file here can show. It is asked
for before the agent on the Mac is started (packaging/README.md, "The owner's Mac"):

    gh api repos/dogusp/asya-connect/actions/permissions/fork-pr-contributor-approval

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
OWN_MACHINE = re.compile(r"\bvars\b.*\bOWN_MACHINES\b")
# The one job that may go to the owner's Mac, and only for a release.
BUILD_OF_THE_DMG = "${{ inputs.release && fromJSON(vars.OWN_MACHINES || '{}')['macos-26'] || 'macos-26' }}"
AT_GITHUB = {"ubuntu-26.04", "ubuntu-24.04-arm", "windows-2025", "windows-11-arm", "macos-26", "macos-15-intel"}
# More than reading, in the workflows and for what.
RIGHTS = {"release.yml": {"id-token: write", "attestations: write", "contents: write"}}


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


def strange_machines(lines: list[str]) -> list[str]:
    """Every `runs-on` that is no machine of GitHub's, and every such name in a matrix."""
    found = []
    for line in lines:
        if given := re.match(r"\s*(?:-\s+)?runs-on:\s*(.*)$", line):
            if given[1] not in AT_GITHUB | {"${{ matrix.system }}"}:
                found.append(given[1])
        elif given := re.match(r"\s*(?:-\s+)?system:\s*(.*)$", line):
            found += [name for name in re.split(r"[\[\],\s]+", given[1]) if name and name not in AT_GITHUB]
    return found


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

    def test_every_job_runs_at_github_but_the_build_of_a_release_s_dmg(self) -> None:
        for workflow in self.workflows():
            lines = code(workflow.read_text(encoding="utf-8"))
            with self.subTest(workflow.name):
                self.assertEqual(strange_machines(lines), [BUILD_OF_THE_DMG] if workflow.name == "installers.yml" else [])

    def test_the_build_of_the_dmg_is_the_job_that_goes_there(self) -> None:
        lines = code((WORKFLOWS / "installers.yml").read_text(encoding="utf-8"))
        at = lines.index(f"    runs-on: {BUILD_OF_THE_DMG}")
        job = [line for line in lines[:at] if re.match(r"  [\w-]+:$", line)][-1]
        self.assertEqual(job, "  macos:")

    def test_only_a_release_asks_for_the_mac(self) -> None:
        for workflow in self.workflows():
            lines = code(workflow.read_text(encoding="utf-8"))
            there = [line.strip() for line in lines if OWN_MACHINE.search(line)]
            asks = [line for line in lines if re.match(r"\s+release: ", line)]
            with self.subTest(workflow.name):
                # release.yml looks whether the Mac is there, and runs nothing on it.
                self.assertEqual(len(there), {"installers.yml": 1, "release.yml": 1}.get(workflow.name, 0), there)
                self.assertEqual(bool(asks), workflow.name == "release.yml", asks)

    def test_only_a_release_may_do_more_than_read(self) -> None:
        for workflow in self.workflows():
            text = workflow.read_text(encoding="utf-8")
            more = {line.strip() for line in code(text) if re.search(r":\s*(write|write-all)\s*$", line)}
            with self.subTest(workflow.name):
                self.assertEqual(more, RIGHTS.get(workflow.name, set()))
                # Those that are called have the rights of who calls them, and say so.
                called = "workflow_call:" in text
                self.assertEqual(re.search(r"^permissions:\n  contents: read$", text, re.MULTILINE) is None, called)
                self.assertEqual("`permissions` here on purpose" in text, called)

    def test_another_machine_is_found(self) -> None:
        for text in (
            "jobs:\n  a:\n    runs-on: some-mac\n",
            "jobs:\n  a:\n    runs-on: [self-hosted, macOS]\n",
            "jobs:\n  a:\n    runs-on:\n      group: theirs\n",
            "    runs-on: ${{ matrix.system }}\n        system: [macos-26, some-mac]\n",
            "    runs-on: ${{ vars.ANY }}\n",
        ):
            with self.subTest(text):
                self.assertEqual(len(strange_machines(code(text))), 1)
        self.assertEqual(strange_machines(code("    runs-on: ${{ matrix.system }}\n        system: [macos-26]\n")), [])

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
