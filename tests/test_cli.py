"""Tests for the command line entry point and the working-directory defaults."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from repo_gates import cli

ROOT = Path(__file__).resolve().parents[1]
SHA = "0" * 40


def run(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class DispatchTests(unittest.TestCase):
    def test_version_matches_pyproject(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(run("--version"), (0, f"repo-gates {project['version']}\n", ""))

    def test_help_lists_every_command(self) -> None:
        code, out, _ = run("--help")
        self.assertEqual(code, 0)
        for name in cli.COMMANDS:
            self.assertIn(f"  {name} ", out)

    def test_every_command_has_help_under_its_own_name(self) -> None:
        for name in cli.COMMANDS:
            with self.subTest(name):
                code, out, _ = run(name, "--help")
                self.assertEqual(code, 0)
                self.assertIn(f"repo-gates {name}", out)

    def test_no_command_and_unknown_command_fail_closed(self) -> None:
        for args in ((), ("covrage",)):
            with self.subTest(args):
                code, out, err = run(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage:", err)

    def test_exit_code_is_passed_through(self) -> None:
        with mock.patch.dict(cli.COMMANDS, {"fake": (lambda argv: len(argv), "")}):
            self.assertEqual(run("fake", "a", "b", "c")[0], 3)


class WorkingDirectoryTests(unittest.TestCase):
    """The gates check the repository they run in, not the place they are installed."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        previous = os.getcwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(folder.name)

    def write(self, name: str, text: str) -> None:
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def test_allowed_actions(self) -> None:
        self.assertEqual(run("allowed-actions")[0], 2)
        self.write(".github/allowed-actions.txt", "actions/checkout\n")
        self.write(".github/workflows/ci.yml", f"- uses: actions/checkout@{SHA}\n")
        self.assertEqual(run("allowed-actions")[0], 0)
        self.write(".github/workflows/ci.yml", "- uses: actions/checkout@v7\n")
        code, out, _ = run("allowed-actions")
        self.assertEqual(code, 1)
        self.assertIn("file=.github/workflows/ci.yml,line=1::", out)

    def test_ci_result_needs(self) -> None:
        self.assertEqual(run("ci-result-needs")[0], 2)
        gate = "  ci-result:\n    if: always()\n    needs: [test]\n"
        self.write(".github/workflows/ci.yml", f"jobs:\n  test:\n    steps: []\n{gate}")
        self.assertEqual(run("ci-result-needs")[0], 0)
        self.write(".github/workflows/ci.yml", f"jobs:\n  test:\n  lint:\n{gate}")
        self.assertEqual(run("ci-result-needs")[0], 1)

    def test_coverage(self) -> None:
        self.write("lcov.info", "LF:10\nLH:8\n")
        self.assertEqual(run("coverage")[0], 2)
        self.write(".config/quality.toml", "min_line_coverage = 80\n")
        self.assertEqual(run("coverage")[0], 0)
        self.write(".config/quality.toml", "min_line_coverage = 81\n")
        self.assertEqual(run("coverage")[0], 1)

    def test_deferred_work(self) -> None:
        self.write("a.rs", "// TO" + "DO later\n")
        self.assertEqual(run("deferred-work", "--files", "a.rs")[0], 2)
        self.write(".todo-gate/allowlist.yaml", "entries: []\n")
        self.assertEqual(run("deferred-work", "--files", "a.rs")[0], 1)
