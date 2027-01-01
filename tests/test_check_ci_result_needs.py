"""Tests for check_ci_result_needs.py."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import check_ci_result_needs as mod

FIX = Path(__file__).parent / "fixtures" / "check_ci_result_needs"


def run(*args: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mod.main(list(args))
    return code, out.getvalue() + err.getvalue()


class CheckTests(unittest.TestCase):
    def read(self, name: str) -> str:
        return (FIX / name).read_text(encoding="utf-8")

    def test_inline_multiline_with_other_styles_passes(self) -> None:
        self.assertEqual(mod.check(self.read("inline.yml"), "inline.yml"), [])

    def test_block_list_passes(self) -> None:
        self.assertEqual(mod.check(self.read("block.yml"), "block.yml"), [])

    def test_missing_job_reported(self) -> None:
        problems = mod.check(self.read("missing.yml"), "missing.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("`fmt`", problems[0][1])

    def test_unknown_job_reported(self) -> None:
        problems = mod.check(self.read("unknown.yml"), "unknown.yml")
        self.assertEqual(len(problems), 1)
        self.assertIn("ghost", problems[0][1])

    def test_self_reference_is_unknown(self) -> None:
        text = "jobs:\n  a:\n    steps: []\n  ci-result:\n    if: always()\n    needs: [a, ci-result]\n"
        self.assertEqual(len(mod.check(text, "x")), 1)

    def test_scalar_needs(self) -> None:
        text = "jobs:\n  a:\n    steps: []\n  ci-result:\n    if: always()\n    needs: a\n"
        self.assertEqual(mod.check(text, "x"), [])

    def test_no_needs_fails(self) -> None:
        text = "jobs:\n  a:\n    steps: []\n  ci-result:\n    if: always()\n    runs-on: x\n"
        problems = mod.check(text, "x")
        self.assertEqual(len(problems), 1)
        self.assertIn("no `needs`", problems[0][1])

    def test_needs_inside_steps_is_not_job_needs(self) -> None:
        text = (
            "jobs:\n  a:\n    steps:\n      - run: x\n        needs: [zzz]\n"
            "  ci-result:\n    if: always()\n    needs: [a]\n"
        )
        self.assertEqual(mod.check(text, "x"), [])

    def test_following_top_level_key_ignored(self) -> None:
        text = "jobs:\n  a:\n    steps: []\n  ci-result:\n    if: always()\n    needs: [a]\nenv:\n  x: 1\n"
        self.assertEqual(mod.check(text, "x"), [])

    def test_missing_always_reported(self) -> None:
        text = "jobs:\n  a:\n    steps: []\n  ci-result:\n    needs: [a]\n"
        problems = mod.check(text, "x")
        self.assertEqual(len(problems), 1)
        self.assertIn("always()", problems[0][1])

    def test_not_cancelled_accepted(self) -> None:
        text = "jobs:\n  a:\n    steps: []\n  ci-result:\n    if: ${{ !cancelled() }}\n    needs: [a]\n"
        self.assertEqual(mod.check(text, "x"), [])

    def test_unrelated_if_in_steps_does_not_count(self) -> None:
        text = (
            "jobs:\n  a:\n    steps: []\n  ci-result:\n    needs: [a]\n"
            "    steps:\n      - if: always()\n        run: x\n"
        )
        self.assertEqual(len(mod.check(text, "x")), 1)

    def test_missing_gate_is_config_error(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.check("jobs:\n  a:\n    steps: []\n", "x")

    def test_missing_jobs_is_config_error(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.check("name: x\n", "x")


class CliTests(unittest.TestCase):
    def test_pass(self) -> None:
        code, out = run(str(FIX / "block.yml"))
        self.assertEqual(code, 0, out)

    def test_fail_has_annotation_with_line(self) -> None:
        code, out = run(str(FIX / "missing.yml"))
        self.assertEqual(code, 1)
        self.assertIn("::error file=", out)
        self.assertIn("line=14", out)

    def test_missing_file(self) -> None:
        code, _ = run(str(FIX / "nope.yml"))
        self.assertEqual(code, 2)

    def test_no_gate_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ci.yml"
            path.write_text("jobs:\n  a:\n    steps: []\n", encoding="utf-8")
            code, _ = run(str(path))
            self.assertEqual(code, 2)

    def test_too_many_args(self) -> None:
        code, _ = run("a", "b")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
