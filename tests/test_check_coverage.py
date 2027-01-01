"""Tests for check_coverage.py."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_coverage as mod

FIX = Path(__file__).parent / "fixtures" / "check_coverage"
LCOV = FIX / "lcov.info"  # 18 of 20 lines hit: 90.00 percent


def run(*args: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mod.main(list(args))
    return code, out.getvalue() + err.getvalue()


class CoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def config(self, body: str) -> str:
        path = self.dir / "quality.toml"
        path.write_text(body, encoding="utf-8")
        return str(path)

    def test_parse_sums_records(self) -> None:
        self.assertEqual(mod.parse_lcov(LCOV.read_text(encoding="utf-8")), (20, 18))

    def test_parse_malformed(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.parse_lcov("LF:abc\n")

    def test_exactly_at_floor_passes(self) -> None:
        code, out = run(str(LCOV), "--config", self.config("min_line_coverage = 90\n"))
        self.assertEqual(code, 0, out)
        self.assertIn("90.00%", out)

    def test_below_floor_fails(self) -> None:
        code, out = run(str(LCOV), "--config", self.config("min_line_coverage = 90.5\n"))
        self.assertEqual(code, 1)
        self.assertIn("::error file=", out)

    def test_missing_lcov(self) -> None:
        code, _ = run(str(self.dir / "nope.info"), "--config", self.config("min_line_coverage = 1\n"))
        self.assertEqual(code, 2)

    def test_missing_config(self) -> None:
        code, _ = run(str(LCOV), "--config", str(self.dir / "nope.toml"))
        self.assertEqual(code, 2)

    def test_missing_key(self) -> None:
        code, out = run(str(LCOV), "--config", self.config("other = 1\n"))
        self.assertEqual(code, 2)
        self.assertIn("min_line_coverage", out)

    def test_wrong_type_and_range(self) -> None:
        for body in ('min_line_coverage = "90"\n', "min_line_coverage = true\n", "min_line_coverage = 101\n"):
            code, _ = run(str(LCOV), "--config", self.config(body))
            self.assertEqual(code, 2, body)

    def test_invalid_toml(self) -> None:
        code, _ = run(str(LCOV), "--config", self.config("min_line_coverage = = 1\n"))
        self.assertEqual(code, 2)

    def test_zero_lines_is_error(self) -> None:
        empty = self.dir / "empty.info"
        empty.write_text("TN:\nend_of_record\n", encoding="utf-8")
        code, out = run(str(empty), "--config", self.config("min_line_coverage = 0\n"))
        self.assertEqual(code, 2)
        self.assertIn("no instrumented lines", out)

    def test_summary_row_written(self) -> None:
        summary = self.dir / "summary.md"
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
            run(str(LCOV), "--config", self.config("min_line_coverage = 90\n"))
        text = summary.read_text(encoding="utf-8")
        self.assertIn("| 90.00% (18/20) | 90% | pass |", text)

    def test_no_summary_without_env(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
        with mock.patch.dict(os.environ, env, clear=True):
            code, _ = run(str(LCOV), "--config", self.config("min_line_coverage = 90\n"))
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
