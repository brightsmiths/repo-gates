"""Tests for check_allowed_actions.py."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import check_allowed_actions as mod

FIX = Path(__file__).parent / "fixtures" / "check_allowed_actions"
ALLOW = FIX / "allowed-actions.txt"
SHA = "a" * 40


def run(*args: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mod.main(list(args))
    return code, out.getvalue() + err.getvalue()


class ReferenceTests(unittest.TestCase):
    patterns = ["actions/checkout", "dtolnay/*"]

    def test_pinned_allowed(self) -> None:
        self.assertIsNone(mod.check_reference(f"actions/checkout@{SHA}", self.patterns))

    def test_subpath_glob(self) -> None:
        self.assertIsNone(mod.check_reference(f"dtolnay/rust-toolchain@{SHA}", self.patterns))

    def test_not_allowed(self) -> None:
        self.assertIn("allowlist", mod.check_reference(f"evil/x@{SHA}", self.patterns))

    def test_tag_not_sha(self) -> None:
        self.assertIn("40-hex", mod.check_reference("actions/checkout@v4", self.patterns))

    def test_short_sha_rejected(self) -> None:
        self.assertIn("40-hex", mod.check_reference("actions/checkout@" + "a" * 39, self.patterns))

    def test_uppercase_sha_rejected(self) -> None:
        self.assertIn("40-hex", mod.check_reference("actions/checkout@" + "A" * 40, self.patterns))

    def test_no_version(self) -> None:
        self.assertIn("no version", mod.check_reference("actions/checkout", self.patterns))

    def test_local_allowed(self) -> None:
        self.assertIsNone(mod.check_reference("./.github/actions/x", self.patterns))

    def test_docker_digest(self) -> None:
        self.assertIsNone(mod.check_reference("docker://alpine@sha256:" + "c" * 64, self.patterns))

    def test_docker_tag_rejected(self) -> None:
        self.assertIn("sha256", mod.check_reference("docker://alpine:3.20", self.patterns))

    def test_docker_short_digest_rejected(self) -> None:
        self.assertIsNotNone(mod.check_reference("docker://a@sha256:abc", self.patterns))


class ExtractTests(unittest.TestCase):
    def test_comments_quotes_and_jobs(self) -> None:
        text = (FIX / "good.yml").read_text(encoding="utf-8")
        refs = [r for _, r in mod.extract_uses(text)]
        self.assertEqual(len(refs), 6)
        self.assertNotIn("not/allowed@v1", " ".join(refs))
        self.assertIn(f"actions/cache@{'b' * 40}", refs)  # quotes stripped
        self.assertIn(f"actions/checkout@{SHA}", refs)  # trailing comment stripped
        self.assertTrue(any(r.startswith("org/reusable") for r in refs))  # job-level uses

    def test_line_numbers(self) -> None:
        self.assertEqual(mod.extract_uses("a: 1\n  - uses: x/y@z\n")[0][0], 2)


class CliTests(unittest.TestCase):
    def test_good_file_passes(self) -> None:
        code, out = run("--allowlist", str(ALLOW), str(FIX / "good.yml"))
        self.assertEqual(code, 0, out)

    def test_bad_file_fails_with_annotations(self) -> None:
        code, out = run("--allowlist", str(ALLOW), str(FIX / "bad.yml"))
        self.assertEqual(code, 1)
        self.assertEqual(out.count("::error file="), 5, out)
        self.assertIn("line=5", out)  # reusable workflow at job level

    def test_missing_allowlist_is_usage_error(self) -> None:
        code, out = run("--allowlist", str(FIX / "nope.txt"), str(FIX / "good.yml"))
        self.assertEqual(code, 2)
        self.assertIn("allowlist not found", out)

    def test_missing_path(self) -> None:
        code, _ = run("--allowlist", str(ALLOW), str(FIX / "missing.yml"))
        self.assertEqual(code, 2)

    def test_directory_scans_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "ci.yml.template").write_text("steps:\n  - uses: evil/x@v1\n", encoding="utf-8")
            (d / "notes.txt").write_text("uses: evil/y@v1\n", encoding="utf-8")
            code, out = run("--allowlist", str(ALLOW), str(d))
            self.assertEqual(code, 1)
            self.assertEqual(out.count("::error"), 1, out)

    def test_empty_directory_is_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _ = run("--allowlist", str(ALLOW), tmp)
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
