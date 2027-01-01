"""Tests for check_deferred_work.py.

Marker words are assembled from parts so this file passes its own check.
"""

from __future__ import annotations

import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_deferred_work as mod

FIX = Path(__file__).parent / "fixtures" / "check_deferred_work"
W1 = "TO" + "DO"
W2 = "FIX" + "ME"
M1 = "to" + "do!"
M2 = "unimple" + "mented!"
ISSUE = "https://github.com/example/repo/issues/1"


def run(*args: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mod.main(list(args))
    return code, out.getvalue() + err.getvalue()


def entry(path: str, marker: str) -> str:
    return f"  - path: {path}\n    marker: {marker}\n    issue: {ISSUE}\n    reason: because\n"


class ParseTests(unittest.TestCase):
    def test_empty_list(self) -> None:
        self.assertEqual(mod.parse_allowlist("# c\nentries: []\n"), [])

    def test_fixture_parses(self) -> None:
        entries = mod.parse_allowlist((FIX / "allowlist.yaml").read_text(encoding="utf-8"))
        self.assertEqual([(e.path, e.marker) for e in entries],
                         [("src/lib.rs", W1), ("src/other.rs", M2)])

    def test_repo_allowlist_parses(self) -> None:
        path = mod.REPO_ROOT / mod.ALLOWLIST_REL
        if path.is_file():
            mod.parse_allowlist(path.read_text(encoding="utf-8"))

    def test_missing_field(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.parse_allowlist(f"entries:\n  - path: a\n    marker: {W1}\n")

    def test_bad_marker_and_issue(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.parse_allowlist("entries:\n" + entry("a", "HACK"))
        with self.assertRaises(mod.ConfigError):
            mod.parse_allowlist(f"entries:\n  - path: a\n    marker: {W1}\n    issue: #1\n    reason: r\n")

    def test_duplicate_entry_rejected(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.parse_allowlist("entries:\n" + entry("a", W1) + entry("a", W1))

    def test_count_parsed_and_validated(self) -> None:
        text = "entries:\n" + entry("a", W1) + "    count: 2\n"
        self.assertEqual(mod.parse_allowlist(text)[0].count, 2)
        with self.assertRaises(mod.ConfigError):
            mod.parse_allowlist("entries:\n" + entry("a", W1) + "    count: 0\n")

    def test_macro_bracket_styles(self) -> None:
        for text in (f"{M1}()", f"{M1}[]", f"{M1}{{}}", f"{M1} ()", f"{M2}[]"):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a.rs"
                path.write_text(text + "\n", encoding="utf-8")
                self.assertEqual(len(mod.scan_file(path)), 1, text)

    def test_count_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.rs").write_text(f"// {W1}\n// {W1}\n", encoding="utf-8")
            allow = root / "allow.yaml"
            allow.write_text("entries:\n" + entry("a.rs", W1) + "    count: 1\n", encoding="utf-8")
            code, out = run("--root", tmp, "--allowlist", str(allow), "--files", "a.rs")
            self.assertEqual(code, 1, out)
            self.assertIn("allows 1", out)
            allow.write_text("entries:\n" + entry("a.rs", W1) + "    count: 2\n", encoding="utf-8")
            code, out = run("--root", tmp, "--allowlist", str(allow), "--files", "a.rs")
            self.assertEqual(code, 0, out)

    def test_no_entries_key(self) -> None:
        with self.assertRaises(mod.ConfigError):
            mod.parse_allowlist("# nothing\n")


class ScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write(self, rel: str, content: str | bytes) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")

    def allow(self, body: str) -> str:
        self.write(".todo-gate/allowlist.yaml", body)
        return str(self.root / ".todo-gate" / "allowlist.yaml")

    def go(self, allowlist: str, *files: str) -> tuple[int, str]:
        return run("--root", str(self.root), "--allowlist", allowlist, "--files", *files)

    def test_clean_passes(self) -> None:
        self.write("src/lib.rs", "fn main() {}\n")
        code, out = self.go(self.allow("entries: []\n"), "src/lib.rs")
        self.assertEqual(code, 0, out)

    def test_all_four_markers_flagged(self) -> None:
        self.write("a.rs", f"// {W1}: x\n// {W2}\n{M1}();\n{M2}();\n")
        code, out = self.go(self.allow("entries: []\n"), "a.rs")
        self.assertEqual(code, 1)
        self.assertEqual(out.count("::error file=a.rs"), 4, out)
        self.assertIn("line=3", out)

    def test_whole_word_only(self) -> None:
        self.write("a.rs", f"let x = A{W1}B; let y = {W1}S; // my{W2}\nfn {M1[:-1]}_later() {{}}\n")
        code, out = self.go(self.allow("entries: []\n"), "a.rs")
        self.assertEqual(code, 0, out)

    def test_macro_needs_paren(self) -> None:
        self.write("a.rs", f"// mention {M1} without call\n")
        code, _ = self.go(self.allow("entries: []\n"), "a.rs")
        self.assertEqual(code, 0)

    def test_allowlisted_hit_passes(self) -> None:
        self.write("a.rs", f"// {W1}: tracked\n")
        code, out = self.go(self.allow("entries:\n" + entry("a.rs", W1)), "a.rs")
        self.assertEqual(code, 0, out)

    def test_macro_entry_with_paren(self) -> None:
        self.write("a.rs", f"{M2}();\n")
        code, out = self.go(self.allow("entries:\n" + entry("a.rs", M2 + "(")), "a.rs")
        self.assertEqual(code, 0, out)

    def test_wrong_marker_in_entry_fails_both_ways(self) -> None:
        self.write("a.rs", f"// {W1}\n")
        code, out = self.go(self.allow("entries:\n" + entry("a.rs", W2)), "a.rs")
        self.assertEqual(code, 1)
        self.assertIn("stale", out)
        self.assertEqual(out.count("::error"), 2, out)

    def test_stale_entry_fails(self) -> None:
        self.write("a.rs", "fn main() {}\n")
        code, out = self.go(self.allow("entries:\n" + entry("a.rs", W1)), "a.rs")
        self.assertEqual(code, 1)
        self.assertIn("stale allowlist entry", out)

    def test_binary_skipped(self) -> None:
        self.write("blob.bin", b"\x00\x01" + W1.encode() + b"\n")
        code, _ = self.go(self.allow("entries: []\n"), "blob.bin")
        self.assertEqual(code, 0)

    def test_fixtures_and_allowlist_skipped(self) -> None:
        self.write(".github/scripts/tests/fixtures/x/f.txt", f"{W1}\n")
        allow = self.allow("entries: []\n# " + W1 + " mentioned here\n")
        code, out = self.go(allow, ".github/scripts/tests/fixtures/x/f.txt", ".todo-gate/allowlist.yaml")
        self.assertEqual(code, 0, out)

    def test_framework_engine_skipped_but_not_its_siblings(self) -> None:
        self.write("tools/workflow/lib/run.sh", f"{W1}\n")
        self.write("tools/other.sh", f"{W1}\n")
        allow = self.allow("entries: []\n")
        code, out = self.go(allow, "tools/workflow/lib/run.sh")
        self.assertEqual(code, 0, out)
        code, out = self.go(allow, "tools/other.sh")
        self.assertEqual(code, 1, out)

    def test_missing_allowlist(self) -> None:
        code, _ = run("--root", str(self.root), "--files", "a.rs")
        self.assertEqual(code, 2)

    def test_malformed_allowlist(self) -> None:
        code, _ = self.go(self.allow("bogus: 1\n"), "a.rs")
        self.assertEqual(code, 2)

    def test_git_ls_files_mode(self) -> None:
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        self.write("tracked.rs", f"// {W1}\n")
        self.write("untracked.rs", f"// {W2}\n")
        subprocess.run(["git", "add", "tracked.rs"], cwd=self.root, check=True)
        self.allow("entries: []\n")
        code, out = run("--root", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("tracked.rs", out)
        self.assertNotIn("untracked.rs", out)


class SelfTests(unittest.TestCase):
    def test_script_contains_no_literal_markers(self) -> None:
        text = Path(mod.__file__).read_text(encoding="utf-8")
        self.assertEqual(mod.scan_file(Path(mod.__file__)), [], text[:0])


if __name__ == "__main__":
    unittest.main()
