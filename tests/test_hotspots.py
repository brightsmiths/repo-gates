import json
import tempfile
import unittest
from pathlib import Path

import hotspots

FIX = Path(__file__).parent / "fixtures" / "debt"


class HotspotsTests(unittest.TestCase):
    def test_parse_counts_commits_and_lines(self):
        stats = hotspots.parse_numstat((FIX / "numstat.log").read_text(encoding="utf-8"))
        self.assertEqual(stats["src/lib.rs"], {"commits": 3, "added": 14, "deleted": 6})
        self.assertEqual(stats["src/util.rs"]["commits"], 2)

    def test_binary_files_count_commit_but_no_lines(self):
        stats = hotspots.parse_numstat((FIX / "numstat.log").read_text(encoding="utf-8"))
        self.assertEqual(stats["assets/logo.png"], {"commits": 1, "added": 0, "deleted": 0})

    def test_rename_notation_resolves_to_new_path(self):
        self.assertEqual(hotspots.normalise_path("src/{old => new}/mod.rs"), "src/new/mod.rs")
        self.assertEqual(hotspots.normalise_path("a.rs => b.rs"), "b.rs")
        self.assertEqual(hotspots.normalise_path("src/{ => sub}/x.rs"), "src/sub/x.rs")

    def test_rank_orders_and_truncates(self):
        stats = hotspots.parse_numstat((FIX / "numstat.log").read_text(encoding="utf-8"))
        rows = hotspots.rank(stats, 2)
        self.assertEqual([r["path"] for r in rows], ["src/lib.rs", "src/util.rs"])

    def test_rank_ties_break_by_lines_then_path(self):
        stats = {
            "b.rs": {"commits": 2, "added": 1, "deleted": 0},
            "a.rs": {"commits": 2, "added": 1, "deleted": 0},
            "c.rs": {"commits": 2, "added": 9, "deleted": 0},
        }
        self.assertEqual([r["path"] for r in hotspots.rank(stats, 10)], ["c.rs", "a.rs", "b.rs"])

    def test_rank_ignores_lock_files_and_changelogs(self):
        row = {"commits": 9, "added": 1, "deleted": 1}
        stats = {name: dict(row) for name in (
            "Cargo.lock", "fuzz/Cargo.lock", "CHANGELOG.md", "docs/changelog.md", "yarn.lock", "x.lock",
        )}
        stats["src/lib.rs"] = {"commits": 1, "added": 1, "deleted": 0}
        self.assertEqual([r["path"] for r in hotspots.rank(stats, 10)], ["src/lib.rs"])

    def test_rank_drops_missing_files_when_root_given(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "keep.rs").write_text("x", encoding="utf-8")
            stats = {"keep.rs": {"commits": 1, "added": 0, "deleted": 0},
                     "gone.rs": {"commits": 9, "added": 0, "deleted": 0}}
            self.assertEqual([r["path"] for r in hotspots.rank(stats, 10, root)], ["keep.rs"])

    def test_main_writes_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "h.json"
            code = hotspots.main(["--log", str(FIX / "numstat.log"), "--top", "1", "--output", str(out)])
            self.assertEqual(code, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["hotspots"][0]["path"], "src/lib.rs")
            self.assertEqual(len(data["hotspots"]), 1)

    def test_main_usage_errors_exit_2(self):
        self.assertEqual(hotspots.main(["--top", "0", "--log", str(FIX / "numstat.log")]), 2)
        self.assertEqual(hotspots.main(["--bogus"]), 2)
        self.assertEqual(hotspots.main(["--log", str(FIX / "does-not-exist.log")]), 2)


if __name__ == "__main__":
    unittest.main()
