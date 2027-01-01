import json
import tempfile
import unittest
from pathlib import Path

import debt_findings as df

FIX = Path(__file__).parent / "fixtures" / "debt"


def read(name):
    return (FIX / name).read_text(encoding="utf-8")


class MacheteTests(unittest.TestCase):
    def test_text_format(self):
        found = df.parse_machete(read("machete.txt"))
        self.assertEqual([f["symbol"] for f in found], ["demo:serde", "demo:cc (build)"])
        self.assertEqual(found[0]["path"], "Cargo.toml")
        self.assertEqual(found[0]["rule"], "unused-dependency")

    def test_json_format_matches_text_format(self):
        text = {f["fingerprint"] for f in df.parse_machete(read("machete.txt"))}
        js = {f["fingerprint"] for f in df.parse_machete(read("machete.json"))}
        self.assertEqual(text, js)

    def test_empty_json_object(self):
        self.assertEqual(df.parse_machete("{}"), [])

    def test_clean_run_has_no_findings(self):
        self.assertEqual(df.parse_machete("cargo-machete didn't find any unused dependencies. Good job!\nDone!\n"), [])


class ClippyTests(unittest.TestCase):
    def test_only_clippy_lints_and_deduped_across_lines(self):
        found = df.parse_clippy(read("clippy.jsonl"))
        self.assertEqual(sorted(f["rule"] for f in found), ["clippy::missing_const_for_fn", "clippy::use_self"])

    def test_fingerprint_ignores_line_numbers(self):
        a = df.parse_clippy(read("clippy.jsonl"))
        moved = read("clippy.jsonl").replace('"line_start":10', '"line_start":99')
        b = df.parse_clippy(moved)
        self.assertEqual({f["fingerprint"] for f in a}, {f["fingerprint"] for f in b})

    def test_garbage_lines_ignored(self):
        self.assertEqual(df.parse_clippy("nope\n\n{broken"), [])


class JscpdTests(unittest.TestCase):
    def test_duplicate_found_with_sorted_pair(self):
        found = df.parse_jscpd(read("jscpd-report.json"))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["path"], "src/a.rs <> src/b.rs")
        self.assertIn("16 duplicated lines", found[0]["detail"])

    def test_fingerprint_stable_when_lines_shift_and_files_swap(self):
        original = df.parse_jscpd(read("jscpd-report.json"))[0]["fingerprint"]
        data = json.loads(read("jscpd-report.json"))
        dup = data["duplicates"][0]
        dup["firstFile"], dup["secondFile"] = dup["secondFile"], dup["firstFile"]
        dup["firstFile"]["start"] = 500
        self.assertEqual(df.parse_jscpd(json.dumps(data))[0]["fingerprint"], original)

    def test_no_duplicates(self):
        self.assertEqual(df.parse_jscpd('{"statistics":{},"duplicates":[]}'), [])


class HotspotTests(unittest.TestCase):
    def test_hotspot_finding(self):
        found = df.parse_hotspots(read("hotspots.json"))
        self.assertEqual(found[0]["rule"], "churn-hotspot")
        self.assertEqual(found[0]["path"], "src/lib.rs")
        self.assertIn("12 commits", found[0]["detail"])


class OrderTests(unittest.TestCase):
    def test_collect_orders_by_actionability(self):
        found = df.collect(
            machete=FIX / "machete.txt", clippy=FIX / "clippy.jsonl",
            jscpd=FIX / "jscpd-report.json", hotspots=FIX / "hotspots.json",
        )
        priorities = [df.rule_priority(f["rule"]) for f in found]
        self.assertEqual(priorities, sorted(priorities))
        self.assertEqual(found[0]["rule"], "unused-dependency")
        self.assertEqual(found[-1]["rule"], "churn-hotspot")
        self.assertGreater(len({f["rule"] for f in found}), 3)

    def test_rule_priority_groups(self):
        order = ["unused-dependency", "clippy::use_self", "duplication", "churn-hotspot", "something-new"]
        self.assertEqual([df.rule_priority(r) for r in order], [0, 1, 2, 3, 4])


class FingerprintTests(unittest.TestCase):
    def test_depends_on_each_component(self):
        base = df.fingerprint("r", "p", "s")
        self.assertEqual(len(base), 64)
        self.assertEqual(base, df.fingerprint("r", "p", "s"))
        self.assertNotEqual(base, df.fingerprint("r2", "p", "s"))
        self.assertNotEqual(base, df.fingerprint("r", "p2", "s"))
        self.assertNotEqual(base, df.fingerprint("r", "p", "s2"))

    def test_separator_prevents_concatenation_collisions(self):
        self.assertNotEqual(df.fingerprint("ab", "c", ""), df.fingerprint("a", "bc", ""))


class MainTests(unittest.TestCase):
    def test_merges_everything_and_survives_missing_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "findings.json"
            code = df.main([
                "--machete", str(FIX / "machete.txt"), "--clippy", str(FIX / "clippy.jsonl"),
                "--jscpd", str(FIX / "jscpd-report.json"), "--hotspots", str(FIX / "hotspots.json"),
                "--output", str(out),
            ])
            self.assertEqual(code, 0)
            findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
            self.assertEqual(len(findings), 2 + 2 + 1 + 1)
            self.assertEqual(len({f["fingerprint"] for f in findings}), len(findings))
            for f in findings:
                self.assertEqual(set(f), {"fingerprint", "rule", "path", "symbol", "title", "detail", "source"})

            code = df.main(["--machete", str(Path(tmp) / "missing.txt"),
                            "--jscpd", str(FIX / "machete.txt"), "--output", str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["findings"], [])

    def test_missing_output_arg_is_usage_error(self):
        self.assertEqual(df.main([]), 2)


if __name__ == "__main__":
    unittest.main()
