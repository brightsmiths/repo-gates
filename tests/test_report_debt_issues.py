import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import report_debt_issues as rdi

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def finding(n):
    return {"fingerprint": f"{n:08x}", "rule": "r", "path": f"src/f{n}.rs", "symbol": "s",
            "title": f"Finding {n}", "detail": "detail", "source": "test"}


class FakeGh:
    def __init__(self, issues=None):
        self.issues = issues or []
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        if args[:2] == ["issue", "list"]:
            return json.dumps(self.issues)
        return ""

    def kinds(self, *prefix):
        return [c for c in self.calls if c[: len(prefix)] == list(prefix)]


def issue(number, fp, created_days_ago, comments=(), state="OPEN"):
    return {"number": number, "body": f"x\n<!-- debt-fingerprint: {fp} -->\n",
            "createdAt": iso(created_days_ago), "comments": list(comments), "state": state}


class ReportTests(unittest.TestCase):
    def test_creates_issue_with_fingerprint_and_label(self):
        gh = FakeGh()
        res = rdi.run([finding(1)], "o/r", gh, NOW)
        self.assertEqual(res["created"], ["00000001"])
        create = gh.kinds("issue", "create")[0]
        body = create[create.index("--body") + 1]
        self.assertIn("<!-- debt-fingerprint: 00000001 -->", body)
        self.assertEqual(create[create.index("--label") + 1], "health:debt")
        self.assertEqual(len(gh.kinds("label", "create")), 1)

    def test_existing_open_issue_is_not_duplicated(self):
        gh = FakeGh([issue(7, "00000001", 3)])
        res = rdi.run([finding(1)], "o/r", gh, NOW)
        self.assertEqual(res, {"created": [], "commented": [], "skipped": []})
        self.assertEqual(gh.kinds("issue", "create"), [])

    def test_caps_new_issues(self):
        gh = FakeGh()
        res = rdi.run([finding(n) for n in range(1, 9)], "o/r", gh, NOW, max_new=5)
        self.assertEqual(len(res["created"]), 5)
        self.assertEqual(len(res["skipped"]), 3)
        self.assertEqual(len(gh.kinds("issue", "create")), 5)

    def test_cap_is_configurable_and_zero_creates_nothing(self):
        gh = FakeGh()
        res = rdi.run([finding(1), finding(2)], "o/r", gh, NOW, max_new=1)
        self.assertEqual(len(res["created"]), 1)
        gh = FakeGh()
        self.assertEqual(rdi.run([finding(1)], "o/r", gh, NOW, max_new=0)["created"], [])

    def test_existing_issues_do_not_consume_the_cap(self):
        gh = FakeGh([issue(n, f"{n:08x}", 1) for n in range(1, 4)])
        res = rdi.run([finding(n) for n in range(1, 8)], "o/r", gh, NOW, max_new=5)
        self.assertEqual(len(res["created"]), 4)

    def test_comments_when_28_days_old(self):
        gh = FakeGh([issue(7, "00000001", 28)])
        res = rdi.run([finding(1)], "o/r", gh, NOW)
        self.assertEqual(res["commented"], ["00000001"])
        self.assertEqual(gh.kinds("issue", "comment")[0][2], "7")

    def test_no_comment_at_27_days(self):
        gh = FakeGh([issue(7, "00000001", 27)])
        self.assertEqual(rdi.run([finding(1)], "o/r", gh, NOW)["commented"], [])

    def test_recent_reminder_suppresses_comment(self):
        reminder = {"body": rdi.REMINDER_MARKER + "\nstill here", "createdAt": iso(5)}
        gh = FakeGh([issue(7, "00000001", 100, [reminder])])
        self.assertEqual(rdi.run([finding(1)], "o/r", gh, NOW)["commented"], [])

    def test_old_reminder_allows_another_and_other_comments_are_ignored(self):
        old = {"body": rdi.REMINDER_MARKER, "createdAt": iso(30)}
        human = {"body": "thanks, will look", "createdAt": iso(2)}
        gh = FakeGh([issue(7, "00000001", 100, [old, human])])
        self.assertEqual(rdi.run([finding(1)], "o/r", gh, NOW)["commented"], ["00000001"])

    def test_never_closes_and_resolved_findings_are_left_alone(self):
        gh = FakeGh([issue(7, "deadbeef", 400)])
        rdi.run([finding(1)], "o/r", gh, NOW)
        self.assertEqual(gh.kinds("issue", "close"), [])
        self.assertEqual(gh.kinds("issue", "comment"), [])
        self.assertTrue(all(c[0] in ("issue", "label") for c in gh.calls))

    def test_duplicate_findings_in_input_create_one_issue(self):
        gh = FakeGh()
        self.assertEqual(len(rdi.run([finding(1), finding(1)], "o/r", gh, NOW)["created"]), 1)

    def test_dry_run_makes_no_writes(self):
        gh = FakeGh([issue(7, "00000002", 90)])
        res = rdi.run([finding(1), finding(2)], "o/r", gh, NOW, dry_run=True)
        self.assertEqual(len(res["created"]), 1)
        self.assertEqual(len(res["commented"]), 1)
        self.assertEqual([c[:2] for c in gh.calls], [["issue", "list"]])

    def test_list_uses_label_and_all_states(self):
        gh = FakeGh()
        rdi.run([], "o/r", gh, NOW)
        call = gh.calls[0]
        self.assertEqual(call[call.index("--label") + 1], "health:debt")
        self.assertEqual(call[call.index("--state") + 1], "all")

    def test_closed_issue_suppresses_a_new_one(self):
        gh = FakeGh([issue(7, "00000001", 90, state="CLOSED")])
        res = rdi.run([finding(1)], "o/r", gh, NOW)
        self.assertEqual(res, {"created": [], "commented": [], "skipped": []})
        self.assertEqual(gh.kinds("issue", "create"), [])
        self.assertEqual(gh.kinds("issue", "comment"), [])

    def test_open_issue_wins_over_a_closed_one_with_the_same_fingerprint(self):
        gh = FakeGh([issue(7, "00000001", 90, state="CLOSED"), issue(8, "00000001", 40)])
        res = rdi.run([finding(1)], "o/r", gh, NOW)
        self.assertEqual(res["commented"], ["00000001"])
        self.assertEqual(gh.kinds("issue", "comment")[0][2], "8")

    def test_closed_issues_do_not_consume_the_cap(self):
        gh = FakeGh([issue(7, "00000001", 90, state="CLOSED")])
        res = rdi.run([finding(1), finding(2)], "o/r", gh, NOW, max_new=1)
        self.assertEqual(res["created"], ["00000002"])

    def test_malformed_findings_fail_before_any_gh_call(self):
        bad = [
            {"rule": "r"},
            {**finding(1), "fingerprint": "XYZ"},
            {**finding(1), "title": ""},
            {**finding(1), "detail": "d" * 5000},
            "not an object",
        ]
        for item in bad:
            gh = FakeGh()
            with self.assertRaises(rdi.FindingError):
                rdi.run([finding(2), item], "o/r", gh, NOW)
            self.assertEqual(gh.calls, [])

    def test_mentions_are_neutralised(self):
        f = {**finding(1), "title": "ping @octocat", "detail": "cc @org/team", "path": "src/@x.rs"}
        gh = FakeGh()
        rdi.run([f], "o/r", gh, NOW)
        create = gh.kinds("issue", "create")[0]
        title, body = create[create.index("--title") + 1], create[create.index("--body") + 1]
        for text in (title, body):
            self.assertNotRegex(text, r"@(?!\u200b)")
        self.assertIn("@\u200boctocat", title)

    def test_fingerprint_extraction(self):
        self.assertEqual(rdi.extract_fingerprint("a <!--  debt-fingerprint: abcdef12  --> b"), "abcdef12")
        self.assertIsNone(rdi.extract_fingerprint("nothing"))
        self.assertIsNone(rdi.extract_fingerprint(None))

    def test_long_titles_truncated(self):
        f = finding(1)
        f["title"] = "x" * 300
        self.assertLessEqual(len(rdi.issue_title(f)), 120)


class MainTests(unittest.TestCase):
    def write(self, tmp, findings):
        p = Path(tmp) / "findings.json"
        p.write_text(json.dumps({"findings": findings}), encoding="utf-8")
        return str(p)

    def test_main_with_fake_gh(self):
        with tempfile.TemporaryDirectory() as tmp:
            gh = FakeGh()
            code = rdi.main(["--findings", self.write(tmp, [finding(1), finding(2)]),
                             "--repo", "o/r", "--max-new", "1"], gh=gh, now=NOW)
            self.assertEqual(code, 0)
            self.assertEqual(len(gh.kinds("issue", "create")), 1)

    def test_main_malformed_finding_exits_2_without_gh_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, [{"rule": "r"}])
            gh = FakeGh()
            self.assertEqual(rdi.main(["--findings", str(path), "--repo", "o/r"], gh=gh, now=NOW), 2)
            self.assertEqual(gh.calls, [])

    def test_main_gh_failure_exits_1(self):
        def boom(args):
            raise rdi.GhError("nope")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(rdi.main(["--findings", self.write(tmp, []), "--repo", "o/r"], gh=boom), 1)

    def test_main_usage_errors_exit_2(self):
        self.assertEqual(rdi.main([]), 2)
        self.assertEqual(rdi.main(["--findings", "missing.json", "--repo", "o/r"], gh=FakeGh()), 2)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(rdi.main(["--findings", self.write(tmp, []), "--repo", "o/r",
                                       "--max-new", "-1"], gh=FakeGh()), 2)


if __name__ == "__main__":
    unittest.main()
