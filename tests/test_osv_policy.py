"""Tests for osv_policy.py. Run from the repo root:

    python -m unittest discover -s .github/scripts/tests -t .github/scripts -v
"""

from __future__ import annotations

import contextlib
import datetime as dt
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import osv_policy  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "osv"

NO_EXCEPTIONS = "# no exceptions\n"


def exception_toml(
    ident: str = "RUSTSEC-2022-0013",
    added: str = "2026-12-01",
    expires: str = "2026-12-10",
    extra: str = "",
) -> str:
    return (
        "[[exception]]\n"
        f'id = "{ident}"\n'
        'reason = "Not reachable from our API."\n'
        'issue = "https://github.com/example/repo/issues/1"\n'
        f"added = {added}\n"
        f"expires = {expires}\n"
        f"{extra}"
    )


class Run:
    def __init__(self, code: int, out: str, summary: str, report: str) -> None:
        self.code, self.out, self.summary, self.report = code, out, summary, report


class OsvPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def run_gate(self, fixture: str, exceptions: str = NO_EXCEPTIONS, today: str = "2026-12-06") -> Run:
        results = FIXTURES / fixture
        exc_path = self.tmp / "exceptions.toml"
        exc_path.write_text(exceptions, encoding="utf-8")
        summary, report = self.tmp / "summary.md", self.tmp / "report.md"
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = osv_policy.main(
                [
                    "--results", str(results),
                    "--exceptions", str(exc_path),
                    "--summary", str(summary),
                    "--report", str(report),
                    "--today", today,
                ]
            )
        read = lambda p: p.read_text(encoding="utf-8") if p.exists() else ""  # noqa: E731
        return Run(code, buffer.getvalue(), read(summary), read(report))

    def test_clean_passes_with_clean_row(self) -> None:
        run = self.run_gate("clean.json")
        self.assertEqual(run.code, 0)
        self.assertIn("clean", run.summary)

    def test_fixable_fails(self) -> None:
        run = self.run_gate("fixable.json")
        self.assertEqual(run.code, 1)
        self.assertIn("FAIL", run.summary)
        self.assertIn("regex@1.5.1", run.summary)
        self.assertIn("1.5.5", run.summary)
        self.assertIn("::error", run.out)

    def test_fixable_with_valid_exception_passes(self) -> None:
        run = self.run_gate("fixable.json", exception_toml())
        self.assertEqual(run.code, 0)
        self.assertIn("EXCEPTED", run.summary)
        self.assertNotIn("stale", run.out.lower())

    def test_exception_matches_any_alias(self) -> None:
        for alias in ("GHSA-m5pq-gvj9-9vr8", "CVE-2022-24713"):
            with self.subTest(alias=alias):
                self.assertEqual(self.run_gate("fixable.json", exception_toml(ident=alias)).code, 0)

    def test_alias_grouping_dedupes(self) -> None:
        run = self.run_gate("fixable.json")
        rows = [line for line in run.summary.splitlines() if "regex@1.5.1" in line]
        self.assertEqual(len(rows), 1)
        self.assertIn("GHSA-m5pq-gvj9-9vr8", rows[0])
        self.assertIn("RUSTSEC-2022-0013", rows[0])

    def test_installed_version_above_fix_passes(self) -> None:
        run = self.run_gate("not_affected.json")
        self.assertEqual(run.code, 0)
        self.assertIn("clean", run.summary)

    def test_unfixable_young_warns_with_blocking_date(self) -> None:
        run = self.run_gate("unfixable.json", today="2024-09-04")
        self.assertEqual(run.code, 0)
        self.assertIn("WARN", run.summary)
        self.assertIn("Becomes blocking on 2024-09-15", run.summary)
        self.assertIn("::warning", run.out)

    def test_unfixable_old_fails(self) -> None:
        run = self.run_gate("unfixable.json", today="2024-09-15")
        self.assertEqual(run.code, 1)
        self.assertIn("FAIL", run.summary)

    def test_unfixable_boundary_day_13_warns_day_14_fails(self) -> None:
        self.assertEqual(self.run_gate("unfixable.json", today="2024-09-14").code, 0)
        self.assertEqual(self.run_gate("unfixable.json", today="2024-09-15").code, 1)

    def test_informational_is_unfixable(self) -> None:
        run = self.run_gate("unfixable.json", today="2024-09-04")
        self.assertIn("informational (unmaintained)", run.summary)
        self.assertNotIn("fix available", run.summary)

    def test_plain_unfixable_without_informational_marker(self) -> None:
        self.assertEqual(self.run_gate("unfixable_plain.json", today="2023-11-25").code, 0)
        self.assertEqual(self.run_gate("unfixable_plain.json", today="2023-12-10").code, 1)

    def test_unfixable_old_with_valid_exception_passes(self) -> None:
        toml = exception_toml(ident="RUSTSEC-2024-0384", added="2026-12-01", expires="2026-12-10")
        run = self.run_gate("unfixable.json", toml, today="2026-12-06")
        self.assertEqual(run.code, 0)
        self.assertIn("EXCEPTED", run.summary)

    def test_exception_longer_than_14_days_rejected(self) -> None:
        run = self.run_gate("fixable.json", exception_toml(added="2026-12-01", expires="2026-12-16"))
        self.assertEqual(run.code, 1)
        self.assertIn("::error title=Invalid security exception", run.out)
        self.assertIn("14 days", run.out)

    def test_exception_exactly_14_days_accepted(self) -> None:
        run = self.run_gate("fixable.json", exception_toml(added="2026-12-01", expires="2026-12-15"))
        self.assertEqual(run.code, 0)

    def test_expired_exception_fails(self) -> None:
        run = self.run_gate("fixable.json", exception_toml(added="2026-11-20", expires="2026-12-04"))
        self.assertEqual(run.code, 1)
        self.assertIn("expired on 2026-12-04", run.out)

    def test_exception_expiring_today_is_valid(self) -> None:
        run = self.run_gate("fixable.json", exception_toml(added="2026-11-30", expires="2026-12-06"))
        self.assertEqual(run.code, 0)

    def test_exception_missing_field_rejected(self) -> None:
        toml = '[[exception]]\nid = "RUSTSEC-2022-0013"\nreason = "x"\nadded = 2026-12-01\nexpires = 2026-12-05\n'
        run = self.run_gate("fixable.json", toml)
        self.assertEqual(run.code, 1)
        self.assertIn("missing required field(s): issue", run.out)

    def test_exception_with_future_added_date_rejected(self) -> None:
        # added/expires 9 days apart but years ahead: without the check this would last years.
        run = self.run_gate("fixable.json", exception_toml(added="2030-01-01", expires="2030-01-10"))
        self.assertEqual(run.code, 1)
        self.assertIn("is in the future", run.out)

    def test_two_exceptions_for_one_advisory_are_both_used(self) -> None:
        toml = exception_toml(ident="RUSTSEC-2022-0013") + "\n" + exception_toml(ident="CVE-2022-24713")
        run = self.run_gate("fixable.json", toml)
        self.assertEqual(run.code, 0)
        self.assertNotIn("Stale security exception", run.out)

    def test_annotation_data_is_escaped(self) -> None:
        line = osv_policy._annotation("error", "T", "a%b\r\n::error::injected")
        self.assertEqual(line, "::error title=T::a%25b%0D%0A::error::injected")
        self.assertEqual(line.count("\n"), 0)

    def test_newline_in_exception_reason_does_not_break_annotations_or_table(self) -> None:
        toml = exception_toml().replace(
            'reason = "Not reachable from our API."', 'reason = """Line one.\n::error::forged"""'
        )
        run = self.run_gate("fixable.json", toml)
        self.assertEqual(run.code, 0)
        self.assertNotIn("\n::error::forged", run.out)
        row = next(line for line in run.summary.splitlines() if "regex@1.5.1" in line)
        self.assertIn("Line one. ::error::forged", row)

    def test_stale_exception_warns_but_passes(self) -> None:
        run = self.run_gate("clean.json", exception_toml(ident="RUSTSEC-2099-0001"))
        self.assertEqual(run.code, 0)
        self.assertIn("::warning title=Stale security exception", run.out)
        self.assertIn("RUSTSEC-2099-0001", run.summary)

    def test_missing_results_file_exits_2(self) -> None:
        run = self.run_gate("does-not-exist.json")
        self.assertEqual(run.code, 2)
        self.assertIn("gate not working", run.out)
        self.assertIn("Gate not working", run.report)

    def test_unparseable_results_exits_2(self) -> None:
        run = self.run_gate("truncated.json")
        self.assertEqual(run.code, 2)
        self.assertIn("gate not working", run.out)

    def test_wrong_shape_exits_2(self) -> None:
        path = self.tmp / "wrong.json"
        path.write_text(json.dumps({"foo": []}), encoding="utf-8")
        exc = self.tmp / "e.toml"
        exc.write_text(NO_EXCEPTIONS, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            code = osv_policy.main(["--results", str(path), "--exceptions", str(exc)])
        self.assertEqual(code, 2)

    def test_unreadable_exceptions_file_exits_2(self) -> None:
        run = self.run_gate("clean.json", "this is [not toml")
        self.assertEqual(run.code, 2)

    def test_today_pinning_changes_verdict(self) -> None:
        self.assertEqual(self.run_gate("unfixable.json", today="2024-09-02").code, 0)
        self.assertEqual(self.run_gate("unfixable.json", today="2030-01-01").code, 1)

    def test_error_path_emits_a_single_escaped_command(self) -> None:
        path = self.tmp / "bad.json"
        path.write_text("{", encoding="utf-8")
        exc = self.tmp / "e.toml"
        exc.write_text(NO_EXCEPTIONS, encoding="utf-8")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = osv_policy.main(["--results", str(path), "--exceptions", str(exc)])
        self.assertEqual(code, 2)
        self.assertEqual(len(buffer.getvalue().splitlines()), 1)

    def test_annotation_escapes_title_and_message(self) -> None:
        line = osv_policy._annotation("error", "a:b,c\n::notice", "x%y\r\n::error::z")
        self.assertEqual(line, "::error title=a%3Ab%2Cc%0A%3A%3Anotice::x%25y%0D%0A::error::z")

    def test_summary_is_appended_and_report_overwritten(self) -> None:
        (self.tmp / "summary.md").write_text("existing\n", encoding="utf-8")
        run = self.run_gate("clean.json")
        self.assertTrue(run.summary.startswith("existing\n"))
        self.assertTrue(run.report.startswith("## Dependency advisory gate"))


class VersionTests(unittest.TestCase):
    def lt(self, a: str, b: str) -> bool:
        ka, kb = osv_policy.parse_version(a), osv_policy.parse_version(b)
        assert ka is not None and kb is not None
        return ka < kb

    def test_numeric_not_lexical(self) -> None:
        self.assertTrue(self.lt("1.9.0", "1.10.0"))

    def test_prerelease_ordering(self) -> None:
        chain = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                 "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
        for lower, higher in zip(chain, chain[1:]):
            with self.subTest(lower=lower, higher=higher):
                self.assertTrue(self.lt(lower, higher))

    def test_rustsec_lowest_version_marker(self) -> None:
        self.assertTrue(self.lt("0.0.0-0", "0.0.0"))

    def test_build_metadata_ignored(self) -> None:
        self.assertEqual(osv_policy.parse_version("1.2.3+abc"), osv_policy.parse_version("1.2.3"))

    def test_garbage_is_none(self) -> None:
        self.assertIsNone(osv_policy.parse_version("not-a-version"))

    def test_explicit_versions_list_counts(self) -> None:
        entry = {"versions": ["2.0.0"], "ranges": [{"type": "SEMVER", "events": [{"introduced": "9.0.0"}, {"fixed": "9.1.0"}]}]}
        result = osv_policy.evaluate_entry(entry, "2.0.0")
        assert result is not None
        self.assertTrue(result.affected)
        self.assertEqual(result.fixed_in, ["9.1.0"])
        other = osv_policy.evaluate_entry(entry, "2.0.1")
        assert other is not None
        self.assertFalse(other.affected)

    def test_last_affected_is_inclusive_and_not_a_fix(self) -> None:
        entry = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.4.0"}]}]}
        hit = osv_policy.evaluate_entry(entry, "1.4.0")
        assert hit is not None
        self.assertTrue(hit.affected)
        self.assertEqual(hit.fixed_in, [])
        miss = osv_policy.evaluate_entry(entry, "1.4.1")
        assert miss is not None
        self.assertFalse(miss.affected)

    def test_fix_only_counts_for_the_containing_range(self) -> None:
        entry = {"ranges": [{"type": "SEMVER", "events": [
            {"introduced": "0.0.0-0"}, {"fixed": "0.5.0"}, {"introduced": "1.0.0"}]}]}
        result = osv_policy.evaluate_entry(entry, "1.2.0")
        assert result is not None
        self.assertTrue(result.affected)
        self.assertEqual(result.fixed_in, [])


if __name__ == "__main__":
    unittest.main()
