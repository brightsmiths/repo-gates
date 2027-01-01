#!/usr/bin/env python3
"""File GitHub issues for debt findings, deduplicated by fingerprint.

Usage:
    report_debt_issues.py --findings FILE --repo OWNER/REPO [--max-new 5] [--stale-days 28]
                          [--label health:debt] [--gh gh] [--dry-run]

Behaviour:
  * Issues carrying the label, open or closed, are matched to findings by the fingerprint stored
    in their body as `<!-- debt-fingerprint: <hex> -->`.
  * A finding with a closed issue is skipped: closing an issue records that the debt was paid or
    accepted, so it is not filed again.
  * A finding with no issue gets a new issue, at most --max-new per run.
  * A finding whose issue is still open and whose newest debt comment (or creation, when there is
    none) is at least --stale-days old gets a reminder comment.
  * Issues are never closed.

GitHub is reached through the `gh` CLI. `run()` takes an injectable `gh` callable
(`gh(args: list[str]) -> str`) so tests never touch the network.

Every finding is validated before any gh call. Free text is made safe for GitHub: `@` is
followed by a zero-width space so the scan cannot mention users or teams, and fields are capped.

Exit codes: 0 success, 1 a gh call failed, 2 usage or input error (including a malformed finding).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

LABEL = "health:debt"
LABEL_COLOR = "fbca04"
REMINDER_MARKER = "<!-- debt-reminder -->"
_FP_RE = re.compile(r"<!--\s*debt-fingerprint:\s*([0-9a-f]{8,64})\s*-->")

Gh = Callable[[list], str]


class GhError(RuntimeError):
    pass


class FindingError(ValueError):
    """A finding is missing a field or has a field of the wrong shape."""


_FP_FULL = re.compile(r"[0-9a-f]{8,64}")
_FIELD_LIMITS = {
    "fingerprint": 64, "rule": 100, "path": 500, "title": 200, "detail": 4000, "source": 100,
}


def neutralise(text: str) -> str:
    """Stop `@user` and `@org/team` in free text from notifying anyone."""
    return text.replace("@", "@\u200b")


def validate_finding(finding: object) -> dict:
    if not isinstance(finding, dict):
        raise FindingError(f"finding is not an object: {finding!r:.80}")
    for key, limit in _FIELD_LIMITS.items():
        value = finding.get(key)
        if not isinstance(value, str) or not value:
            raise FindingError(f"finding has no usable `{key}`: {finding!r:.120}")
        if len(value) > limit:
            raise FindingError(f"finding `{key}` is longer than {limit} characters")
    if not _FP_FULL.fullmatch(finding["fingerprint"]):
        raise FindingError(f"finding fingerprint is not 8-64 lowercase hex: {finding['fingerprint']!r:.80}")
    return finding


def real_gh(binary: str = "gh") -> Gh:
    def call(args: list) -> str:
        result = subprocess.run(
            [binary, *args], capture_output=True, text=True, encoding="utf-8", check=False
        )
        if result.returncode != 0:
            raise GhError(f"gh {' '.join(args[:3])} failed: {result.stderr.strip()}")
        return result.stdout

    return call


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def extract_fingerprint(body: str | None) -> str | None:
    match = _FP_RE.search(body or "")
    return match.group(1) if match else None


def issue_title(finding: dict) -> str:
    title = neutralise(f"[debt] {finding['title']}")
    return title if len(title) <= 120 else title[:117] + "..."


def issue_body(finding: dict) -> str:
    return (
        f"{neutralise(finding['detail'])}\n\n"
        f"- Rule: `{neutralise(finding['rule'])}`\n"
        f"- Path: `{neutralise(finding['path'])}`\n"
        f"- Source: {neutralise(finding['source'])}\n\n"
        "Filed by the weekly debt scan. It comments here if the finding is still present after "
        "four weeks and never closes issues; close this one when the debt is paid or accepted.\n\n"
        f"<!-- debt-fingerprint: {finding['fingerprint']} -->\n"
    )


def last_activity(issue: dict) -> datetime:
    latest = parse_time(issue["createdAt"])
    for comment in issue.get("comments") or []:
        if REMINDER_MARKER in (comment.get("body") or ""):
            latest = max(latest, parse_time(comment["createdAt"]))
    return latest


def list_issues(gh: Gh, repo: str, label: str) -> list[dict]:
    """Open and closed issues with the label. A missing `state` is treated as open."""
    out = gh([
        "issue", "list", "--repo", repo, "--label", label, "--state", "all",
        "--limit", "1000", "--json", "number,body,createdAt,comments,state",
    ])
    return json.loads(out or "[]")


def run(
    findings: list[dict],
    repo: str,
    gh: Gh,
    now: datetime,
    max_new: int = 5,
    stale_days: int = 28,
    label: str = LABEL,
    dry_run: bool = False,
) -> dict[str, list]:
    """Reconcile findings with issues. Returns {"created": [...], "commented": [...], "skipped": [...]}."""
    findings = [validate_finding(f) for f in findings]
    result: dict[str, list] = {"created": [], "commented": [], "skipped": []}
    by_fp: dict[str, dict] = {}
    closed: set[str] = set()
    for issue in list_issues(gh, repo, label):
        fp = extract_fingerprint(issue.get("body"))
        if not fp:
            continue
        if str(issue.get("state", "OPEN")).upper() == "CLOSED":
            closed.add(fp)
        else:
            by_fp.setdefault(fp, issue)

    label_ready = False
    seen: set[str] = set()
    for finding in findings:
        fp = finding["fingerprint"]
        if fp in seen:
            continue
        seen.add(fp)
        issue = by_fp.get(fp)
        if issue is None and fp in closed:
            continue
        if issue is None:
            if len(result["created"]) >= max_new:
                result["skipped"].append(fp)
                continue
            if not dry_run:
                if not label_ready:
                    gh(["label", "create", label, "--repo", repo, "--color", LABEL_COLOR,
                        "--description", "Technical debt found by the weekly scan", "--force"])
                    label_ready = True
                gh(["issue", "create", "--repo", repo, "--title", issue_title(finding),
                    "--body", issue_body(finding), "--label", label])
            result["created"].append(fp)
        elif now - last_activity(issue) >= timedelta(days=stale_days):
            if not dry_run:
                gh(["issue", "comment", str(issue["number"]), "--repo", repo, "--body",
                    f"{REMINDER_MARKER}\nThis finding is still present after {stale_days} days "
                    f"(`{neutralise(finding['rule'])}` in `{neutralise(finding['path'])}`). Fix it, or close this issue "
                    "to record that the debt is accepted."])
            result["commented"].append(fp)
    return result


def main(argv: list[str] | None = None, gh: Gh | None = None, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--findings", type=Path, required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--max-new", type=int, default=5)
    parser.add_argument("--stale-days", type=int, default=28)
    parser.add_argument("--label", default=LABEL)
    parser.add_argument("--gh", default="gh", help="gh executable")
    parser.add_argument("--dry-run", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.max_new < 0 or args.stale_days < 1:
        print("error: --max-new must be >= 0 and --stale-days >= 1", file=sys.stderr)
        return 2
    try:
        findings = json.loads(args.findings.read_text(encoding="utf-8"))["findings"]
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: cannot read findings {args.findings}: {exc}", file=sys.stderr)
        return 2
    try:
        result = run(
            findings, args.repo, gh or real_gh(args.gh), now or datetime.now(timezone.utc),
            args.max_new, args.stale_days, args.label, args.dry_run,
        )
    except FindingError as exc:
        print(f"error: invalid finding in {args.findings}: {exc}", file=sys.stderr)
        return 2
    except (GhError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        f"created {len(result['created'])}, commented {len(result['commented'])}, "
        f"deferred {len(result['skipped'])} (over the --max-new cap)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
