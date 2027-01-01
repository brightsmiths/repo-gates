#!/usr/bin/env python3
"""Dependency advisory gate for osv-scanner (v2) JSON results.

Policy
------
Every advisory that affects the exact package version in the lockfile is judged on its own
(aliases such as RUSTSEC, GHSA and CVE ids that osv groups together count as one advisory):

* Fixable: the affected range that contains the installed version ends in a ``fixed`` event.
  The fix is one upgrade away, so there is no reason to ship the vulnerable version. -> FAIL.
* Unfixable: no fix exists (this includes RustSec ``informational`` advisories such as
  ``unmaintained`` and ``unsound``). A brand-new advisory is not the author's fault and a fix
  may still be on its way, so it only warns while it is younger than 14 days since it was
  published. After that it fails, because "no fix" must not become "ignored forever". -> WARN,
  then FAIL.
* Exceptions live in ``.github/security-exceptions.toml`` and are the only way past a FAIL.
  They are maintainer-owned, need a tracking issue, and expire at most 14 days after they were
  added, so a waiver has to be renewed deliberately and never silently rots.

Applying the rules to the specific package and version (and not "a fixed event exists
somewhere in the advisory") avoids the old bug where an advisory fixed in a newer major line
was treated as fixable for a version that is not affected, or for a line that never gets a fix.

Exit codes: 0 pass (warnings allowed), 1 at least one FAIL, 2 the gate could not run
(missing or unparseable input). Exit 2 fails closed: "gate not working" is never a pass.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

GRACE_DAYS = 14
MAX_EXCEPTION_DAYS = 14
EXCEPTION_FIELDS = ("id", "reason", "issue", "added", "expires")

FAIL = "FAIL"
WARN = "WARN"
EXCEPTED = "EXCEPTED"


class GateError(Exception):
    """The gate could not evaluate its input (exit code 2)."""


# --------------------------------------------------------------------------------------
# Version handling (semver, as used by crates.io)
# --------------------------------------------------------------------------------------

VersionKey = tuple[tuple[int, ...], int, tuple[tuple[int, int, str], ...]]


def parse_version(text: str) -> VersionKey | None:
    """Parse a semver string into a sortable key, or return None if it is not semver-like.

    Pre-releases sort below the release (1.0.0-rc.1 < 1.0.0); numeric identifiers sort below
    alphanumeric ones; a shorter identifier list sorts below a longer one with the same prefix.
    Build metadata is ignored.
    """
    if not isinstance(text, str):
        return None
    raw = text.strip().lstrip("vV").split("+", 1)[0]
    core_text, _, pre_text = raw.partition("-")
    parts = core_text.split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
        return None
    core = tuple(int(p) for p in parts)
    core = core + (0,) * (3 - len(core)) if len(core) < 3 else core
    if not pre_text:
        return (core, 1, ())
    idents: list[tuple[int, int, str]] = []
    for ident in pre_text.split("."):
        if ident == "":
            return None
        idents.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
    return (core, 0, tuple(idents))


@dataclass(frozen=True)
class Interval:
    """One affected interval taken from an OSV range."""

    start: VersionKey | None  # None = from the lowest version
    end: VersionKey | None  # None = open ended
    end_kind: str  # "fixed", "last_affected", "limit" or "" (open)
    end_text: str

    def contains(self, version: VersionKey) -> bool:
        if self.start is not None and version < self.start:
            return False
        if self.end is None:
            return True
        if self.end_kind == "last_affected":
            return version <= self.end
        return version < self.end


def _intervals(events: Iterable[dict[str, Any]]) -> list[Interval]:
    parsed: list[tuple[VersionKey | None, int, str, str]] = []
    for event in events:
        for kind in ("introduced", "fixed", "last_affected", "limit"):
            if kind not in event:
                continue
            text = str(event[kind])
            if kind == "introduced" and text in ("0", "0.0.0"):
                key: VersionKey | None = None
            else:
                key = parse_version(text)
                if key is None:
                    raise ValueError(f"unparseable {kind} version {text!r}")
            parsed.append((key, 0 if kind == "introduced" else 1, kind, text))
    parsed.sort(key=lambda item: (item[0] is not None, item[0] or ((), 0, ()), item[1]))
    result: list[Interval] = []
    start: VersionKey | None = None
    open_interval = False
    for key, _, kind, text in parsed:
        if kind == "introduced":
            start, open_interval = key, True
        elif open_interval:
            result.append(Interval(start, key, kind, text))
            open_interval = False
    if open_interval:
        result.append(Interval(start, None, "", ""))
    return result


@dataclass
class EntryResult:
    affected: bool
    fixed_in: list[str] = field(default_factory=list)


def evaluate_entry(entry: dict[str, Any], installed: str) -> EntryResult | None:
    """Judge one ``affected[]`` entry for one installed version.

    Returns None when the entry cannot be evaluated (unparseable data), so the caller can fail
    closed by treating the package as affected.
    """
    version = parse_version(installed)
    listed = [str(v) for v in entry.get("versions") or []]
    affected = installed in listed
    fixed_in: list[str] = []
    if version is None and not affected:
        return None
    for rng in entry.get("ranges") or []:
        if rng.get("type") == "GIT":
            continue
        try:
            intervals = _intervals(rng.get("events") or [])
        except ValueError:
            return None
        for interval in intervals:
            if version is not None and interval.contains(version):
                affected = True
                if interval.end_kind == "fixed":
                    fixed_in.append(interval.end_text)
        if affected and not fixed_in and version is not None:
            # Reached only when the installed version is affected through the explicit `versions`
            # list but no range containing it ends in a fix. A `fixed` event above the installed
            # version in any range of this entry is still an upgrade path, so it counts as fixable.
            # Covered by `test_explicit_versions_list_counts`.
            for interval in intervals:
                if interval.end_kind == "fixed" and interval.end is not None and interval.end > version:
                    if installed in listed:
                        fixed_in.append(interval.end_text)
    return EntryResult(affected, fixed_in)


# --------------------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------------------


@dataclass
class Finding:
    package: str
    version: str
    ids: list[str]
    aliases: set[str]
    published: dt.date | None
    severity: str
    fixed_in: str | None
    informational: str | None
    verdict: str = ""
    reason: str = ""
    blocking_on: dt.date | None = None
    exception_id: str | None = None

    @property
    def label(self) -> str:
        return ", ".join(self.ids)

    @property
    def annotation(self) -> str:
        return f"{self.label} in {self.package}@{self.version}"


def _parse_date(value: Any) -> dt.date | None:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str) and len(value) >= 10:
        try:
            return dt.date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, item: str) -> str:
        self.parent.setdefault(item, item)
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, a: str, b: str) -> None:
        self.parent[self.find(a)] = self.find(b)


def _advisory_groups(package_entry: dict[str, Any]) -> list[tuple[list[str], set[str], list[dict[str, Any]], dict[str, Any]]]:
    """Group a package's vulnerabilities by alias: (ids, aliases, records, osv group)."""
    records = [v for v in package_entry.get("vulnerabilities") or [] if isinstance(v, dict) and v.get("id")]
    uf = _UnionFind()
    for record in records:
        uf.find(record["id"])
        for alias in record.get("aliases") or []:
            uf.union(record["id"], alias)
    osv_groups = [g for g in package_entry.get("groups") or [] if isinstance(g, dict)]
    for group in osv_groups:
        ids = [i for i in group.get("ids") or [] if isinstance(i, str)]
        for other in ids[1:]:
            uf.union(ids[0], other)
        for alias in group.get("aliases") or []:
            if ids:
                uf.union(ids[0], alias)
    components: dict[str, dict[str, Any]] = {}
    for record in records:
        root = uf.find(record["id"])
        comp = components.setdefault(root, {"ids": [], "aliases": set(), "records": [], "group": {}})
        if record["id"] not in comp["ids"]:
            comp["ids"].append(record["id"])
        comp["aliases"].update(record.get("aliases") or [])
        comp["records"].append(record)
    for group in osv_groups:
        ids = [i for i in group.get("ids") or [] if isinstance(i, str)]
        if ids and uf.find(ids[0]) in components:
            comp = components[uf.find(ids[0])]
            comp["group"] = group
            comp["aliases"].update(a for a in group.get("aliases") or [] if isinstance(a, str))
    out = []
    for comp in components.values():
        ids = sorted(comp["ids"])
        aliases = {a for a in comp["aliases"] if a not in ids}
        out.append((ids, aliases, comp["records"], comp["group"]))
    return out


def _informational(record: dict[str, Any], entry: dict[str, Any] | None) -> str | None:
    """RustSec marks unmaintained/unsound advisories with ``informational`` in either place."""
    candidates = [(record.get("database_specific") or {})]
    if entry is not None:
        candidates.append(entry.get("database_specific") or {})
    for spec in candidates:
        value = spec.get("informational")
        if value:
            return str(value)
    return None


def _severity(group: dict[str, Any], records: list[dict[str, Any]]) -> str:
    if group.get("max_severity"):
        return str(group["max_severity"])
    for record in records:
        value = (record.get("database_specific") or {}).get("severity")
        if value:
            return str(value)
    return "-"


def collect_findings(data: Any) -> list[Finding]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise GateError("results JSON has no 'results' list; this is not osv-scanner v2 output")
    findings: dict[tuple[str, str, tuple[str, ...]], Finding] = {}
    for result in data["results"]:
        for package_entry in (result or {}).get("packages") or []:
            package = package_entry.get("package") or {}
            name, version = package.get("name"), package.get("version")
            if not name or not version:
                raise GateError(f"package entry without name or version: {package!r}")
            ecosystem = package.get("ecosystem")
            for ids, aliases, records, group in _advisory_groups(package_entry):
                finding = _judge_group(str(name), str(version), ecosystem, ids, aliases, records, group)
                if finding is not None:
                    findings.setdefault((finding.package, finding.version, tuple(finding.ids)), finding)
    return sorted(findings.values(), key=lambda f: (f.package, f.version, f.ids))


def _judge_group(
    name: str,
    version: str,
    ecosystem: str | None,
    ids: list[str],
    aliases: set[str],
    records: list[dict[str, Any]],
    group: dict[str, Any],
) -> Finding | None:
    any_affected = False
    fixed: list[str] = []
    informational: str | None = None
    published: list[dt.date] = []
    for record in records:
        date = _parse_date(record.get("published"))
        if date is not None:
            published.append(date)
        entries = [
            e
            for e in record.get("affected") or []
            if isinstance(e, dict)
            and str((e.get("package") or {}).get("name", "")).lower() == name.lower()
            and (ecosystem is None or not (e.get("package") or {}).get("ecosystem") or e["package"]["ecosystem"] == ecosystem)
        ]
        informational = informational or _informational(record, entries[0] if entries else None)
        if not entries:
            any_affected = True  # osv-scanner matched it but we cannot see why: fail closed
            continue
        for entry in entries:
            informational = informational or _informational(record, entry)
            outcome = evaluate_entry(entry, version)
            if outcome is None or outcome.affected:
                any_affected = True
                if outcome is not None:
                    fixed.extend(outcome.fixed_in)
    if not any_affected:
        return None
    fixed_sorted = sorted(fixed, key=lambda t: parse_version(t) or ((), 0, ()))
    return Finding(
        package=name,
        version=version,
        ids=ids,
        aliases=aliases,
        published=min(published) if published else None,
        severity=_severity(group, records),
        fixed_in=fixed_sorted[0] if fixed_sorted else None,
        informational=informational,
    )


# --------------------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------------------


@dataclass
class SecurityException:
    id: str
    reason: str
    issue: str
    added: dt.date
    expires: dt.date
    used: bool = False


def load_exceptions(path: Path, today: dt.date) -> tuple[list[SecurityException], list[str]]:
    """Return (valid exceptions, error messages for invalid ones)."""
    try:
        with path.open("rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise GateError(f"cannot read exceptions file {path}: {exc}") from exc
    entries = raw.get("exception", [])
    if not isinstance(entries, list):
        raise GateError(f"{path}: 'exception' must be an array of tables ([[exception]])")
    valid: list[SecurityException] = []
    errors: list[str] = []
    for index, entry in enumerate(entries, start=1):
        label = f"exception #{index} ({entry.get('id', '?') if isinstance(entry, dict) else '?'})"
        if not isinstance(entry, dict):
            errors.append(f"{label} is not a table")
            continue
        missing = [f for f in EXCEPTION_FIELDS if entry.get(f) in (None, "")]
        if missing:
            errors.append(f"{label} is missing required field(s): {', '.join(missing)}; ignored")
            continue
        added, expires = _parse_date(entry["added"]), _parse_date(entry["expires"])
        if added is None or expires is None or isinstance(entry["added"], str) or isinstance(entry["expires"], str):
            errors.append(f"{label}: 'added' and 'expires' must be TOML dates (YYYY-MM-DD); ignored")
            continue
        if not all(isinstance(entry[f], str) for f in ("id", "reason", "issue")):
            errors.append(f"{label}: id, reason and issue must be strings; ignored")
            continue
        if not entry["issue"].startswith(("https://", "http://")):
            errors.append(f"{label}: 'issue' must be a URL; ignored")
            continue
        if (expires - added).days > MAX_EXCEPTION_DAYS or expires < added:
            errors.append(
                f"{label}: expires ({expires}) must be 0 to {MAX_EXCEPTION_DAYS} days after added ({added}); ignored"
            )
            continue
        if added > today:
            # A future `added` date would let an exception outlive the 14-day cap.
            errors.append(f"{label}: added ({added}) is in the future; ignored")
            continue
        if expires < today:
            errors.append(f"{label} expired on {expires}; ignored. Fix the dependency or renew it with a new tracking decision")
            continue
        valid.append(SecurityException(entry["id"], entry["reason"], entry["issue"], added, expires))
    return valid, errors


# --------------------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------------------


def apply_policy(findings: list[Finding], exceptions: list[SecurityException], today: dt.date) -> None:
    for finding in findings:
        names = set(finding.ids) | finding.aliases
        if finding.fixed_in and not finding.informational:
            verdict, reason = FAIL, f"fix available: upgrade to {finding.fixed_in} or later"
        else:
            why = f"informational ({finding.informational}), no fix" if finding.informational else "no fix available"
            if finding.published is None:
                verdict, reason = FAIL, f"{why}; publication date unknown, treated as older than {GRACE_DAYS} days"
            else:
                age = (today - finding.published).days
                blocking = finding.published + dt.timedelta(days=GRACE_DAYS)
                if age < GRACE_DAYS:
                    verdict = WARN
                    reason = f"{why}; published {finding.published} ({age} days ago)"
                    finding.blocking_on = blocking
                else:
                    verdict = FAIL
                    reason = f"{why}; published {finding.published} ({age} days ago, limit {GRACE_DAYS})"
        matches = [e for e in exceptions if e.id in names]
        for e in matches:
            # Every exception covering this advisory (under any alias) counts as used, so none of
            # them is reported as stale.
            e.used = True
        match = matches[0] if matches else None
        if match is not None:
            verdict, reason = EXCEPTED, f"{reason}. Excepted until {match.expires}: {match.reason} ({match.issue})"
            finding.exception_id = match.id
        finding.verdict, finding.reason = verdict, reason


def render_markdown(findings: list[Finding], notes: list[str]) -> str:
    lines = ["## Dependency advisory gate", ""]
    if not findings:
        lines += ["| Advisory | Package | Severity | Fixed in | Verdict | Reason |", "| --- | --- | --- | --- | --- | --- |"]
        lines.append("| none | - | - | - | clean | No known advisories affect the locked dependencies. |")
    else:
        lines += ["| Advisory | Package | Severity | Fixed in | Verdict | Reason |", "| --- | --- | --- | --- | --- | --- |"]
        for f in findings:
            reason = f.reason
            if f.verdict == WARN and f.blocking_on is not None:
                reason += f". Becomes blocking on {f.blocking_on}"
            cells = [f.label, f"{f.package}@{f.version}", f.severity, f.fixed_in or "-", f.verdict, reason]
            lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    if notes:
        lines += ["", "### Notes", ""] + [f"- {n}" for n in notes]
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    """Make text safe for one Markdown table cell: escape pipes and fold line breaks."""
    return " ".join(text.replace("|", "\\|").splitlines())


def _annotation(level: str, title: str, message: str) -> str:
    """Format a GitHub workflow command with its data escaped.

    Advisory ids and package names come from external data. Escaping `%`, CR and LF stops a
    value from ending the command early and starting a second, injected command.
    """
    data = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    head = title.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    head = head.replace(":", "%3A").replace(",", "%2C")
    return f"::{level} title={head}::{data}"


def _write(path: str | None, text: str, append: bool) -> None:
    if not path:
        return
    with open(path, "a" if append else "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def evaluate(results_path: Path, exceptions_path: Path, today: dt.date) -> tuple[int, str, list[str]]:
    """Run the gate; return (exit code, markdown, annotation lines)."""
    try:
        with results_path.open("rb") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise GateError(f"cannot read osv-scanner results {results_path}: {exc}") from exc
    findings = collect_findings(data)
    exceptions, exception_errors = load_exceptions(exceptions_path, today)
    apply_policy(findings, exceptions, today)

    annotations: list[str] = []
    notes: list[str] = []
    for error in exception_errors:
        annotations.append(_annotation("error", "Invalid security exception", error))
        notes.append(f"Invalid exception: {_cell(error)}")
    for exc in exceptions:
        if not exc.used:
            message = f"exception {exc.id} matches no current advisory (stale); remove it from the exceptions file"
            annotations.append(_annotation("warning", "Stale security exception", message))
            notes.append(f"Stale exception: {_cell(message)}")
    for f in findings:
        if f.verdict == FAIL:
            annotations.append(_annotation("error", "Dependency advisory", f"{f.annotation}: {f.reason}"))
        elif f.verdict == WARN:
            message = f"{f.annotation}: {f.reason}. Becomes blocking on {f.blocking_on}"
            annotations.append(_annotation("warning", "Dependency advisory", message))
        else:
            annotations.append(_annotation("warning", "Excepted dependency advisory", f"{f.annotation}: {f.reason}"))
    code = 1 if any(f.verdict == FAIL for f in findings) else 0
    return code, render_markdown(findings, notes), annotations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--results", required=True, type=Path, help="osv-scanner JSON output")
    parser.add_argument("--exceptions", required=True, type=Path, help="security-exceptions.toml")
    parser.add_argument("--summary", help="file to append the Markdown to (GITHUB_STEP_SUMMARY)")
    parser.add_argument("--report", help="file to write the Markdown to")
    parser.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    args = parser.parse_args(argv)
    try:
        today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
    except ValueError:
        message = f"--today must be YYYY-MM-DD, got {args.today!r}"
        print(_annotation("error", "Invalid --today", message), file=sys.stderr)
        return 2
    try:
        code, markdown, annotations = evaluate(args.results, args.exceptions, today)
    except GateError as exc:
        message = f"gate not working: {exc}"
        print(_annotation("error", "Dependency advisory gate not working", message))
        markdown = f"## Dependency advisory gate\n\n**Gate not working.** {exc}\n\nThe gate fails closed.\n"
        _write(args.summary, markdown, append=True)
        _write(args.report, markdown, append=False)
        return 2
    for line in annotations:
        print(line)
    print(markdown)
    _write(args.summary, markdown, append=True)
    _write(args.report, markdown, append=False)
    return code


if __name__ == "__main__":
    sys.exit(main())
