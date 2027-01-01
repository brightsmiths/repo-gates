"""Fail unless `ci-result.needs` lists every other job in the CI workflow.

Why: `ci-result` is the single required status check. GitHub treats a skipped required check as
passing, so the gate job aggregates the results of everything else. A job that is added to the
workflow but not to `ci-result.needs` would never be enforced. This script stops that, and also
catches `needs` entries that name a job which does not exist.

Usage: repo-gates ci-result-needs [WORKFLOW]
  WORKFLOW defaults to .github/workflows/ci.yml, falling back to ci.yml.template.

Exit codes: 0 pass, 1 policy failure, 2 usage or configuration error.
`ci-result` must also carry an `if:` containing `always()` or `!cancelled()`. Without it, a failed
upstream job makes `ci-result` skip, and GitHub counts that skip as a pass.

Stdlib only: the `jobs:` mapping is read by indentation, with `needs` accepted as an inline
list (one or several lines), a block list, or a single scalar. Unsupported constructs: YAML
anchors, aliases and `<<:` merges, and a `]` inside a comment in a multi-line flow list. Comment
stripping would also cut a `#` inside a quoted value, which is harmless for job ids.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

GATE = "ci-result"
# Relative to the working directory, which is the repository root.
WORKFLOWS = Path(".github/workflows")
KEY_RE = re.compile(r"""^(?P<indent> *)(?P<key>[A-Za-z0-9_.\-]+|"[^"]+"|'[^']+')\s*:(?:\s|$)""")


class ConfigError(Exception):
    """The workflow cannot be interpreted (missing jobs or gate)."""


def strip_comment(line: str) -> str:
    """Remove a trailing ` # comment`; job ids never contain a hash."""
    return re.sub(r"(^|\s)#.*$", "", line).rstrip()


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def split_jobs(text: str) -> dict[str, tuple[int, list[tuple[int, str]]]]:
    """Return {job id: (line number of the key, [(line number, line), ...] body)}."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(r"^jobs:\s*(#.*)?$", line)), None)
    if start is None:
        raise ConfigError("no top-level `jobs:` key found")
    jobs: dict[str, tuple[int, list[tuple[int, str]]]] = {}
    job_indent: int | None = None
    current: str | None = None
    for i in range(start + 1, len(lines)):
        line = lines[i]
        code = strip_comment(line)
        if not code.strip():
            continue
        if indent_of(line) == 0:
            break  # next top-level key
        if job_indent is None:
            job_indent = indent_of(line)
        match = KEY_RE.match(code)
        if indent_of(line) == job_indent and match:
            current = match.group("key").strip("\"'")
            jobs[current] = (i + 1, [])
        elif current is not None:
            jobs[current][1].append((i + 1, code))
    return jobs


def parse_needs(body: list[tuple[int, str]]) -> tuple[int, list[str]] | None:
    """Return (line number, needs ids) from a job body, or None if there is no `needs`."""
    if not body:
        return None
    job_level = min(indent_of(code) for _, code in body)
    for idx, (number, code) in enumerate(body):
        match = KEY_RE.match(code)
        if not (match and match.group("key") == "needs" and indent_of(code) == job_level):
            continue
        rest = code.split(":", 1)[1].strip()
        if rest.startswith("["):
            text = rest
            j = idx
            while "]" not in text and j + 1 < len(body):
                j += 1
                text += " " + body[j][1].strip()
            inner = text[1 : text.find("]")] if "]" in text else text[1:]
            return number, [t.strip().strip("\"'") for t in inner.split(",") if t.strip()]
        if rest:
            return number, [rest.strip("\"'")]
        ids: list[str] = []
        for _, item in body[idx + 1 :]:
            stripped = item.strip()
            if indent_of(item) < job_level or not stripped.startswith("-"):
                break
            ids.append(stripped[1:].strip().strip("\"'"))
        return number, ids
    return None


def has_run_condition(body: list[tuple[int, str]]) -> bool:
    """True if the job has an `if:` that lets it run after an upstream failure."""
    if not body:
        return False
    job_level = min(indent_of(code) for _, code in body)
    for _, code in body:
        match = KEY_RE.match(code)
        if match and match.group("key") == "if" and indent_of(code) == job_level:
            condition = code.split(":", 1)[1]
            return "always()" in condition or "!cancelled()" in condition
    return False


def check(text: str, label: str) -> list[tuple[int, str]]:
    """Return a list of (line, message) policy failures for the workflow text."""
    jobs = split_jobs(text)
    if GATE not in jobs:
        raise ConfigError(f"no `{GATE}` job found in {label}")
    gate_line, body = jobs[GATE]
    problems: list[tuple[int, str]] = []
    if not has_run_condition(body):
        problems.append(
            (gate_line, f"`{GATE}` needs `if: ${{{{ always() }}}}` (or `!cancelled()`), or a "
             "failed job makes it skip, which counts as a pass")
        )
    parsed = parse_needs(body)
    if parsed is None:
        problems.append((gate_line, f"`{GATE}` has no `needs`; it must list every other job"))
        return problems
    needs_line, needs = parsed
    for job in (j for j in jobs if j != GATE):
        if job not in needs:
            problems.append((needs_line, f"job `{job}` is missing from `{GATE}.needs`"))
    for name in needs:
        if name not in jobs or name == GATE:
            problems.append((needs_line, f"`{GATE}.needs` names unknown job `{name}`"))
    return problems


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if len(args) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    if args:
        path = Path(args[0])
    else:
        path = WORKFLOWS / "ci.yml"
        if not path.exists():
            path = WORKFLOWS / "ci.yml.template"
    if not path.is_file():
        print(f"::error::workflow file not found: {path}", file=sys.stderr)
        return 2
    try:
        problems = check(path.read_text(encoding="utf-8"), path.name)
    except ConfigError as exc:
        print(f"::error file={path.as_posix()}::{exc}", file=sys.stderr)
        return 2
    for line, message in problems:
        print(f"::error file={path.as_posix()},line={line}::{message}")
    if not problems:
        print(f"{GATE}.needs covers every job in {path.name}")
    return 1 if problems else 0
