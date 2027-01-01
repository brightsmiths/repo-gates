#!/usr/bin/env python3
"""Churn hotspots: the files with the most commits in a time window.

Aggregates `git log --numstat` output. Stdlib only.

Usage:
    hotspots.py [--repo DIR] [--since-days N] [--top N] [--output FILE]
    hotspots.py --log FILE [--top N] [--output FILE]   (parse a saved log; used by tests)

Output JSON: {"since_days": N, "hotspots": [{"path", "commits", "added", "deleted"}, ...]}
sorted by commits, then lines changed, then path.

Exit codes: 0 success, 1 git failed, 2 usage or input error.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

COMMIT_PREFIX = "@@commit "
# Files that change often because tools or releases rewrite them, not because the design is
# unclear. They would otherwise crowd the real hotspots out of the top list.
_EXCLUDED_NAMES = {"Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.sum"}
_EXCLUDED_PREFIXES = ("CHANGELOG", "HISTORY", "RELEASES")
_RENAME_BRACES = re.compile(r"\{([^{}]*) => ([^{}]*)\}")


def normalise_path(raw: str) -> str:
    """Resolve numstat rename notation (`a/{b => c}/d` or `a => b`) to the new path."""
    path = _RENAME_BRACES.sub(lambda m: m.group(2), raw)
    if " => " in path:
        path = path.split(" => ", 1)[1]
    return path.replace("//", "/")


def is_generated(path: str) -> bool:
    """True for lock files and changelogs, which churn without signalling a design problem."""
    name = path.rsplit("/", 1)[-1]
    return name in _EXCLUDED_NAMES or name.endswith(".lock") or name.upper().startswith(_EXCLUDED_PREFIXES)


def parse_numstat(log_text: str) -> dict[str, dict[str, int]]:
    """Parse `git log --numstat --format='@@commit %H'` output into per-path totals."""
    stats: dict[str, dict[str, int]] = {}
    for line in log_text.splitlines():
        if not line.strip() or line.startswith(COMMIT_PREFIX):
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        added, deleted, raw_path = parts
        path = normalise_path(raw_path.strip())
        entry = stats.setdefault(path, {"commits": 0, "added": 0, "deleted": 0})
        entry["commits"] += 1
        # Binary files report "-" for both counts.
        entry["added"] += int(added) if added.isdigit() else 0
        entry["deleted"] += int(deleted) if deleted.isdigit() else 0
    return stats


def rank(
    stats: dict[str, dict[str, int]], top: int, root: Path | None = None
) -> list[dict[str, object]]:
    """Return the top files by commit count. Lock files and changelogs are ignored. With `root`,
    files that no longer exist are dropped too."""
    rows = []
    for path, entry in stats.items():
        if is_generated(path):
            continue
        if root is not None and not (root / path).is_file():
            continue
        rows.append({"path": path, **entry})
    rows.sort(key=lambda r: (-int(r["commits"]), -(int(r["added"]) + int(r["deleted"])), str(r["path"])))
    return rows[:top]


def git_log(repo: Path, since_days: int) -> str:
    result = subprocess.run(
        [
            "git", "-C", str(repo), "log", f"--since={since_days} days ago",
            "--numstat", f"--format={COMMIT_PREFIX}%H", "--no-renames",
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "git log failed")
    return result.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--since-days", type=int, default=90)
    parser.add_argument("--top", type=int, default=10)
    parser.add_argument("--log", type=Path, help="read a saved numstat log instead of running git")
    parser.add_argument("--output", type=Path, help="write JSON here (default: stdout)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if args.top < 1 or args.since_days < 1:
        print("error: --top and --since-days must be positive", file=sys.stderr)
        return 2

    try:
        if args.log:
            text = args.log.read_text(encoding="utf-8")
            root = None
        else:
            text = git_log(args.repo, args.since_days)
            root = args.repo
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = {"since_days": args.since_days, "hotspots": rank(parse_numstat(text), args.top, root)}
    out = json.dumps(payload, indent=2) + "\n"
    if args.output:
        args.output.write_text(out, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
