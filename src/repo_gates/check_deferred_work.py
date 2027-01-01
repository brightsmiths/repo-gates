#!/usr/bin/env python3
"""Fail when tracked files contain deferred-work markers that are not on the allowlist.

Why: unfinished-work markers (the to-do and fix-me comment words, and the Rust macros that
panic on unwritten code) must not slip into shipped code unnoticed. Each remaining occurrence
needs an entry in `.todo-gate/allowlist.yaml` with an issue link and a reason, and entries that
match nothing are reported as stale so the list cannot rot. This is a stand-in until the
todo-gate tool exists. The marker patterns are assembled from parts so this file never
contains the markers itself.

Allowlist format (a minimal YAML subset, parsed by hand; no PyYAML):

    entries:
      - path: src/lib.rs
        marker: <marker spelling>
        count: 1            # optional: the exact number of occurrences allowed in the file
        issue: https://github.com/org/repo/issues/12
        reason: why this must stay for now

`entries: []` means nothing is allowed. Duplicate (path, marker) entries are rejected. Without
`count`, one entry covers any number of occurrences in that file. The word markers are matched
case-sensitively, so a lowercase comment is not flagged; the macros match with any bracket style. `marker` is one of the four marker spellings.

Usage: check_deferred_work.py [--root DIR] [--allowlist FILE] [--files FILE ...]
  Files come from `git ls-files` in --root unless --files is given (tests). Binary files and
  .github/scripts/tests/fixtures/ are skipped, as is the allowlist itself. tools/workflow/ is
  skipped too: it is the agent framework's engine, which names the markers to search for them.

Exit codes: 0 pass, 1 policy failure, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWLIST_REL = ".todo-gate/allowlist.yaml"
FIXTURES_PREFIX = ".github/scripts/tests/fixtures/"
ENGINE_PREFIX = "tools/workflow/"

_WORD_A = "TO" + "DO"
_WORD_B = "FIX" + "ME"
_MACRO_A = "to" + "do!"
_MACRO_B = "unimple" + "mented!"
MARKER_RE = re.compile(
    rf"\b(?P<word>{_WORD_A}|{_WORD_B})\b|\b(?P<macro>{_MACRO_A}|{_MACRO_B})\s*[(\[{{]"
)
VALID_MARKERS = {_WORD_A, _WORD_B, _MACRO_A, _MACRO_B}


@dataclass(frozen=True)
class Entry:
    path: str
    marker: str
    issue: str
    reason: str
    line: int
    count: int | None = None


class ConfigError(Exception):
    """The allowlist or file list could not be read."""


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
        return value[1:-1]
    return re.split(r"\s#", value, maxsplit=1)[0].strip()


def parse_allowlist(text: str) -> list[Entry]:
    """Parse the `entries:` list of flat key/value mappings."""
    raw_entries: list[tuple[int, dict[str, str]]] = []
    seen_entries_key = False
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not seen_entries_key:
            if re.match(r"^entries:\s*(\[\s*\])?\s*(#.*)?$", line):
                seen_entries_key = True
                continue
            raise ConfigError(f"line {number}: expected top-level `entries:`")
        if stripped.startswith("- "):
            raw_entries.append((number, {}))
            stripped = stripped[2:].strip()
        if not raw_entries:
            raise ConfigError(f"line {number}: key outside a list item")
        if ":" not in stripped:
            raise ConfigError(f"line {number}: cannot parse '{stripped}'")
        key, value = stripped.split(":", 1)
        raw_entries[-1][1][key.strip()] = unquote(value)
    if not seen_entries_key:
        raise ConfigError("missing top-level `entries:`")
    entries: list[Entry] = []
    for number, data in raw_entries:
        for field in ("path", "marker", "issue", "reason"):
            if not data.get(field):
                raise ConfigError(f"entry at line {number} is missing `{field}`")
        marker = data["marker"].rstrip("(")
        if marker not in VALID_MARKERS:
            raise ConfigError(f"entry at line {number}: unknown marker '{data['marker']}'")
        if not re.match(r"^https?://\S+$", data["issue"]):
            raise ConfigError(f"entry at line {number}: `issue` must be a URL")
        count: int | None = None
        if "count" in data:
            if not data["count"].isdigit() or int(data["count"]) < 1:
                raise ConfigError(f"entry at line {number}: `count` must be a positive integer")
            count = int(data["count"])
        path = data["path"].replace("\\", "/")
        if any(e.path == path and e.marker == marker for e in entries):
            raise ConfigError(f"entry at line {number}: duplicate entry for '{path}' '{marker}'")
        entries.append(Entry(path, marker, data["issue"], data["reason"], number, count))
    return entries


def list_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ConfigError(f"`git ls-files` failed in {root}: {exc}") from exc
    return [p for p in out.decode("utf-8").split("\0") if p]


def scan_file(path: Path) -> list[tuple[int, str]]:
    """Return (line, marker) hits; binary or missing files yield nothing."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if b"\0" in data[:8192]:
        return []
    hits: list[tuple[int, str]] = []
    for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), start=1):
        for match in MARKER_RE.finditer(line):
            hits.append((number, match.group("word") or match.group("macro")))
    return hits


def relative_to_root(path: Path, root: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--allowlist", type=Path, default=None)
    parser.add_argument("--files", nargs="+", default=None, help="scan these instead of git")
    args = parser.parse_args(argv)

    root: Path = args.root.resolve()
    allowlist = args.allowlist or root / ALLOWLIST_REL
    try:
        if not allowlist.is_file():
            raise ConfigError(f"allowlist not found: {allowlist}")
        entries = parse_allowlist(allowlist.read_text(encoding="utf-8"))
        files = args.files if args.files is not None else list_files(root)
    except ConfigError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    allow_rel = relative_to_root(allowlist, root)
    allowed = {(e.path, e.marker): e for e in entries}
    used: dict[tuple[str, str], int] = {}
    failures = 0
    for name in files:
        path = Path(name) if Path(name).is_absolute() else root / name
        rel = relative_to_root(path, root)
        if rel.startswith((FIXTURES_PREFIX, ENGINE_PREFIX)) or rel == allow_rel:
            continue
        for number, marker in scan_file(path):
            key = (rel, marker)
            if key in allowed:
                used[key] = used.get(key, 0) + 1
            else:
                failures += 1
                print(
                    f"::error file={rel},line={number}::deferred-work marker '{marker}' is not "
                    f"in {ALLOWLIST_REL}; resolve it or add an entry with an issue link"
                )
    for key, entry in allowed.items():
        if key not in used:
            failures += 1
            print(
                f"::error file={allow_rel},line={entry.line}::stale allowlist entry: no "
                f"'{entry.marker}' found in {entry.path}"
            )
        elif entry.count is not None and used[key] != entry.count:
            failures += 1
            print(
                f"::error file={allow_rel},line={entry.line}::'{entry.marker}' appears "
                f"{used[key]} time(s) in {entry.path} but the entry allows {entry.count}"
            )
    print(f"scanned {len(files)} file(s); {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
