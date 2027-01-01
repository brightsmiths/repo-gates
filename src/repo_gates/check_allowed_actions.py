#!/usr/bin/env python3
"""Fail when a workflow uses a GitHub Action that the org allowlist does not permit.

Why: when an organisation restricts which Actions may run, GitHub ends a run that uses a
blocked action in `startup_failure` with no logs. This check reproduces the policy locally so
the failure is a readable annotation instead. It also enforces supply-chain pinning: every
third-party action must be pinned to a full 40-hex commit SHA, and `docker://` references must
be pinned to a `@sha256:` digest. Local actions (`./...`) are always allowed.

Usage: check_allowed_actions.py [--allowlist FILE] [PATH ...]
  PATH is a workflow file or a directory (default: .github/workflows, scanning *.yml, *.yaml
  and *.yml.template). The allowlist defaults to .github/allowed-actions.txt (one glob per
  line, `#` comments).

Exit codes: 0 pass, 1 policy failure, 2 usage or configuration error.
Stdlib only; the YAML is scanned line by line, which is enough for `uses:` keys (both step
level and reusable-workflow job level).
"""

from __future__ import annotations

import argparse
import fnmatch
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALLOWLIST = REPO_ROOT / ".github" / "allowed-actions.txt"
DEFAULT_WORKFLOWS = REPO_ROOT / ".github" / "workflows"
WORKFLOW_SUFFIXES = (".yml", ".yaml", ".yml.template", ".yaml.template")

USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<value>.*?)\s*$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


def load_allowlist(path: Path) -> list[str]:
    """Return the glob patterns in the allowlist, skipping blanks and comments."""
    patterns: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            patterns.append(line)
    return patterns


def clean_value(value: str) -> str:
    """Strip a trailing YAML comment and surrounding quotes from a `uses:` value."""
    if value[:1] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        return value[1:end] if end > 0 else value[1:]
    return re.split(r"\s#", value, maxsplit=1)[0].strip()


def extract_uses(text: str) -> list[tuple[int, str]]:
    """Return (line number, reference) for every `uses:` key outside comments."""
    found: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        match = USES_RE.match(line)
        if match and match.group("value"):
            found.append((number, clean_value(match.group("value"))))
    return found


def is_allowed(ref: str, patterns: list[str]) -> bool:
    """Match the full reference, or the reference without its `@version`, against a glob."""
    name = ref.split("@", 1)[0]
    return any(fnmatch.fnmatchcase(ref, p) or fnmatch.fnmatchcase(name, p) for p in patterns)


def check_reference(ref: str, patterns: list[str]) -> str | None:
    """Return a failure message for `ref`, or None when it is acceptable."""
    if ref.startswith("./") or ref == ".":
        return None
    if ref.startswith("docker://"):
        if not DIGEST_RE.search(ref):
            return f"docker reference '{ref}' must be pinned with @sha256:<64-hex digest>"
        return None
    if "@" not in ref:
        return f"'{ref}' has no version; pin it to a full 40-hex commit SHA"
    version = ref.rsplit("@", 1)[1]
    if not is_allowed(ref, patterns):
        return f"'{ref}' is not permitted by the allowlist (.github/allowed-actions.txt)"
    if not SHA_RE.match(version):
        return f"'{ref}' is not pinned to a full 40-hex commit SHA"
    return None


def collect_files(paths: list[Path]) -> list[Path]:
    """Expand directories into workflow files; keep explicit files as given."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(
                sorted(
                    p for p in path.iterdir() if p.is_file() and p.name.endswith(WORKFLOW_SUFFIXES)
                )
            )
        else:
            files.append(path)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", type=Path, help="workflow files or directories")
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    args = parser.parse_args(argv)

    if not args.allowlist.is_file():
        print(
            f"::error file={args.allowlist.as_posix()}::allowlist not found; create it with "
            "one glob per line mirroring the org Actions policy",
            file=sys.stderr,
        )
        return 2
    paths = args.paths or [DEFAULT_WORKFLOWS]
    missing = [p for p in paths if not p.exists()]
    if missing:
        print(f"::error::path not found: {missing[0]}", file=sys.stderr)
        return 2
    files = collect_files(paths)
    if not files:
        print("::error::no workflow files found to check", file=sys.stderr)
        return 2

    patterns = load_allowlist(args.allowlist)
    failures = 0
    checked = 0
    for file in files:
        for number, ref in extract_uses(file.read_text(encoding="utf-8")):
            checked += 1
            problem = check_reference(ref, patterns)
            if problem:
                failures += 1
                print(f"::error file={file.as_posix()},line={number}::{problem}")
    print(f"checked {checked} action reference(s) in {len(files)} file(s); {failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
