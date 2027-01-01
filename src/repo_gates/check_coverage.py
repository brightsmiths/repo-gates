#!/usr/bin/env python3
"""Fail when line coverage in an lcov report is below the floor in `.config/quality.toml`.

Why: the coverage floor lives in a maintainer-owned config file so CI and local runs enforce
the same number and an agent cannot lower it inside a workflow. The script sums the `LF:`
(lines found) and `LH:` (lines hit) totals across all records, prints the percentage, appends
a row to `$GITHUB_STEP_SUMMARY` when set, and exits 1 below `min_line_coverage`.

Usage: check_coverage.py [LCOV] [--config FILE]
  LCOV defaults to lcov.info; --config defaults to .config/quality.toml.

Exit codes: 0 pass, 1 below the floor, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import os
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = REPO_ROOT / ".config" / "quality.toml"


class ConfigError(Exception):
    """Input files are missing or malformed."""


def parse_lcov(text: str) -> tuple[int, int]:
    """Return (lines found, lines hit) summed over every record."""
    found = hit = 0
    for line in text.splitlines():
        line = line.strip()
        try:
            if line.startswith("LF:"):
                found += int(line[3:])
            elif line.startswith("LH:"):
                hit += int(line[3:])
        except ValueError as exc:
            raise ConfigError(f"malformed lcov line: {line!r}") from exc
    return found, hit


def read_floor(path: Path) -> float:
    if not path.is_file():
        raise ConfigError(f"config not found: {path}")
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from exc
    value = data.get("min_line_coverage")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{path}: `min_line_coverage` must be a number")
    if not 0 <= value <= 100:
        raise ConfigError(f"{path}: `min_line_coverage` must be between 0 and 100")
    return float(value)


def write_summary(row: str) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(row)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("lcov", nargs="?", type=Path, default=Path("lcov.info"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args(argv)

    try:
        if not args.lcov.is_file():
            raise ConfigError(f"lcov report not found: {args.lcov}")
        floor = read_floor(args.config)
        found, hit = parse_lcov(args.lcov.read_text(encoding="utf-8", errors="replace"))
        if found == 0:
            raise ConfigError(f"{args.lcov}: no instrumented lines (LF total is 0)")
    except ConfigError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    percent = hit * 100 / found
    passed = hit * 100 >= floor * found  # exact comparison, no rounding
    status = "pass" if passed else "FAIL"
    print(f"line coverage {percent:.2f}% ({hit}/{found}); floor {floor:g}%: {status}")
    write_summary(
        "| Line coverage | Floor | Result |\n| --- | --- | --- |\n"
        f"| {percent:.2f}% ({hit}/{found}) | {floor:g}% | {status} |\n"
    )
    if not passed:
        print(
            f"::error file={args.lcov.as_posix()}::line coverage {percent:.2f}% is below the "
            f"{floor:g}% floor in {args.config.as_posix()}"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
