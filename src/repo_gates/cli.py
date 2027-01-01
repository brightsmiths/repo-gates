"""Command line entry point: `repo-gates <command> [arguments]`.

Every command runs from the root of the repository it checks and reads that repository's own
configuration. The gates hold the rules; the repositories hold the settings.
"""

from __future__ import annotations

import sys
from importlib.metadata import version

from repo_gates import (
    check_allowed_actions,
    check_ci_result_needs,
    check_coverage,
    check_deferred_work,
    debt_findings,
    hotspots,
    osv_policy,
    package_binary,
    report_debt_issues,
)

COMMANDS = {
    "advisories": (osv_policy.main, "judge osv-scanner results against the advisory policy"),
    "allowed-actions": (check_allowed_actions.main, "require allowlisted, SHA-pinned actions"),
    "ci-result-needs": (check_ci_result_needs.main, "require ci-result to need every CI job"),
    "coverage": (check_coverage.main, "require the line coverage floor"),
    "debt-findings": (debt_findings.main, "merge debt-scan tool output into one file"),
    "debt-issues": (report_debt_issues.main, "file GitHub issues for debt findings"),
    "deferred-work": (check_deferred_work.main, "require an allowlist entry for unfinished work"),
    "hotspots": (hotspots.main, "list the files that change most often"),
    "package-binary": (package_binary.main, "build and archive a Rust release binary"),
}


def usage() -> str:
    width = max(map(len, COMMANDS))
    rows = "\n".join(f"  {name:<{width}}  {text}" for name, (_, text) in COMMANDS.items())
    return (
        "usage: repo-gates <command> [arguments]\n"
        "       repo-gates <command> --help\n"
        "       repo-gates --version\n\n"
        "Run from the root of the repository to check.\n\n"
        f"commands:\n{rows}\n\n"
        "exit codes: 0 pass, 1 the gate failed, 2 the gate could not run"
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] in ("-h", "--help"):
        print(usage())
        return 0
    if args and args[0] == "--version":
        print(f"repo-gates {version('repo-gates')}")
        return 0
    if not args or args[0] not in COMMANDS:
        if args:
            print(f"error: unknown command {args[0]!r}\n", file=sys.stderr)
        print(usage(), file=sys.stderr)
        return 2
    run, _ = COMMANDS[args[0]]
    return run(args[1:])
