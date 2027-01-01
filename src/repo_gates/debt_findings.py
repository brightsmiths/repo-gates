#!/usr/bin/env python3
"""Normalise debt-scan tool output into one `findings.json`.

Inputs (each optional; a missing or unparsable input is reported on stderr and skipped, because an
analyzer failure must not hide the other findings):

    --machete FILE   `cargo machete` output; the text format or `--json` (auto-detected)
    --clippy FILE    `cargo clippy --message-format=json` lines
    --jscpd FILE     jscpd `jscpd-report.json`
    --hotspots FILE  JSON written by hotspots.py
    --output FILE    findings.json (required)

Each finding: {"fingerprint", "rule", "path", "symbol", "title", "detail", "source"}.
Findings are ordered by rule priority (unused dependencies, clippy, duplication, hotspots), so
the reporter's --max-new cap files the most actionable debt first.
fingerprint = sha256(rule NUL path NUL symbol) as hex. Line numbers are never part of it, so a
finding keeps its identity when code moves.

Exit codes: 0 written, 2 usage or write error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

_MACHETE_HEADER = re.compile(r"^(?P<pkg>\S+) -- (?P<manifest>.+):$")
_MACHETE_DEP = re.compile(r"^\t(?P<dep>[A-Za-z0-9_\-]+)(?P<build> \(build-dependencies\))?$")
_DIGITS = re.compile(r"\d+")
_WS = re.compile(r"\s+")


# Lower sorts first. Unlisted rules (and every `clippy::*` lint) use their group's value.
_RULE_PRIORITY = {"unused-dependency": 0, "duplication": 2, "churn-hotspot": 3}
_CLIPPY_PRIORITY = 1
_OTHER_PRIORITY = 4


def rule_priority(rule: str) -> int:
    if rule.startswith("clippy::"):
        return _CLIPPY_PRIORITY
    return _RULE_PRIORITY.get(rule, _OTHER_PRIORITY)


def fingerprint(rule: str, path: str, symbol: str) -> str:
    return hashlib.sha256("\0".join((rule, path, symbol)).encode("utf-8")).hexdigest()


def make(rule: str, path: str, symbol: str, title: str, detail: str, source: str) -> dict[str, str]:
    path = path.replace("\\", "/")
    return {
        "fingerprint": fingerprint(rule, path, symbol),
        "rule": rule,
        "path": path,
        "symbol": symbol,
        "title": title,
        "detail": detail,
        "source": source,
    }


def parse_machete(text: str) -> list[dict[str, str]]:
    findings = []
    stripped = text.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        for crate in data.get("crates", []):
            for kind, key in (("", "unused"), (" (build)", "unused_build")):
                for dep in crate.get(key, []):
                    findings.append(_machete_finding(crate["package_name"], crate["manifest_path"], dep, kind))
        return findings
    package = manifest = None
    for line in text.splitlines():
        header = _MACHETE_HEADER.match(line)
        if header:
            package, manifest = header["pkg"], header["manifest"]
            continue
        dep = _MACHETE_DEP.match(line)
        if dep and package:
            kind = " (build)" if dep["build"] else ""
            findings.append(_machete_finding(package, manifest or "Cargo.toml", dep["dep"], kind))
    return findings


def _machete_finding(package: str, manifest: str, dep: str, kind: str) -> dict[str, str]:
    manifest = manifest.replace("\\", "/")
    if manifest.startswith("./"):
        manifest = manifest[2:]
    return make(
        "unused-dependency", manifest, f"{package}:{dep}{kind}",
        f"Unused dependency `{dep}`{kind} in {package}",
        f"cargo machete reports `{dep}`{kind} as unused in `{manifest}` (package `{package}`). "
        "Remove it, or add it to `[package.metadata.cargo-machete] ignored` with a reason.",
        "cargo-machete",
    )


def parse_clippy(text: str) -> list[dict[str, str]]:
    findings: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("reason") != "compiler-message":
            continue
        msg = obj.get("message") or {}
        code = (msg.get("code") or {}).get("code") or ""
        if not code.startswith("clippy::"):
            continue
        spans = [s for s in msg.get("spans", []) if s.get("is_primary")]
        if not spans:
            continue
        path = spans[0]["file_name"]
        text_msg = msg.get("message", "")
        symbol = _WS.sub(" ", _DIGITS.sub("N", text_msg)).strip()
        finding = make(
            code, path, symbol, f"{code} in {path.replace(chr(92), '/')}",
            f"{text_msg} ({msg.get('level', 'warning')}; first seen at line {spans[0].get('line_start', '?')}).",
            "clippy",
        )
        findings.setdefault(finding["fingerprint"], finding)
    return list(findings.values())


def parse_jscpd(text: str) -> list[dict[str, str]]:
    data = json.loads(text)
    findings: dict[str, dict[str, str]] = {}
    for dup in data.get("duplicates", []):
        first, second = dup["firstFile"], dup["secondFile"]
        a, b = sorted((first["name"].replace("\\", "/"), second["name"].replace("\\", "/")))
        fragment = _WS.sub("", dup.get("fragment", ""))
        symbol = hashlib.sha256(fragment.encode("utf-8")).hexdigest()[:16]
        finding = make(
            "duplication", f"{a} <> {b}", symbol,
            f"Duplicated code between {a} and {b}",
            f"jscpd found {dup.get('lines', '?')} duplicated lines: "
            f"`{first['name']}` lines {first.get('start', '?')}-{first.get('end', '?')} and "
            f"`{second['name']}` lines {second.get('start', '?')}-{second.get('end', '?')}.",
            "jscpd",
        )
        findings.setdefault(finding["fingerprint"], finding)
    return list(findings.values())


def parse_hotspots(text: str) -> list[dict[str, str]]:
    data = json.loads(text)
    return [
        make(
            "churn-hotspot", h["path"], "",
            f"Churn hotspot {h['path']}",
            f"`{h['path']}` changed in {h['commits']} commits in the last {data.get('since_days', 90)} "
            f"days (+{h.get('added', 0)}/-{h.get('deleted', 0)} lines). Frequent change is a "
            "signal to look for a missing abstraction or unclear ownership.",
            "hotspots",
        )
        for h in data.get("hotspots", [])
    ]


def _load(path: Path | None, parser, label: str) -> list[dict[str, str]]:
    if path is None:
        return []
    try:
        return parser(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"warning: skipping {label} input {path}: {exc}", file=sys.stderr)
        return []


def collect(machete=None, clippy=None, jscpd=None, hotspots=None) -> list[dict[str, str]]:
    merged: dict[str, dict[str, str]] = {}
    for items in (
        _load(machete, parse_machete, "machete"),
        _load(clippy, parse_clippy, "clippy"),
        _load(jscpd, parse_jscpd, "jscpd"),
        _load(hotspots, parse_hotspots, "hotspots"),
    ):
        for finding in items:
            merged.setdefault(finding["fingerprint"], finding)
    return sorted(merged.values(), key=lambda f: (rule_priority(f["rule"]), f["rule"], f["path"], f["symbol"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("machete", "clippy", "jscpd", "hotspots"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    findings = collect(args.machete, args.clippy, args.jscpd, args.hotspots)
    try:
        args.output.write_text(json.dumps({"findings": findings}, indent=2) + "\n", encoding="utf-8", newline="\n")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{len(findings)} finding(s) written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
