#!/usr/bin/env python3
"""Build the release binary for one target and pack it into an archive.

Why: ci.yml and release.yml must build the same thing in the same way. A platform that stops
building then fails the pull request that broke it, not the release.

Usage: package_binary.py --target TRIPLE [--out DIR]
  Builds with `cargo build --release --locked`, runs `<binary> --version` when this machine can
  execute the target, and writes DIR/<package>-<version>-<triple>.tar.gz (.zip for Windows)
  with the binary, README.md and LICENSE. DIR defaults to dist.

The repository must hold exactly one package with exactly one binary. Anything else is refused,
so a crate added later cannot be released by accident.

Exit codes: 0 pass, 1 build or check failure, 2 usage or configuration error.
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import NamedTuple

EXTRA_FILES = ("README.md", "LICENSE")
MACHINES = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}
SYSTEMS = {"Linux": "-linux-", "Darwin": "-apple-darwin", "Windows": "-windows-"}


class ConfigError(Exception):
    """The repository does not have the shape this script can package."""


class Binary(NamedTuple):
    """The one binary this repository releases."""

    package: str
    version: str
    name: str
    target_dir: Path


def find_binary(metadata: dict) -> Binary:
    """Return the only binary in `cargo metadata` output, or raise ConfigError."""
    packages = metadata["packages"]
    if len(packages) != 1:
        raise ConfigError(f"expected one package, found {len(packages)}")
    package = packages[0]
    names = [target["name"] for target in package["targets"] if "bin" in target["kind"]]
    if len(names) != 1:
        raise ConfigError(f"expected one binary in {package['name']}, found {len(names)}")
    return Binary(package["name"], package["version"], names[0], Path(metadata["target_directory"]))


def can_run(target: str, system: str, machine: str) -> bool:
    """Whether a machine can execute a binary built for `target`."""
    arch = MACHINES.get(machine.lower())
    return arch is not None and target.startswith(f"{arch}-") and SYSTEMS.get(system, "?") in target


def pack(binary: Binary, target: str, executable: Path, root: Path, out: Path) -> Path:
    """Write the archive. Its files sit in one folder named after the archive."""
    stem = f"{binary.package}-{binary.version}-{target}"
    files = [(executable, 0o755), *((root / name, 0o644) for name in EXTRA_FILES)]
    missing = [str(path) for path, _ in files if not path.is_file()]
    if missing:
        raise ConfigError(f"missing files: {', '.join(missing)}")
    out.mkdir(parents=True, exist_ok=True)
    if "-windows-" in target:
        archive = out / f"{stem}.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path, _ in files:
                bundle.write(path, f"{stem}/{path.name}")
        return archive
    archive = out / f"{stem}.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        for path, mode in files:
            info = bundle.gettarinfo(path, f"{stem}/{path.name}")
            info.mode = mode
            # Do not leak the build machine's user into the release.
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with path.open("rb") as stream:
                bundle.addfile(info, stream)
    return archive


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True, help="Rust target triple")
    parser.add_argument("--out", type=Path, default=Path("dist"))
    args = parser.parse_args(argv)
    try:
        metadata = subprocess.run(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
            check=True,
            stdout=subprocess.PIPE,
        ).stdout
        binary = find_binary(json.loads(metadata))
        subprocess.run(
            ["cargo", "build", "--release", "--locked", "--all-features", "--target", args.target],
            check=True,
        )
        suffix = ".exe" if "-windows-" in args.target else ""
        executable = binary.target_dir / args.target / "release" / f"{binary.name}{suffix}"
        if can_run(args.target, platform.system(), platform.machine()):
            printed = subprocess.run(
                [executable, "--version"], check=True, stdout=subprocess.PIPE, text=True
            ).stdout.strip()
            if not printed.endswith(f" {binary.version}"):
                print(f"error: --version printed {printed!r}, expected {binary.version}", file=sys.stderr)
                return 1
            print(f"{executable.name} runs and prints {printed!r}")
        else:
            print(f"{args.target} cannot run on this machine; built but not started")
        print(pack(binary, args.target, executable, Path.cwd(), args.out))
    except ConfigError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
