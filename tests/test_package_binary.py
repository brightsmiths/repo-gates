"""Tests for package_binary.py."""

import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import package_binary as pb


def metadata(*packages: tuple[str, list[str]]) -> dict:
    return {
        "target_directory": "/build",
        "packages": [
            {
                "name": name,
                "version": "1.2.3",
                "targets": [{"name": f"{name}-{i}", "kind": [kind]} for i, kind in enumerate(kinds)],
            }
            for name, kinds in packages
        ],
    }


class FindBinaryTests(unittest.TestCase):
    def test_returns_the_only_binary(self) -> None:
        found = pb.find_binary(metadata(("tool", ["test", "bin"])))
        self.assertEqual(found, pb.Binary("tool", "1.2.3", "tool-1", Path("/build")))

    def test_refuses_anything_else(self) -> None:
        for bad in (
            metadata(),
            metadata(("a", ["bin"]), ("b", ["lib"])),
            metadata(("a", ["lib"])),
            metadata(("a", ["bin", "bin"])),
        ):
            with self.subTest(bad), self.assertRaises(pb.ConfigError):
                pb.find_binary(bad)


class CanRunTests(unittest.TestCase):
    def test_needs_the_same_system_and_architecture(self) -> None:
        cases = [
            ("x86_64-unknown-linux-musl", "Linux", "x86_64", True),
            ("aarch64-unknown-linux-musl", "Linux", "aarch64", True),
            ("x86_64-pc-windows-msvc", "Windows", "AMD64", True),
            ("aarch64-apple-darwin", "Darwin", "arm64", True),
            ("x86_64-apple-darwin", "Darwin", "arm64", False),
            ("aarch64-unknown-linux-musl", "Linux", "x86_64", False),
            ("x86_64-pc-windows-msvc", "Linux", "x86_64", False),
            ("x86_64-unknown-linux-musl", "Plan9", "x86_64", False),
            ("x86_64-unknown-linux-musl", "Linux", "riscv64", False),
        ]
        for target, system, machine, expected in cases:
            with self.subTest(target=target, system=system, machine=machine):
                self.assertIs(pb.can_run(target, system, machine), expected)


class PackTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.binary = pb.Binary("my-tool", "1.2.3", "tool", self.root)
        for name in ("tool", "tool.exe", *pb.EXTRA_FILES):
            (self.root / name).write_text(name, encoding="utf-8")

    def test_tar_archive(self) -> None:
        target = "x86_64-unknown-linux-musl"
        archive = pb.pack(self.binary, target, self.root / "tool", self.root, self.root / "dist")
        stem = f"my-tool-1.2.3-{target}"
        self.assertEqual(archive.name, f"{stem}.tar.gz")
        with tarfile.open(archive) as bundle:
            members = {member.name: member for member in bundle.getmembers()}
        self.assertEqual(set(members), {f"{stem}/{n}" for n in ("tool", *pb.EXTRA_FILES)})
        self.assertEqual(members[f"{stem}/tool"].mode, 0o755)
        self.assertEqual(members[f"{stem}/LICENSE"].mode, 0o644)
        self.assertEqual({(m.uid, m.uname) for m in members.values()}, {(0, "")})

    def test_zip_archive_for_windows(self) -> None:
        target = "x86_64-pc-windows-msvc"
        archive = pb.pack(self.binary, target, self.root / "tool.exe", self.root, self.root / "dist")
        stem = f"my-tool-1.2.3-{target}"
        self.assertEqual(archive.name, f"{stem}.zip")
        with zipfile.ZipFile(archive) as bundle:
            names = set(bundle.namelist())
        self.assertEqual(names, {f"{stem}/{n}" for n in ("tool.exe", *pb.EXTRA_FILES)})

    def test_a_missing_file_is_an_error(self) -> None:
        (self.root / "LICENSE").unlink()
        with self.assertRaises(pb.ConfigError):
            pb.pack(self.binary, "x86_64-unknown-linux-musl", self.root / "tool", self.root, self.root / "dist")


if __name__ == "__main__":
    unittest.main()
