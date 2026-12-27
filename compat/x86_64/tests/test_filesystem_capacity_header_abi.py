#!/usr/bin/env python3
"""Native project-only controls for statvfs public counter member types."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/filesystem_capacity_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/filesystem_capacity_header_abi_probe.cpp"
RUNNER = ROOT / "compat/x86_64/run_filesystem_capacity_header_abi.sh"
FIELDS = (
    ("f_blocks", "fsblkcnt_t"), ("f_bfree", "fsblkcnt_t"), ("f_bavail", "fsblkcnt_t"),
    ("f_files", "fsfilcnt_t"), ("f_ffree", "fsfilcnt_t"), ("f_favail", "fsfilcnt_t"),
)
PROFILES = (
    ("c", "gnu", False), ("c++", "gnu", False),
    ("c", "strict", False), ("c", "posix", False),
    ("c", "xopen", False), ("c", "bsd", False), ("c++", "strict", False),
    ("c", "strict", True), ("c++", "strict", True),
)


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class FilesystemCapacityHeaderAbiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH",
        )}
        cls.env["LC_ALL"] = "C"
        cls.compiler = "/usr/bin/gcc"
        cls.builtin = Path(subprocess.check_output(
            [cls.compiler, "-print-file-name=include"], env=cls.env, text=True,
        ).strip())
        if not cls.builtin.is_absolute() or not cls.builtin.is_dir():
            raise AssertionError("missing raw GCC builtin include directory")

    def compile_profile(self, include: Path, language: str, feature: str,
                        largefile: bool, output: Path) -> subprocess.CompletedProcess[str]:
        is_cxx = language == "c++"
        source = CXX_PROBE if is_cxx else C_PROBE
        arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
        if is_cxx:
            arguments.append("-nostdinc++")
        features = {
            "gnu": ["-D_GNU_SOURCE"],
            "strict": ["-U_GNU_SOURCE"],
            "posix": ["-U_GNU_SOURCE", "-D_POSIX_C_SOURCE=200809L"],
            "xopen": ["-U_GNU_SOURCE", "-D_XOPEN_SOURCE=700"],
            "bsd": ["-U_GNU_SOURCE", "-D_BSD_SOURCE"],
        }
        mode = ["-D_LARGEFILE64_SOURCE", "-DCRABC_FILESYSTEM_CAPACITY_LARGEFILE64"] if largefile else [
            "-U_LARGEFILE64_SOURCE", "-DCRABC_FILESYSTEM_CAPACITY_BASE",
        ]
        arguments += ["-I", str(include), "-isystem", str(self.builtin),
                      "-fno-builtin", *features[feature], *mode]
        arguments += ["-c", str(source), "-o", str(output)] if is_cxx else ["-fsyntax-only", str(source)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_statvfs_counter_members_keep_unsigned_typedef_types(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/statvfs.h"
            original = header.read_text(encoding="utf-8")
            groups = (
                ("fsblkcnt_t f_blocks, f_bfree, f_bavail;", FIELDS[:3]),
                ("fsfilcnt_t f_files, f_ffree, f_favail;", FIELDS[3:]),
            )
            for anchor, _ in groups:
                self.assertEqual(original.count(anchor), 1)
            variants = [("clean", set()), *((name, {name}) for name, _ in FIELDS),
                        ("all six", {name for name, _ in FIELDS})]
            output = root / "probe.o"
            for label, wrong in variants:
                text = original
                if wrong:
                    for anchor, fields in groups:
                        replacement = " ".join(f"{'long' if name in wrong else kind} {name};"
                                               for name, kind in fields)
                        text = text.replace(anchor, replacement)
                try:
                    header.write_text(text, encoding="utf-8")
                    for language, feature, largefile in PROFILES:
                        with self.subTest(variant=label, language=language, feature=feature, largefile=largefile):
                            result = self.compile_profile(include, language, feature, largefile, output)
                            if wrong:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                            else:
                                self.assertEqual(result.returncode, 0, result.stderr)
                                if language == "c++":
                                    symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                                      env=self.env, text=True)
                                    for name in ("statfs", "fstatfs", "statvfs", "fstatvfs"):
                                        self.assertRegex(symbols, rf"(?m)\s+{name}$")
                                        self.assertNotRegex(symbols, rf"_Z.*{name}")
                            observed = {name for name, _ in FIELDS
                                        if f"statvfs member type: {name}" in result.stderr}
                            self.assertEqual(observed, wrong, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
