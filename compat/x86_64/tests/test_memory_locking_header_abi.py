#!/usr/bin/env python3
"""Native project-only controls for the paired mlock2 visibility gate."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/memory_locking_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/memory_locking_header_abi_probe.cpp"
GNU_PROFILES = ("c11-gnu", "cxx17-gnu")
HIDDEN_PROFILES = ("c11-strict", "cxx17-strict", "c11-posix-2008", "cxx17-posix-2008")


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class MemoryLockingHeaderAbiTests(unittest.TestCase):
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

    def compile_profile(self, include: Path, profile: str, hidden: bool,
                        output: Path) -> subprocess.CompletedProcess[str]:
        if profile in GNU_PROFILES:
            features = ["-U_BSD_SOURCE", "-U_LARGEFILE64_SOURCE", "-D_GNU_SOURCE",
                        "-DCRABC_MEMORY_LOCKING_GNU"]
        elif profile in HIDDEN_PROFILES:
            features = ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_LARGEFILE64_SOURCE"]
            if profile.endswith("posix-2008"):
                features.append("-D_POSIX_C_SOURCE=200809L")
        else:
            raise AssertionError(f"unknown profile {profile}")
        arguments = ["-nostdinc", "-I", str(include), "-isystem", str(self.builtin),
                     "-H", "-fno-builtin", *features]
        if hidden:
            arguments.append("-DCRABC_MEMORY_LOCKING_REQUIRE_GNU_HIDDEN")
        if profile.startswith("cxx17"):
            arguments = ["-x", "c++", "-std=c++17", "-nostdinc++", *arguments,
                         "-c", "-o", str(output), str(CXX_PROBE)]
        else:
            arguments = ["-x", "c", "-std=c11", "-Werror=implicit-function-declaration",
                         *arguments, "-fsyntax-only", str(C_PROBE)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_hidden_name_probe_is_independent_of_signature(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            for profile in HIDDEN_PROFILES:
                with self.subTest(profile=profile, declaration="absent"):
                    result = self.compile_profile(ROOT / "include", profile, True, output)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertRegex(result.stderr, r"'mlock2' (undeclared|was not declared)")
                    self.assertNotIn("expected identifier", result.stderr)
                    self.assertNotIn("invalid conversion", result.stderr)

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/mman.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int mlock(const void *, size_t);"
            self.assertEqual(original.count(anchor), 1)
            # Both correct and wrong-signature declarations must be observable
            # even when MLOCK_ONFAULT remains hidden.
            for return_type in ("int", "long"):
                leak = (f"\n#if !defined(_GNU_SOURCE)\n{return_type} mlock2(const void *, size_t, unsigned);"
                        "\n#endif")
                try:
                    header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                    for profile in HIDDEN_PROFILES:
                        with self.subTest(profile=profile, declaration=return_type):
                            result = self.compile_profile(include, profile, True, output)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn(str(header), result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_normal_profiles_keep_positive_abi_and_hidden_flag_check(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            for profile in (*HIDDEN_PROFILES, *GNU_PROFILES):
                with self.subTest(profile=profile):
                    result = self.compile_profile(ROOT / "include", profile, False, output)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if profile.startswith("cxx17"):
                        symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                          env=self.env, text=True)
                        expected = ("mlock", "munlock", "mlock2") if profile in GNU_PROFILES else ("mlock", "munlock")
                        for symbol in expected:
                            self.assertRegex(symbols, rf"(?m)\s+{symbol}$")
                        self.assertNotRegex(symbols, r"_Z.*mlock")

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/mman.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int mlock(const void *, size_t);"
            self.assertEqual(original.count(anchor), 1)
            leak = "\n#if !defined(_GNU_SOURCE)\n#define MLOCK_ONFAULT 99\n#endif"
            try:
                header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                for profile in HIDDEN_PROFILES:
                    with self.subTest(profile=profile, flag="MLOCK_ONFAULT"):
                        result = self.compile_profile(include, profile, False, output)
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn("MLOCK_ONFAULT must remain hidden", result.stderr)
            finally:
                header.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
