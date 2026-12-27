#!/usr/bin/env python3
"""Native project-only controls for the paired memfd_create visibility gate."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/memfd_create_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/memfd_create_header_abi_probe.cpp"
GNU_PROFILES = ("c11-gnu", "cxx17-gnu")
HIDDEN_PROFILES = ("c-default", "c11-strict", "c11-posix-2008", "c11-xopen-700", "c11-bsd", "cxx17-strict")
FLAGS = ("MFD_CLOEXEC", "MFD_ALLOW_SEALING", "MFD_HUGETLB")


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class MemfdCreateHeaderAbiTests(unittest.TestCase):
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
        features = {
            "c-default": ["-U_GNU_SOURCE", "-U_BSD_SOURCE"],
            "c11-strict": ["-U_GNU_SOURCE", "-U_BSD_SOURCE"],
            "c11-posix-2008": ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-D_POSIX_C_SOURCE=200809L"],
            "c11-xopen-700": ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-D_XOPEN_SOURCE=700"],
            "c11-bsd": ["-U_GNU_SOURCE", "-D_BSD_SOURCE"],
            "c11-gnu": ["-U_BSD_SOURCE", "-D_GNU_SOURCE"],
            "cxx17-gnu": ["-U_BSD_SOURCE", "-D_GNU_SOURCE"],
            "cxx17-strict": ["-U_GNU_SOURCE", "-U_BSD_SOURCE"],
        }
        arguments = ["-nostdinc", "-I", str(include), "-isystem", str(self.builtin),
                     "-H", "-fno-builtin", *features[profile]]
        if hidden:
            arguments.append("-DCRABC_MEMFD_CREATE_REQUIRE_GNU_HIDDEN")
        elif profile in GNU_PROFILES:
            arguments.append("-DCRABC_MEMFD_CREATE_REQUIRE_GNU")
        if profile.startswith("cxx17"):
            arguments = ["-x", "c++", "-std=c++17", "-nostdinc++", *arguments,
                         "-c", "-o", str(output), str(CXX_PROBE)]
        elif profile == "c-default":
            arguments = ["-x", "c", *arguments, "-fsyntax-only", str(C_PROBE)]
        else:
            arguments = ["-x", "c", "-std=c11", *arguments,
                         "-Werror=implicit-function-declaration", "-fsyntax-only", str(C_PROBE)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_hidden_name_probe_is_independent_of_flags_and_signature(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            for profile in HIDDEN_PROFILES:
                with self.subTest(profile=profile, declaration="absent"):
                    result = self.compile_profile(ROOT / "include", profile, True, output)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertRegex(result.stderr, r"'memfd_create' (undeclared|was not declared)")
                    for flag in FLAGS:
                        self.assertNotIn(flag, result.stderr)

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/mman.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int mlock(const void *, size_t);"
            self.assertEqual(original.count(anchor), 1)
            # Leak the declaration alone, with all GNU MFD macros still hidden.
            # Even a wrong return type must make the hidden name probe succeed.
            for return_type in ("int", "long"):
                leak = (f"\n#if !defined(_GNU_SOURCE)\n{return_type} memfd_create(const char *, unsigned);"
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

    def test_normal_profiles_keep_positive_abi_and_hidden_flag_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            for profile in (*GNU_PROFILES, *HIDDEN_PROFILES):
                with self.subTest(profile=profile):
                    result = self.compile_profile(ROOT / "include", profile, False, output)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if profile == "cxx17-gnu":
                        symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                          env=self.env, text=True)
                        self.assertRegex(symbols, r"(?m)\s+memfd_create$")
                        self.assertNotRegex(symbols, r"_Z.*memfd_create")

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/mman.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int mlock(const void *, size_t);"
            self.assertEqual(original.count(anchor), 1)
            for flag in FLAGS:
                leak = f"\n#if !defined(_GNU_SOURCE)\n#define {flag} 99\n#endif"
                try:
                    header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                    for profile in ("c11-strict", "cxx17-strict"):
                        with self.subTest(profile=profile, flag=flag):
                            result = self.compile_profile(include, profile, False, output)
                            self.assertNotEqual(result.returncode, 0, result.stdout)
                            self.assertIn(f"{flag} must remain hidden", result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
