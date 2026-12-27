#!/usr/bin/env python3
"""Native project-only controls for the paired strict fileno visibility gate."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/stdio_permanent_fileno_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/stdio_permanent_fileno_header_abi_probe.cpp"


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class StdioPermanentFilenoHeaderAbiTests(unittest.TestCase):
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

    def compile_profile(self, include: Path, language: str, hidden: bool,
                        output: Path) -> subprocess.CompletedProcess[str]:
        is_cxx = language == "c++"
        source = CXX_PROBE if is_cxx else C_PROBE
        standard = "c++17" if is_cxx else "c11"
        arguments = ["-x", language, "-std=" + standard, "-nostdinc"]
        if hidden or is_cxx:
            arguments.append("-nostdinc++")
        arguments += ["-I", str(include), "-isystem", str(self.builtin), "-H", "-fno-builtin"]
        if hidden:
            arguments += ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_XOPEN_SOURCE",
                          "-U_POSIX_C_SOURCE", "-U_LARGEFILE64_SOURCE", "-U_DEFAULT_SOURCE",
                          "-DCRABC_STDIO_PERMANENT_FILENO_REQUIRE_HIDDEN", "-fsyntax-only", str(source)]
        else:
            arguments += ["-D_POSIX_C_SOURCE=200809L",
                          "-DCRABC_STDIO_PERMANENT_FILENO_" + ("CXX17" if is_cxx else "C11")]
            if is_cxx:
                arguments += ["-c", str(source), "-o", str(output)]
            else:
                arguments += ["-fsyntax-only", str(source)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_strict_hidden_name_is_independent_of_signature(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            for language in ("c", "c++"):
                with self.subTest(language=language, declaration="absent"):
                    result = self.compile_profile(ROOT / "include", language, True, output)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertRegex(result.stderr, r"'fileno' (undeclared|was not declared)")
                    self.assertNotIn("incompatible pointer type", result.stderr)
                    self.assertNotIn("invalid conversion", result.stderr)

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "stdio.h"
            original = header.read_text(encoding="utf-8")
            anchor = "FILE *tmpfile(void);"
            self.assertEqual(original.count(anchor), 1)
            # Either return type must make the hidden reference compile, so
            # the unchanged expected-failure gate rejects the visible name.
            for return_type in ("int", "long"):
                leak = ("\n#if !defined(_POSIX_SOURCE) && !defined(_POSIX_C_SOURCE) && "
                        "!defined(_XOPEN_SOURCE) && !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\n"
                        f"{return_type} fileno(FILE *);\n#endif")
                try:
                    header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                    for language in ("c", "c++"):
                        with self.subTest(language=language, declaration=return_type):
                            result = self.compile_profile(include, language, True, output)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn(str(header), result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_positive_posix_signature_and_cxx_linkage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "probe.o"
            for language in ("c", "c++"):
                with self.subTest(language=language):
                    result = self.compile_profile(ROOT / "include", language, False, output)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if language == "c++":
                        symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                          env=self.env, text=True)
                        self.assertRegex(symbols, r"(?m)\s+fileno$")
                        self.assertNotRegex(symbols, r"_Z.*fileno")


if __name__ == "__main__":
    unittest.main()
