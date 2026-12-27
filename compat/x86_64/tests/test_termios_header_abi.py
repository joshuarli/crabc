#!/usr/bin/env python3
"""Native project-only controls for the public termios control-character array."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/termios_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/termios_header_abi_probe.cpp"
RUNNER = ROOT / "compat/x86_64/run_termios_header_abi.sh"


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class TermiosHeaderAbiTests(unittest.TestCase):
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

    def compile_profile(self, include: Path, language: str) -> subprocess.CompletedProcess[str]:
        is_cxx = language == "c++"
        source = CXX_PROBE if is_cxx else C_PROBE
        arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
        arguments += ["-nostdinc++"] if is_cxx else ["-DCRABC_PROJECT_HEADERS"]
        arguments += ["-I", str(include), "-isystem", str(self.builtin), "-fsyntax-only", str(source)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_control_character_array_type_and_extent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "bits/termios.h"
            original = header.read_text(encoding="utf-8")
            anchor = "cc_t c_cc[NCCS];"
            self.assertEqual(original.count(anchor), 1)
            variants = (
                ("clean", anchor),
                ("extent +1", "cc_t c_cc[NCCS + 1];"),
                ("extent +2", "cc_t c_cc[NCCS + 2];"),
                ("extent +3", "cc_t c_cc[NCCS + 3];"),
                ("signed element", "signed char c_cc[NCCS];"),
            )
            for label, replacement in variants:
                try:
                    header.write_text(original.replace(anchor, replacement), encoding="utf-8")
                    for language in ("c", "c++"):
                        with self.subTest(variant=label, language=language):
                            result = self.compile_profile(include, language)
                            if label == "clean":
                                self.assertEqual(result.returncode, 0, result.stderr)
                            else:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                                self.assertIn("termios c_cc array type and extent", result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
