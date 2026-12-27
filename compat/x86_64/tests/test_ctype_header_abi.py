#!/usr/bin/env python3
"""Native project-only strict-C controls for independent extended ctype names."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/ctype_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/ctype_header_abi_probe.cpp"
RUNNER = ROOT / "compat/x86_64/run_ctype_header_abi.sh"

STRICT = ["-D__STRICT_ANSI__", "-DCRABC_ASSERT_LEGACY_CASE_MACROS_HIDDEN",
          "-DCRABC_EXPECT_C_FAST_CTYPE"]
EXTENDED = ["-DCRABC_EXPECT_EXTENDED_CTYPE", "-DCRABC_EXPECT_C_FAST_CTYPE"]


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class CtypeHeaderAbiTests(unittest.TestCase):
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

    def compile_profile(self, include: Path, language: str,
                        definitions: list[str]) -> subprocess.CompletedProcess[str]:
        is_cxx = language == "c++"
        source = CXX_PROBE if is_cxx else C_PROBE
        arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
        arguments += ["-nostdinc++"] if is_cxx else ["-Werror=implicit-function-declaration"]
        arguments += ["-I", str(include), "-isystem", str(self.builtin),
                      *definitions, "-fsyntax-only", str(source)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_strict_extended_declarations_are_independently_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "ctype.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int isalnum(int);"
            self.assertEqual(original.count(anchor), 1)
            variants = (
                ("clean", "", ()),
                ("isascii", "int isascii(int);", ("isascii",)),
                ("toascii", "int toascii(int);", ("toascii",)),
                ("wrong isascii", "long isascii(int);", ("isascii",)),
                ("wrong toascii", "long toascii(int);", ("toascii",)),
                ("both", "int isascii(int);\nint toascii(int);", ("isascii", "toascii")),
                ("both wrong", "long isascii(int);\nlong toascii(int);", ("isascii", "toascii")),
            )
            for label, declarations, visible in variants:
                leak = ("\n#if !defined(_POSIX_SOURCE) && !defined(_POSIX_C_SOURCE) && "
                        "!defined(_XOPEN_SOURCE) && !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\n"
                        + declarations + "\n#endif")
                try:
                    header.write_text(original.replace(anchor, anchor + leak) if declarations else original,
                                      encoding="utf-8")
                    # The original strict positive macro assertions remain satisfied.
                    positive = self.compile_profile(include, "c", STRICT)
                    self.assertEqual(positive.returncode, 0, positive.stderr)
                    for name in ("isascii", "toascii"):
                        with self.subTest(variant=label, name=name):
                            result = self.compile_profile(
                                include, "c", STRICT + [f"-DCRABC_REQUIRE_{name.upper()}_HIDDEN"])
                            if name in visible:
                                self.assertEqual(result.returncode, 0, result.stderr)
                            else:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                                self.assertRegex(result.stderr, rf"'{name}' undeclared")
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_existing_normal_profiles_keep_ctype_contract(self) -> None:
        profiles = (
            ("c", STRICT),
            ("c", ["-D_POSIX_C_SOURCE=200809L", *EXTENDED]),
            ("c", ["-D_XOPEN_SOURCE=700", *EXTENDED]),
            ("c", ["-D_GNU_SOURCE", *EXTENDED]),
            ("c", ["-D_BSD_SOURCE", *EXTENDED]),
            ("c++", ["-DCRABC_REQUIRE_C_FAST_CTYPE_HIDDEN"]),
            ("c++", ["-D_GNU_SOURCE", "-DCRABC_EXPECT_EXTENDED_CTYPE",
                     "-DCRABC_REQUIRE_C_FAST_CTYPE_HIDDEN"]),
        )
        for language, definitions in profiles:
            with self.subTest(language=language, definitions=definitions):
                result = self.compile_profile(ROOT / "include", language, definitions)
                self.assertEqual(result.returncode, 0, result.stderr)
        combined = self.compile_profile(
            ROOT / "include", "c", STRICT + ["-DCRABC_REQUIRE_EXTENDED_CTYPE_HIDDEN"])
        self.assertNotEqual(combined.returncode, 0, combined.stdout)
        for name in ("isascii", "toascii", "_tolower", "_toupper"):
            self.assertIn(f"'{name}'", combined.stderr)

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
