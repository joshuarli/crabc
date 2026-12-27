#!/usr/bin/env python3
"""Native project-only controls for independent tempnam/P_tmpdir visibility."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/temporary_names_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/temporary_names_header_abi_probe.cpp"
RUNNER = ROOT / "compat/x86_64/run_temporary_names_header_abi.sh"


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class TemporaryNamesHeaderAbiTests(unittest.TestCase):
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

    def compile_profile(self, include: Path, language: str, profile: str,
                        mode: str, output: Path) -> subprocess.CompletedProcess[str]:
        is_cxx = language == "c++"
        source = CXX_PROBE if is_cxx else C_PROBE
        arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
        # Match the paired driver's positive C++ default GNU feature selection.
        arguments += ["-nostdinc++"] if is_cxx else ["-U_GNU_SOURCE"]
        features = {
            "gnu": ["-D_GNU_SOURCE"], "bsd": ["-D_BSD_SOURCE"],
            "xopen700": ["-D_XOPEN_SOURCE=700"], "xopen800": ["-D_XOPEN_SOURCE=800"],
            "strict": ["-D__STRICT_ANSI__"], "posix": ["-D_POSIX_C_SOURCE=200809L"],
        }
        arguments += ["-I", str(include), "-isystem", str(self.builtin), "-H",
                      "-fno-builtin", *features[profile]]
        if mode == "tempnam-hidden":
            arguments += ["-DCRABC_REQUIRE_TEMPNAM_HIDDEN", "-Werror=implicit-function-declaration",
                          "-fsyntax-only", str(source)]
        elif mode == "p-tmpdir-hidden":
            arguments += ["-DCRABC_REQUIRE_P_TMPDIR_HIDDEN", "-fsyntax-only", str(source)]
        else:
            if is_cxx or profile not in ("strict", "posix"):
                arguments.append("-DCRABC_EXPECT_TEMPNAM")
            arguments += ["-c", str(source), "-o", str(output)] if is_cxx else ["-fsyntax-only", str(source)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_strict_posix_function_and_macro_are_independently_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "stdio.h"
            original = header.read_text(encoding="utf-8")
            anchor = "FILE *tmpfile(void);"
            self.assertEqual(original.count(anchor), 1)
            function = "char *tempnam(const char *, const char *);"
            macro = '#define P_tmpdir "/tmp"'
            variants = (
                ("clean", "", False, False),
                ("function", function, True, False),
                ("wrong-type function", "int tempnam(const char *, const char *);", True, False),
                ("macro", macro, False, True),
                ("malformed macro", "#define P_tmpdir ((crabc_nonexistent))", False, True),
                ("both", function + "\n" + macro, True, True),
            )
            for label, declarations, function_visible, macro_visible in variants:
                leak = ("\n#if !defined(_XOPEN_SOURCE) && !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\n"
                        + declarations + "\n#endif")
                try:
                    header.write_text(original.replace(anchor, anchor + leak) if declarations else original,
                                      encoding="utf-8")
                    for profile in ("strict", "posix"):
                        with self.subTest(profile=profile, variant=label, name="tempnam"):
                            result = self.compile_profile(include, "c", profile, "tempnam-hidden", output)
                            if function_visible:
                                self.assertEqual(result.returncode, 0, result.stderr)
                            else:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                                self.assertRegex(result.stderr, r"'tempnam' undeclared")
                                self.assertNotIn("P_tmpdir", result.stderr)
                        with self.subTest(profile=profile, variant=label, name="P_tmpdir"):
                            result = self.compile_profile(include, "c", profile, "p-tmpdir-hidden", output)
                            if macro_visible:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                                self.assertIn("P_tmpdir must remain hidden", result.stderr)
                                self.assertNotIn("crabc_nonexistent", result.stderr)
                            else:
                                self.assertEqual(result.returncode, 0, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_existing_visible_and_universal_profiles_keep_abi_and_linkage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "probe.o"
            profiles = (("c", "gnu"), ("c", "bsd"), ("c", "xopen700"), ("c", "xopen800"),
                        ("c", "strict"), ("c", "posix"), ("c++", "gnu"), ("c++", "strict"))
            for language, profile in profiles:
                with self.subTest(language=language, profile=profile):
                    result = self.compile_profile(ROOT / "include", language, profile, "normal", output)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if language == "c++":
                        symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                          env=self.env, text=True)
                        for name in ("tmpnam", "tempnam"):
                            self.assertRegex(symbols, rf"(?m)\s+{name}$")
                            self.assertNotRegex(symbols, rf"_Z.*{name}")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
