#!/usr/bin/env python3
"""Native compile-only controls for independent wait3/wait4 visibility."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/wait_extensions_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/wait_extensions_header_abi_probe.cpp"
RUNNER = ROOT / "compat/x86_64/run_wait_extensions_header_abi.sh"
NAMES = ("wait3", "wait4")


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class WaitExtensionsHeaderAbiTests(unittest.TestCase):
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
                        hidden_name: str | None, output: Path) -> subprocess.CompletedProcess[str]:
        is_cxx = language == "c++"
        source = CXX_PROBE if is_cxx else C_PROBE
        arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
        if is_cxx:
            arguments.append("-nostdinc++")
        features = {"strict": [], "posix": ["-D_POSIX_C_SOURCE=200809L"],
                    "gnu": ["-D_GNU_SOURCE"], "bsd": ["-D_BSD_SOURCE"]}
        arguments += ["-I", str(include), "-isystem", str(self.builtin), "-H",
                      "-U_GNU_SOURCE", "-U_BSD_SOURCE", "-fno-builtin", *features[profile]]
        if hidden_name is not None:
            arguments += ["-Werror=implicit-function-declaration",
                          f"-DCRABC_WAIT_EXTENSIONS_EXPECT_{hidden_name.upper()}_HIDDEN",
                          "-fsyntax-only", str(source)]
        elif is_cxx:
            arguments += ["-DCRABC_WAIT_EXTENSIONS_VISIBLE", "-c", str(source), "-o", str(output)]
        else:
            arguments += ["-DCRABC_WAIT_EXTENSIONS_VISIBLE", "-fsyntax-only", str(source)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_strict_posix_hidden_names_are_independent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/wait.h"
            original = header.read_text(encoding="utf-8")
            anchor = "pid_t wait (int *);"
            self.assertEqual(original.count(anchor), 1)
            declarations = {"wait3": "pid_t wait3 (int *, int, struct rusage *);",
                            "wait4": "pid_t wait4 (pid_t, int *, int, struct rusage *);"}
            # Each independently visible name must compile in its own witness,
            # even while the other name remains absent. No calls are executed.
            for leaked in ((), ("wait3",), ("wait4",), NAMES):
                leak = ("\n#if !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\nstruct rusage;\n"
                        + "\n".join(declarations[name] for name in leaked) + "\n#endif")
                try:
                    header.write_text(original.replace(anchor, anchor + leak) if leaked else original,
                                      encoding="utf-8")
                    for language in ("c", "c++"):
                        for profile in ("strict", "posix"):
                            for name in NAMES:
                                with self.subTest(language=language, profile=profile, leaked=leaked, name=name):
                                    result = self.compile_profile(include, language, profile, name, output)
                                    if name in leaked:
                                        self.assertEqual(result.returncode, 0, result.stderr)
                                    else:
                                        self.assertNotEqual(result.returncode, 0, result.stdout)
                                        self.assertRegex(result.stderr, rf"'{name}' (undeclared|was not declared)")
                                    self.assertIn(str(header), result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_visible_gnu_bsd_profiles_keep_abi_and_cxx_linkage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "probe.o"
            for language in ("c", "c++"):
                for profile in ("gnu", "bsd"):
                    with self.subTest(language=language, profile=profile):
                        result = self.compile_profile(ROOT / "include", language, profile, None, output)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        if language == "c++":
                            symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                              env=self.env, text=True)
                            for name in NAMES:
                                self.assertRegex(symbols, rf"(?m)\s+{name}$")
                            self.assertNotRegex(symbols, r"_Z(5wait3|5wait4)")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
