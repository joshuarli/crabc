#!/usr/bin/env python3
"""Focused contract for the x86 direct public <sys/time.h> ABI slice."""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from header_abi_dispatch import assert_header_abi_dispatches


ROOT = Path(__file__).resolve().parents[3]
HEADER = ROOT / "include" / "sys" / "time.h"
RUNNER = ROOT / "compat" / "x86_64" / "run_sys_time_direct_header_abi.sh"
C_PROBE = ROOT / "compat" / "x86_64" / "sys_time_direct_header_abi_probe.c"
CXX_PROBE = ROOT / "compat" / "x86_64" / "sys_time_direct_header_abi_probe.cpp"
DISPATCHER = ROOT / "scripts" / "dev-x86_64.sh"


class SysTimeDirectHeaderAbiTests(unittest.TestCase):
    def test_sys_time_preserves_the_pinned_baseline_and_cxx_linkage_boundary(self) -> None:
        header = HEADER.read_text(encoding="utf-8")

        self.assertIn('#ifdef __cplusplus\nextern "C" {\n#endif', header)
        self.assertIn("int gettimeofday(struct timeval *__restrict, void *__restrict);", header)
        self.assertIn("#define ITIMER_REAL 0", header)
        self.assertIn("struct itimerval", header)
        self.assertIn("int getitimer(int, struct itimerval *);", header)
        self.assertIn("int setitimer(int, const struct itimerval *__restrict,", header)
        self.assertIn("int utimes(const char *, const struct timeval [2]);", header)
        self.assertLess(header.index("int gettimeofday"), header.index("#if defined(_GNU_SOURCE)"))

    def test_probes_and_runner_close_the_seven_profile_direct_header_matrix(self) -> None:
        for probe in (C_PROBE.read_text(encoding="utf-8"), CXX_PROBE.read_text(encoding="utf-8")):
            for phrase in (
                "sizeof(struct itimerval) == 32",
                "itimerval, it_value) == 16",
                "ITIMER_REAL == 0",
                "gettimeofday",
                "getitimer",
                "setitimer",
                "utimes",
                "CRABC_SYS_TIME_REQUIRE_GNU_BSD",
                "futimesat",
                "timerisset",
                "return selected + (",
                "timeradd(&first, &second, &result),",
                "timersub(&second, &first, &result),",
                "CRABC_SYS_TIME_REQUIRE_GNU",
                "TIMEVAL_TO_TIMESPEC",
                "TIMEVAL_TO_TIMESPEC(&timeval_value, &timespec_value),",
                "TIMESPEC_TO_TIMEVAL(&timeval_value, &timespec_value),",
                "CRABC_SYS_TIME_REQUIRE_GNU_BSD_HIDDEN",
                "CRABC_SYS_TIME_REQUIRE_GNU_HIDDEN",
            ):
                self.assertIn(phrase, probe)
            self.assertNotIn("main(", probe)

        syntax = subprocess.run(
            ["bash", "-n", str(RUNNER)],
            cwd=ROOT,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertEqual(stat.S_IMODE(RUNNER.stat().st_mode), 0o755)
        runner = RUNNER.read_text(encoding="utf-8")
        for phrase in (
            "readonly CANDIDATE_CC=/usr/bin/gcc",
            "readonly EXPECTED_PROFILE_COUNT=7",
            "c11-gnu cxx17-gnu c11-strict c11-posix-2008 c11-xopen-700 c11-bsd cxx17-strict",
            "cxx17-strict) printf '%s\\n' '-U_GNU_SOURCE'",
            "-nostdinc",
            "-nostdinc++",
            "candidate trace reached pinned musl despite -nostdinc",
            "trace escaped its declared header roots",
            "trace omitted ${root}/sys/select.h",
            "nm --undefined-only",
            "retained a mangled sys/time reference",
            "GNU/BSD sys/time declarations",
            "GNU sys/time conversion macros",
        ):
            self.assertIn(phrase, runner)

    @unittest.skipUnless(
        platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
        "real C project-header compiler evidence requires native Linux x86-64",
    )
    def test_c_hidden_futimes_probe_depends_on_name_visibility_not_signature(self) -> None:
        env = os.environ.copy()
        for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
                    "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH"):
            env.pop(key, None)
        env["LC_ALL"] = "C"
        compiler = "/usr/bin/gcc"
        builtin = Path(subprocess.run(
            [compiler, "-print-file-name=include"], env=env, check=True,
            capture_output=True, text=True,
        ).stdout.strip())
        self.assertTrue(builtin.is_absolute() and builtin.is_dir(), builtin)

        def compile_hidden(include: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [compiler, "-x", "c", "-std=c11", "-nostdinc", "-I", str(include),
                 "-isystem", str(builtin), "-H", "-fno-builtin",
                 "-DCRABC_SYS_TIME_REQUIRE_GNU_BSD_HIDDEN", "-fsyntax-only", str(C_PROBE)],
                env=env, capture_output=True, text=True, check=False,
            )

        hidden = compile_hidden(ROOT / "include")
        self.assertNotEqual(hidden.returncode, 0, hidden.stdout)
        self.assertIn("'futimes' undeclared", hidden.stderr)
        self.assertNotIn("unknown type name", hidden.stderr)

        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/time.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int gettimeofday(struct timeval *__restrict, void *__restrict);"
            self.assertEqual(original.count(anchor), 1)
            # Leak only into strict C. A correct *or* wrong signature must make
            # the hidden probe compile, so the runner rejects either leak.
            for result_type in ("int", "long"):
                with self.subTest(result_type=result_type):
                    leak = (
                        "\n#if !defined(__cplusplus) && !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\n"
                        f"{result_type} futimes(int, const struct timeval [2]);\n#endif"
                    )
                    try:
                        header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                        result = compile_hidden(include)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(str(header), result.stderr)
                    finally:
                        header.write_text(original, encoding="utf-8")

    @unittest.skipUnless(
        platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
        "real C++ project-header compiler evidence requires native Linux x86-64",
    )
    def test_cxx_hidden_futimes_probe_depends_on_name_visibility_not_signature(self) -> None:
        env = os.environ.copy()
        for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
                    "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH"):
            env.pop(key, None)
        env["LC_ALL"] = "C"
        compiler = "/usr/bin/gcc"
        builtin = Path(subprocess.run(
            [compiler, "-print-file-name=include"], env=env, check=True,
            capture_output=True, text=True,
        ).stdout.strip())
        self.assertTrue(builtin.is_absolute() and builtin.is_dir(), builtin)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def compile_hidden(include: Path) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [compiler, "-x", "c++", "-std=c++17", "-nostdinc++", "-nostdinc",
                     "-I", str(include), "-isystem", str(builtin), "-H", "-fno-builtin",
                     "-U_GNU_SOURCE", "-DCRABC_SYS_TIME_REQUIRE_GNU_BSD_HIDDEN",
                     "-c", "-o", str(root / "hidden.o"), str(CXX_PROBE)],
                    env=env, capture_output=True, text=True, check=False,
                )

            hidden = compile_hidden(ROOT / "include")
            self.assertNotEqual(hidden.returncode, 0, hidden.stdout)
            self.assertIn("'futimes' was not declared", hidden.stderr)
            self.assertNotIn("invalid conversion", hidden.stderr)

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/time.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int gettimeofday(struct timeval *__restrict, void *__restrict);"
            self.assertEqual(original.count(anchor), 1)
            for result_type in ("int", "long"):
                with self.subTest(result_type=result_type):
                    # C++-only strict-profile leaks must make the probe compile
                    # even if the exposed function has an incorrect return type.
                    leak = (
                        "\n#if defined(__cplusplus) && !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\n"
                        f"{result_type} futimes(int, const struct timeval [2]);\n#endif"
                    )
                    try:
                        header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                        result = compile_hidden(include)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(str(header), result.stderr)
                    finally:
                        header.write_text(original, encoding="utf-8")

    @unittest.skipUnless(
        platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
        "real project-header compiler evidence requires native Linux x86-64",
    )
    def test_candidate_gnu_bsd_name_visibility_is_independent(self) -> None:
        """Project-only guard regression, not an additional pinned-musl assertion."""
        env = os.environ.copy()
        for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
                    "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH"):
            env.pop(key, None)
        env["LC_ALL"] = "C"
        compiler = "/usr/bin/gcc"
        builtin = Path(subprocess.run(
            [compiler, "-print-file-name=include"], env=env, check=True,
            capture_output=True, text=True,
        ).stdout.strip())
        self.assertTrue(builtin.is_absolute() and builtin.is_dir(), builtin)

        profiles = {
            "c11-strict": ("c", ()),
            "c11-posix-2008": ("c", ("-D_POSIX_C_SOURCE=200809L",)),
            "c11-xopen-700": ("c", ("-D_XOPEN_SOURCE=700",)),
            "c11-bsd": ("c", ("-D_BSD_SOURCE",)),
            "cxx17-strict": ("c++", ("-U_GNU_SOURCE",)),
            "c11-gnu": ("c", ("-D_GNU_SOURCE",)),
            "cxx17-gnu": ("c++", ("-D_GNU_SOURCE",)),
        }
        strict = ("c11-strict", "c11-posix-2008", "c11-xopen-700", "cxx17-strict")
        gnu = ("c11-gnu", "cxx17-gnu")
        macros = ("TIMEVAL_TO_TIMESPEC", "TIMESPEC_TO_TIMEVAL")
        functions = ("futimes", "futimesat", "lutimes")

        def compile_check(include: Path, profile: str, source: str) -> subprocess.CompletedProcess[str]:
            language, flags = profiles[profile]
            standard = ["-std=c11"] if language == "c" else ["-std=c++17", "-nostdinc++"]
            return subprocess.run(
                [compiler, "-x", language, *standard, "-nostdinc", "-I", str(include),
                 "-isystem", str(builtin), "-fno-builtin", *flags, "-fsyntax-only", "-"],
                input="#include <sys/time.h>\n" + source + "\n",
                env=env, capture_output=True, text=True, check=False,
            )

        def absent(name: str, is_function: bool) -> str:
            # Do not expand a macro: even a broken replacement must be rejected.
            source = f'#ifdef {name}\n#error "{name} exposed"\n#endif\n'
            if is_function:
                # An independent ordinary-identifier collision check rejects any
                # visible declaration, without depending on signature or error text.
                source += f"typedef struct crabc_hidden_identifier_{name} {name};"
            return source

        def present(name: str, is_function: bool) -> str:
            if is_function:
                return f"extern int crabc_visible_name[sizeof(&{name}) > 0 ? 1 : -1];"
            return f'#ifndef {name}\n#error "{name} absent"\n#endif'

        for name in (*macros, *functions):
            is_function = name in functions
            hidden_profiles = strict if is_function else (*strict, "c11-bsd")
            visible_profiles = (*gnu, "c11-bsd") if is_function else gnu
            for profile in hidden_profiles:
                with self.subTest(name=name, profile=profile, expected="absent"):
                    result = compile_check(ROOT / "include", profile, absent(name, is_function))
                    self.assertEqual(result.returncode, 0, result.stderr)
            for profile in visible_profiles:
                with self.subTest(name=name, profile=profile, expected="present"):
                    result = compile_check(ROOT / "include", profile, present(name, is_function))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    rejected = compile_check(ROOT / "include", profile, absent(name, is_function))
                    self.assertNotEqual(rejected.returncode, 0, rejected.stdout)
                    self.assertIn(name, rejected.stderr)

        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/time.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int gettimeofday(struct timeval *__restrict, void *__restrict);"
            self.assertEqual(original.count(anchor), 1)
            for name in (*macros, *functions):
                is_function = name in functions
                if is_function:
                    variants = (f"long {name}(void);", f"#define {name}(x) ((crabc_nonexistent))")
                    guard = "!defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)"
                    hidden_profiles = ("c11-strict", "cxx17-strict")
                else:
                    variants = (f"#define {name}(x,y) ((crabc_nonexistent))",)
                    guard = "!defined(_GNU_SOURCE)"
                    hidden_profiles = ("c11-strict", "c11-bsd", "cxx17-strict")
                for declaration in variants:
                    try:
                        leak = f"\n#if {guard}\n{declaration}\n#endif"
                        header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                        for profile in hidden_profiles:
                            with self.subTest(name=name, declaration=declaration, profile=profile):
                                rejected = compile_check(include, profile, absent(name, is_function))
                                self.assertNotEqual(rejected.returncode, 0, rejected.stdout)
                                self.assertIn(name, rejected.stderr)
                    finally:
                        header.write_text(original, encoding="utf-8")

    def test_dispatcher_exposes_the_direct_sys_time_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self, ROOT, "sys-time-direct", "run_sys_time_direct_header_abi.sh"
        )


if __name__ == "__main__":
    unittest.main()
