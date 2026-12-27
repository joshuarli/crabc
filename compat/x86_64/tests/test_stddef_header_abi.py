#!/usr/bin/env python3
"""Focused structural contract for the x86 pinned-musl <stddef.h> matrix."""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat" / "x86_64" / "stddef_header_abi_probe.c"
CXX_PROBE = ROOT / "compat" / "x86_64" / "stddef_header_abi_probe.cpp"
RUNNER = ROOT / "compat" / "x86_64" / "run_stddef_header_abi.sh"
STDDEF_HEADER = ROOT / "include" / "stddef.h"


class StddefHeaderAbiTests(unittest.TestCase):
    def test_shared_header_uses_musl_request_body(self) -> None:
        header = STDDEF_HEADER.read_text(encoding="utf-8")

        self.assertNotIn("__x86_64__", header)
        self.assertNotIn("__aarch64__", header)
        for phrase in (
            "#ifndef _STDDEF_H\n",
            "#define NULL ((void*)0)\n",
            "#define __NEED_ptrdiff_t\n",
            "#define __NEED_size_t\n",
            "#define __NEED_wchar_t\n",
            "#define __NEED_max_align_t\n",
            "#include <bits/alltypes.h>\n",
            "#if __GNUC__ > 3\n",
            "#define offsetof(type, member) __builtin_offsetof(type, member)\n",
        ):
            self.assertIn(phrase, header)

        alltypes = (ROOT / "include/bits/alltypes.h").read_text(encoding="utf-8")
        for phrase in ("#define _Addr long", "typedef unsigned _Addr size_t;",
                       "typedef _Addr ptrdiff_t;", "typedef unsigned wchar_t;",
                       "typedef struct { long long __ll; long double __ld; } max_align_t;"):
            self.assertIn(phrase, alltypes)

    def test_probes_cover_c_and_cpp_stddef_contract(self) -> None:
        c_probe = C_PROBE.read_text(encoding="utf-8")
        cxx_probe = CXX_PROBE.read_text(encoding="utf-8")

        for probe in (c_probe, cxx_probe):
            self.assertIn("#include <stddef.h>", probe)
            self.assertIn("_STDDEF_H", probe)
            self.assertIn("_CRABC_STDDEF_H", probe)
            self.assertIn("__NEED_max_align_t", probe)
            self.assertIn("sizeof(max_align_t) == 32", probe)
            self.assertIn("offsetof(", probe)
            self.assertIn("crabc_stddef_null_pointer", probe)
            self.assertNotIn("main(", probe)

        self.assertIn("_Generic", c_probe)
        self.assertIn("_Alignof", c_probe)
        self.assertIn("__is_same", cxx_probe)
        self.assertIn("decltype(NULL)", cxx_probe)
        self.assertIn("alignof", cxx_probe)

    def test_runner_is_a_closed_seven_profile_compile_only_gate(self) -> None:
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
            "readonly MUSL_ROOT=/opt/musl-1.2.6",
            "readonly ORACLE_CC=/usr/local/bin/crabc-x86_64-musl-gcc",
            "readonly CANDIDATE_CC=/usr/bin/gcc",
            "readonly -a PROFILES=(c11-strict c11-posix-2008 c11-xopen-700 c11-gnu c11-bsd cxx17-strict cxx17-gnu)",
            "-nostdinc",
            "-nostdinc++",
            "-idirafter",
            "-H",
            "stddef.h bits/alltypes.h",
            "makes no claim about archive linkage nor",
            "runtime allocation behavior",
            "compile-only evidence",
            "pinned-musl/project C/C++ <stddef.h> ABI",
        ):
            self.assertIn(phrase, runner)


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class StddefOffsetBehaviorTests(unittest.TestCase):
    def test_offsetof_keeps_size_t_and_full_width_nested_offsets(self) -> None:
        env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH",
        )}
        env["LC_ALL"] = "C"
        compiler = "/usr/bin/gcc"
        builtin = Path(subprocess.check_output(
            [compiler, "-print-file-name=include"], env=env, text=True,
        ).strip())
        self.assertTrue(builtin.is_absolute() and builtin.is_dir())
        profiles = (
            ("c", ["-D__STRICT_ANSI__"]), ("c", ["-D_POSIX_C_SOURCE=200809L"]),
            ("c", ["-D_XOPEN_SOURCE=700"]), ("c", ["-D_GNU_SOURCE"]),
            ("c", ["-D_BSD_SOURCE=1"]), ("c++", ["-D__STRICT_ANSI__"]),
            ("c++", ["-D_GNU_SOURCE"]),
        )
        variants = (
            ("clean", "", set()),
            ("unsigned int type and width", "((unsigned int)__builtin_offsetof(type, member))",
             {"type", "wide"}),
            ("unsigned int truncation", "((size_t)(unsigned int)__builtin_offsetof(type, member))",
             {"wide"}),
            ("unsigned short truncation", "((size_t)(unsigned short)__builtin_offsetof(type, member))",
             {"nested", "wide"}),
        )

        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "stddef.h"
            original = header.read_text(encoding="utf-8")
            # Keep the literal builtin spelling present. A later definition must
            # not evade the executable offset checks just because that text exists.
            final_guard = original.rfind("#endif")
            self.assertNotEqual(final_guard, -1)
            for label, replacement, expected in variants:
                text = original
                if replacement:
                    text = (original[:final_guard] + "#undef offsetof\n#define offsetof(type, member) "
                            + replacement + "\n\n" + original[final_guard:])
                try:
                    header.write_text(text, encoding="utf-8")
                    for language, features in profiles:
                        with self.subTest(variant=label, language=language, features=features):
                            is_cxx = language == "c++"
                            arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
                            arguments += ["-nostdinc++"] if is_cxx else ["-Werror=implicit-function-declaration"]
                            arguments += ["-I", str(include), "-idirafter", str(builtin),
                                          "-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE",
                                          "-U_XOPEN_SOURCE", "-U_POSIX_C_SOURCE", "-fno-builtin", *features,
                                          "-fsyntax-only", str(CXX_PROBE if is_cxx else C_PROBE)]
                            result = subprocess.run([compiler, *arguments], env=env, cwd=ROOT,
                                                    capture_output=True, text=True, check=False)
                            if expected:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                            else:
                                self.assertEqual(result.returncode, 0, result.stderr)
                            observed = {name for name in ("type", "nested", "wide")
                                        if f"offsetof contract: {name}" in result.stderr}
                            self.assertEqual(observed, expected, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
