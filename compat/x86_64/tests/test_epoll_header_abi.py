#!/usr/bin/env python3
"""The x86 <sys/epoll.h> gate accepts the project header and rejects broken ones."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from header_abi_dispatch import assert_header_abi_dispatches
from header_abi_tree import ORACLE_CC, header_tree


ROOT = Path(__file__).resolve().parents[3]
PACKED = "__attribute__ ((__packed__))"
NO_FEATURE_MACRO = "!defined(_GNU_SOURCE) && !defined(_POSIX_C_SOURCE) && !defined(_XOPEN_SOURCE) && !defined(_BSD_SOURCE)"


class EpollHeaderAbiTests(unittest.TestCase):
    @unittest.skipUnless(ORACLE_CC.is_file(), "needs the pinned musl compiler of the x86-64 image")
    def test_the_gate_accepts_the_header_and_names_what_breaks_it(self) -> None:
        with header_tree("epoll") as tree:
            result = tree.run()
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            self.assertIn("PASS (7 profiles; compile-only)", result.stdout)

            for what, old, new, message in (
                ("unpacked event", PACKED, "", "c11-gnu project-header candidate failed: "),
                ("ioctl type", "EPOLL_IOC_TYPE 0x8A", "EPOLL_IOC_TYPE 0x8B", "c11-gnu project-header candidate failed: "),
                ("signature", "epoll_pwait(int, struct epoll_event *, int, int, const sigset_t *)",
                 "epoll_pwait(int, struct epoll_event *, int, int, sigset_t *)", "c11-gnu project-header candidate failed: "),
                ("musl header", "#include <stdint.h>", "#include <stdint.h>\n#include \"/opt/musl-1.2.6/include/ctype.h\"",
                 "c11-gnu candidate trace reached pinned musl"),
                ("host header", "#include <stdint.h>", "#include <stdint.h>\n#include \"/usr/include/ctype.h\"",
                 "c11-gnu candidate trace escaped its declared header roots"),
            ):
                with self.subTest(what), tree.changed("sys/epoll.h", old, new):
                    self.assert_rejected(tree.run(), message)

    @unittest.skipUnless(ORACLE_CC.is_file(), "needs the pinned musl compiler of the x86-64 image")
    def test_each_profile_is_compiled(self) -> None:
        with header_tree("epoll") as tree:
            for profile, condition in (
                ("cxx17-gnu", "defined(__cplusplus)"),
                ("c11-strict", f"!defined(__cplusplus) && {NO_FEATURE_MACRO}"),
                ("c11-posix-2008", "defined(_POSIX_C_SOURCE) && !defined(__cplusplus)"),
                ("c11-xopen-700", "defined(_XOPEN_SOURCE) && !defined(__cplusplus)"),
                ("c11-bsd", "defined(_BSD_SOURCE) && !defined(__cplusplus)"),
            ):
                broken = f"\n#if !({condition})\n{PACKED}\n#endif\n"
                with self.subTest(profile), tree.changed("sys/epoll.h", PACKED, broken):
                    self.assert_rejected(tree.run(), f"{profile} project-header candidate failed: ")

    def assert_rejected(self, result, message: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn("PASS", result.stdout)

    def test_dispatcher_exposes_the_epoll_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self, ROOT, "epoll", "run_epoll_header_abi.sh"
        )


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class EpollDataMemberTests(unittest.TestCase):
    def test_public_union_members_keep_their_names_and_types(self) -> None:
        fields = (
            ("ptr", "void *ptr;", "uint64_t ptr;", "void *wrong_ptr;"),
            ("fd", "int fd;", "unsigned int fd;", "int wrong_fd;"),
            ("u32", "uint32_t u32;", "uint16_t u32;", "uint32_t wrong_u32;"),
            ("u64", "uint64_t u64;", "int64_t u64;", "uint64_t wrong_u64;"),
        )
        profiles = (
            ("c", "gnu"), ("c++", "gnu"), ("c", "strict"), ("c", "posix"),
            ("c", "xopen"), ("c", "bsd"), ("c++", "strict"),
        )
        features = {
            "gnu": ["-D_GNU_SOURCE"], "strict": [],
            "posix": ["-D_POSIX_C_SOURCE=200809L"],
            "xopen": ["-D_XOPEN_SOURCE=700"], "bsd": ["-D_BSD_SOURCE"],
        }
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
        variants = [("clean", (), set())]
        for name, declaration, wrong_type, renamed in fields:
            variants.append((f"wrong type {name}", ((declaration, wrong_type),), {name}))
            variants.append((f"renamed {name}", ((declaration, renamed),), {name}))
        variants.append(("all renamed", tuple((decl, renamed) for _, decl, _, renamed in fields),
                         {name for name, *_ in fields}))

        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/epoll.h"
            original = header.read_text(encoding="utf-8")
            for _, declaration, _, _ in fields:
                self.assertEqual(original.count(declaration), 1)
            for label, replacements, expected in variants:
                text = original
                for old, new in replacements:
                    text = text.replace(old, new)
                try:
                    header.write_text(text, encoding="utf-8")
                    for language, feature in profiles:
                        with self.subTest(variant=label, language=language, feature=feature):
                            is_cxx = language == "c++"
                            suffix = "cpp" if is_cxx else "c"
                            source = ROOT / f"compat/x86_64/epoll_header_abi_probe.{suffix}"
                            arguments = ["-x", language,
                                         "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
                            if is_cxx:
                                arguments.append("-nostdinc++")
                            arguments += ["-I", str(include), "-isystem", str(builtin),
                                          *features[feature], "-fsyntax-only", str(source)]
                            result = subprocess.run([compiler, *arguments], env=env, cwd=ROOT,
                                                    capture_output=True, text=True, check=False)
                            if expected:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                            else:
                                self.assertEqual(result.returncode, 0, result.stderr)
                            observed = {name for name, *_ in fields
                                        if f"epoll_data_t member type: {name}" in result.stderr
                                        or f"no member named '{name}'" in result.stderr}
                            self.assertEqual(observed, expected, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
