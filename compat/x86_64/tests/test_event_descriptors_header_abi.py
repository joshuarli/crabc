#!/usr/bin/env python3
"""Behavioral project-header checks for native x86 event-descriptor ABI evidence."""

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
RUNNER = ROOT / "compat/x86_64/run_event_descriptors_header_abi.sh"
PROBES = ("event_descriptors_header_abi_probe.c", "event_descriptors_header_abi_probe.cpp")
PASS = (
    "x86 project-only C/C++ eventfd/inotify ABI matrix: PASS "
    "(8 profiles; AT_EMPTY_PATH GNU/BSD=4 strict/POSIX/XOPEN=4; compile-only; no oracle)\n"
)
NATIVE = platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64")
NATIVE_REASON = "real project-header compiler evidence requires native Linux x86-64"


class EventDescriptorsHeaderAbiTests(unittest.TestCase):
    def project_only(self, runner: Path = RUNNER) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(runner), "--candidate-only"],
            cwd=runner.parents[2], capture_output=True, text=True, check=False,
        )

    def project_copy(self, root: Path) -> Path:
        shutil.copytree(ROOT / "include", root / "include")
        probe_dir = root / "compat/x86_64"
        probe_dir.mkdir(parents=True)
        for name in (RUNNER.name, *PROBES):
            shutil.copy2(RUNNER.parent / name, probe_dir / name)
        return probe_dir / RUNNER.name

    def assert_accepted(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, PASS)

    def assert_rejected(self, result: subprocess.CompletedProcess[str], reason: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("PASS", result.stdout)

    @unittest.skipUnless(NATIVE, NATIVE_REASON)
    def test_real_eight_profile_runner_and_equivalent_record_formatting(self) -> None:
        self.assertEqual(stat.S_IMODE(RUNNER.stat().st_mode), 0o755)
        self.assert_accepted(self.project_only())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = self.project_copy(root)
            header = root / "include/sys/inotify.h"
            original = header.read_text(encoding="utf-8")
            form = "uint32_t mask, cookie, len;"
            self.assertEqual(original.count(form), 1)
            header.write_text(original.replace(form, "uint32_t mask; uint32_t cookie; uint32_t len;"), encoding="utf-8")
            self.assert_accepted(self.project_only(runner))

    @unittest.skipUnless(NATIVE, NATIVE_REASON)
    def test_gate_rejects_real_header_contract_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = self.project_copy(root)
            event = "int eventfd_read(int, eventfd_t *);"
            notify = "int inotify_add_watch(int, const char *, uint32_t);"
            guard = "#if defined(_GNU_SOURCE) || defined(_BSD_SOURCE)\n"
            for what, header, old, new, reason in (
                ("eventfd signature", "sys/eventfd.h", "int eventfd_read(", "long eventfd_read(", "c-default project-header candidate failed"),
                ("inotify signature", "sys/inotify.h", "int inotify_add_watch(", "long inotify_add_watch(", "c-default project-header candidate failed"),
                ("eventfd visibility", "sys/eventfd.h", event, "#if defined(_GNU_SOURCE) || defined(_BSD_SOURCE)\n" + event + "\n#endif", "c11-strict project-header candidate failed"),
                ("inotify visibility", "sys/inotify.h", notify, "#if defined(_GNU_SOURCE) || defined(_BSD_SOURCE)\n" + notify + "\n#endif", "c11-strict project-header candidate failed"),
                ("record layout", "sys/inotify.h", "uint32_t mask, cookie, len;", "uint64_t mask; uint32_t cookie, len;", "c-default project-header candidate failed"),
                ("constant", "sys/inotify.h", "#define IN_ACCESS        0x00000001", "#define IN_ACCESS        0x00000002", "c-default project-header candidate failed"),
                ("C++ eventfd linkage", "sys/eventfd.h", 'extern "C" {', 'extern "C++" {', "candidate cxx17-gnu C++ probe does not retain C linkage for eventfd"),
                ("C++ inotify linkage", "sys/inotify.h", 'extern "C" {', 'extern "C++" {', "candidate cxx17-gnu C++ probe does not retain C linkage for inotify_init"),
                ("AT_EMPTY_PATH visible", "fcntl.h", "#define AT_EMPTY_PATH 0x1000\n", "", "c-default project-header candidate failed"),
                ("AT_EMPTY_PATH hidden", "fcntl.h", guard, "#define AT_EMPTY_PATH 0x1000\n" + guard, "c11-strict project header did not hide AT_EMPTY_PATH"),
            ):
                with self.subTest(what=what):
                    path = root / "include" / header
                    original = path.read_text(encoding="utf-8")
                    self.assertEqual(original.count(old), 1, what)
                    try:
                        path.write_text(original.replace(old, new), encoding="utf-8")
                        self.assert_rejected(self.project_only(runner), reason)
                    finally:
                        path.write_text(original, encoding="utf-8")

    def direct_header(self, root: Path, header: str, language: str, profile: str) -> subprocess.CompletedProcess[str]:
        # The combined matrix includes both headers. Also compile each alone so
        # the other cannot supply fcntl declarations or hide a changed field type.
        env = os.environ.copy()
        for key in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
                    "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH"):
            env.pop(key, None)
        env["LC_ALL"] = "C"
        compiler = "/usr/bin/gcc"
        builtin = subprocess.run(
            [compiler, "-print-file-name=include"], env=env, check=True,
            capture_output=True, text=True,
        ).stdout.strip()
        include = root / "include"
        arguments = [
            compiler, "-x", language, "-std=c11" if language == "c" else "-std=c++17",
            "-nostdinc", "-I", str(include), "-isystem", builtin,
            "-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE",
            "-U_POSIX_C_SOURCE", "-U_XOPEN_SOURCE", "-fno-builtin", "-H",
        ]
        if language == "c++":
            arguments.append("-nostdinc++")
        if profile != "strict":
            arguments.append("-D_GNU_SOURCE" if profile == "gnu" else "-D_BSD_SOURCE")
        source = f"#include <{header}>\n"
        source += """
#if !defined(O_CLOEXEC) || !defined(O_NONBLOCK)
#error "standalone header lacks fcntl flags"
#endif
int (*crabc_open)(const char *, int, ...) = open;
#ifdef __cplusplus
#define TYPE_MATCH(expr, type) __is_same(decltype(expr), type)
#define CHECK static_assert
#else
#define TYPE_MATCH(expr, type) __builtin_types_compatible_p(__typeof__(expr), type)
#define CHECK _Static_assert
#endif
"""
        if profile == "strict":
            source += '#ifdef AT_EMPTY_PATH\n#error "strict standalone header exposes AT_EMPTY_PATH"\n#endif\n'
        else:
            source += '#if !defined(AT_EMPTY_PATH) || AT_EMPTY_PATH != 0x1000\n#error "extended standalone header lacks AT_EMPTY_PATH"\n#endif\n'
        if header == "sys/inotify.h":
            for field, ty in (("wd", "int"), ("mask", "uint32_t"), ("cookie", "uint32_t"),
                              ("len", "uint32_t"), ("name", "char[]")):
                source += f'CHECK(TYPE_MATCH(((struct inotify_event *)0)->{field}, {ty}), "inotify {field} type");\n'
        return subprocess.run(
            [*arguments, "-fsyntax-only", "-"], env=env, input=source,
            capture_output=True, text=True, check=False,
        )

    @unittest.skipUnless(NATIVE, NATIVE_REASON)
    def test_each_direct_header_exposes_fcntl_and_preserves_record_field_types(self) -> None:
        for header in ("sys/eventfd.h", "sys/inotify.h"):
            for language in ("c", "c++"):
                for profile in ("strict", "gnu", "bsd"):
                    with self.subTest(header=header, language=language, profile=profile):
                        result = self.direct_header(ROOT, header, language, profile)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(str(ROOT / "include" / header), result.stderr)
                        self.assertIn(str(ROOT / "include/fcntl.h"), result.stderr)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.project_copy(root)
            for header in ("sys/eventfd.h", "sys/inotify.h"):
                path = root / "include" / header
                original = path.read_text(encoding="utf-8")
                anchor = "#include <fcntl.h>\n"
                self.assertEqual(original.count(anchor), 1)
                try:
                    path.write_text(original.replace(anchor, ""), encoding="utf-8")
                    result = self.direct_header(root, header, "c", "strict")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("standalone header lacks fcntl flags", result.stderr)
                finally:
                    path.write_text(original, encoding="utf-8")

            path = root / "include/sys/inotify.h"
            original = path.read_text(encoding="utf-8")
            anchor = "uint32_t mask, cookie, len;"
            self.assertEqual(original.count(anchor), 1)
            try:
                path.write_text(original.replace(anchor, "int32_t mask; uint32_t cookie, len;"), encoding="utf-8")
                # Layout-only probes can pass with the same widths/offsets.
                self.assert_accepted(self.project_only(root / "compat/x86_64" / RUNNER.name))
                for language in ("c", "c++"):
                    result = self.direct_header(root, "sys/inotify.h", language, "strict")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("inotify mask type", result.stderr)
            finally:
                path.write_text(original, encoding="utf-8")

    @unittest.skipUnless(NATIVE, NATIVE_REASON)
    def test_gate_refuses_missing_normal_or_hidden_profile(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runner = self.project_copy(Path(directory))
            original = runner.read_text(encoding="utf-8")
            for old, new, reason in (
                (" c11-bsd ", " ", "profile roster drifted"),
                ("AT_EMPTY_PATH_HIDDEN_PROFILES=(c11-strict c11-posix-2008 c11-xopen-700 cxx17-strict)",
                 "AT_EMPTY_PATH_HIDDEN_PROFILES=(c11-strict c11-posix-2008 cxx17-strict)",
                 "AT_EMPTY_PATH hidden profile roster drifted"),
            ):
                self.assertEqual(original.count(old), 1)
                try:
                    runner.write_text(original.replace(old, new), encoding="utf-8")
                    self.assert_rejected(self.project_only(runner), reason)
                finally:
                    runner.write_text(original, encoding="utf-8")

    def test_dispatcher_exposes_the_event_descriptor_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self,
            ROOT,
            "event-descriptors",
            "run_event_descriptors_header_abi.sh",
        )


if __name__ == "__main__":
    unittest.main()
