#!/usr/bin/env python3
"""Behavioral project-header checks for native x86 timeval transitive ABI evidence."""

from __future__ import annotations

import platform
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from header_abi_dispatch import assert_header_abi_dispatches


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_timeval_transitive_header_abi.sh"
PROBES = ("timeval_transitive_header_abi_probe.c", "timeval_transitive_header_abi_probe.cpp")
PASS = "x86 project-only timeval transitive-header ABI matrix: PASS (14 rows; compile-only; no oracle)\n"
NATIVE = platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64")
NATIVE_REASON = "real project-header compiler evidence requires native Linux x86-64"


class TimevalTransitiveHeaderAbiTests(unittest.TestCase):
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
    def test_real_two_by_seven_runner_and_equivalent_header_formatting(self) -> None:
        self.assertEqual(stat.S_IMODE(RUNNER.stat().st_mode), 0o755)
        self.assert_accepted(self.project_only())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = self.project_copy(root)
            header = root / "include/sys/time.h"
            original = header.read_text(encoding="utf-8")
            includes = "#include <features.h>\n#include <sys/select.h>\n"
            self.assertEqual(original.count(includes), 1)
            header.write_text(original.replace(includes, "#include <features.h>\n\n#include <sys/select.h>\n"), encoding="utf-8")
            self.assert_accepted(self.project_only(runner))

    @unittest.skipUnless(NATIVE, NATIVE_REASON)
    def test_missing_transitive_dependency_and_layout_mutations_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = self.project_copy(root)
            select = "#include <sys/select.h>\n"
            requests = (
                "#define __NEED_time_t\n#define __NEED_suseconds_t\n"
                "#define __NEED_struct_timeval\n#include <bits/alltypes.h>\n"
            )
            timeval = "struct timeval { time_t tv_sec; suseconds_t tv_usec; };"
            for what, header, old, new, reason in (
                ("sys/time missing select", "sys/time.h", select, "", "sys-time c11-gnu project-header candidate failed"),
                ("sys/time gated select", "sys/time.h", select, "#ifdef _GNU_SOURCE\n" + select + "#endif\n", "sys-time c11-strict project-header candidate failed"),
                ("sys/time C++ strict", "sys/time.h", select, "#if !defined(__cplusplus) || defined(_GNU_SOURCE)\n" + select + "#endif\n", "sys-time cxx17-strict project-header candidate failed"),
                ("trace dependency even when type compiles", "sys/time.h", select, requests, "sys-time c11-gnu candidate trace omitted required timeval dependency"),
                ("sys/timex missing time", "sys/timex.h", "#include <sys/time.h>\n", "", "sys-timex c11-gnu project-header candidate failed"),
                ("timeval layout", "bits/alltypes.h", timeval, "struct timeval { time_t tv_sec; suseconds_t tv_usec; long extra; };", "sys-time c11-gnu project-header candidate failed"),
                ("ntptimeval offsets", "sys/timex.h", "struct ntptimeval {\n    struct timeval time;\n    long maxerror;\n    long esterror;", "struct ntptimeval {\n    struct timeval time;\n    long esterror;\n    long maxerror;", "sys-timex c11-gnu project-header candidate failed"),
                ("timex offsets", "sys/timex.h", "long tolerance;\n    struct timeval time;", "long tolerance;\n    long extra;\n    struct timeval time;", "sys-timex c11-gnu project-header candidate failed"),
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

    @unittest.skipUnless(NATIVE, NATIVE_REASON)
    def test_gate_refuses_missing_or_duplicate_matrix_rows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runner = self.project_copy(Path(directory))
            original = runner.read_text(encoding="utf-8")
            for old, new, reason in (
                (" c11-bsd ", " ", "profile roster drifted"),
                (" c11-bsd ", " c11-posix-2008 ", "duplicate candidate row sys-time:c11-posix-2008"),
                ("TARGET_IDS=(sys-time sys-timex)", "TARGET_IDS=(sys-time)", "target id roster drifted"),
                ("TARGET_IDS=(sys-time sys-timex)", "TARGET_IDS=(sys-time sys-time)", "duplicate candidate row sys-time:c11-gnu"),
            ):
                self.assertEqual(original.count(old), 1)
                try:
                    runner.write_text(original.replace(old, new), encoding="utf-8")
                    self.assert_rejected(self.project_only(runner), reason)
                finally:
                    runner.write_text(original, encoding="utf-8")

    def test_dispatcher_exposes_the_timeval_transitive_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self,
            ROOT,
            "timeval-transitive",
            "run_timeval_transitive_header_abi.sh",
        )


if __name__ == "__main__":
    unittest.main()
