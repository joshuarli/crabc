#!/usr/bin/env python3
"""Behavioral project-header checks for the native x86 ``<ftw.h>`` profile gate."""

from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_ftw_header_abi.sh"
PROBES = ("ftw_header_abi_probe.c", "ftw_header_abi_probe.cpp")
PASS = "x86 project-only C/C++ ftw header ABI: PASS (9 profiles; compile-only; no oracle)\n"
TEST_ENVIRONMENT = "linux-x86_64"
NATIVE = platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64")


@unittest.skipUnless(NATIVE, "real project-header compiler evidence requires native Linux x86-64")
class X86FtwHeaderAbiTests(unittest.TestCase):
    def project_only(self, runner: Path = RUNNER) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(runner), "--candidate-only"],
            cwd=runner.parents[2], capture_output=True, text=True, check=False,
        )

    def assert_accepted(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, PASS)

    def assert_rejected(self, result: subprocess.CompletedProcess[str], reason: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("PASS", result.stdout)

    def project_copy(self, root: Path) -> Path:
        shutil.copytree(ROOT / "include", root / "include")
        probe_dir = root / "compat/x86_64"
        probe_dir.mkdir(parents=True)
        for name in (RUNNER.name, *PROBES):
            shutil.copy2(RUNNER.parent / name, probe_dir / name)
        return probe_dir / RUNNER.name

    def test_the_nine_profile_gate_accepts_real_headers_and_equivalent_formatting(self) -> None:
        self.assert_accepted(self.project_only())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = self.project_copy(root)
            header = root / "include/ftw.h"
            original = header.read_text(encoding="utf-8")
            form = "struct FTW {\n\tint base;\n\tint level;\n};"
            self.assertEqual(original.count(form), 1)
            header.write_text(original.replace(form, "struct FTW { int base; int level; };"), encoding="utf-8")
            self.assert_accepted(self.project_only(runner))

    def test_the_gate_rejects_incompatible_declarations_and_visibility(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = self.project_copy(root)
            header = root / "include/ftw.h"
            original = header.read_text(encoding="utf-8")
            ftw = "int ftw(const char *, int (*)(const char *, const struct stat *, int), int);"
            nftw = "int nftw(const char *, int (*)(const char *, const struct stat *, int, struct FTW *), int, int);"
            for what, old, new, reason in (
                ("signature", "int nftw(const char *,", "long nftw(const char *,", "candidate c11-gnu ftw/nftw header profile failed"),
                ("layout", "int level;", "long level;", "candidate c11-gnu ftw/nftw header profile failed"),
                ("constant", "#define FTW_DEPTH 8", "#define FTW_DEPTH 9", "candidate c11-gnu ftw/nftw header profile failed"),
                ("C++ linkage", 'extern "C" {', 'extern "C++" {', "candidate cxx17-gnu ftw/nftw header profile failed"),
                ("ftw unconditional visibility", ftw, "#ifdef _GNU_SOURCE\n" + ftw + "\n#endif", "candidate c11-strict ftw/nftw header profile failed"),
                ("nftw unconditional visibility", nftw, "#ifdef _GNU_SOURCE\n" + nftw + "\n#endif", "candidate c11-strict ftw/nftw header profile failed"),
                ("large-file alias", "#define nftw64 nftw", "", "candidate c11-gnu-largefile ftw/nftw header profile failed"),
                ("over-include", "#include <sys/stat.h>", "#include <sys/stat.h>\n#include <sys/types.h>", "candidate trace over-included sys/types.h"),
            ):
                with self.subTest(what=what):
                    self.assertEqual(original.count(old), 1, what)
                    try:
                        header.write_text(original.replace(old, new), encoding="utf-8")
                        self.assert_rejected(self.project_only(runner), reason)
                    finally:
                        header.write_text(original, encoding="utf-8")

    def test_project_gate_refuses_an_incomplete_profile_roster(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runner = self.project_copy(Path(directory))
            original = runner.read_text(encoding="utf-8")
            profile = " c11-bsd "
            self.assertEqual(original.count(profile), 1)
            runner.write_text(original.replace(profile, " "), encoding="utf-8")
            self.assert_rejected(self.project_only(runner), "profile roster drifted")


if __name__ == "__main__":
    unittest.main()
