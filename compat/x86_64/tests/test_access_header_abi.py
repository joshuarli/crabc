#!/usr/bin/env python3
"""Focused contract for the x86 direct public access-header ABI slice."""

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
RUNNER = ROOT / "compat" / "x86_64" / "run_access_header_abi.sh"
C_PROBE = ROOT / "compat" / "x86_64" / "access_header_abi_probe.c"
CXX_PROBE = ROOT / "compat" / "x86_64" / "access_header_abi_probe.cpp"


class AccessHeaderAbiTests(unittest.TestCase):
    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                         "real project-header compiler evidence requires native Linux x86-64")
    def test_probes_and_runner_close_the_eight_profile_access_boundary(self) -> None:
        self.assertEqual(stat.S_IMODE(RUNNER.stat().st_mode), 0o755)
        result = subprocess.run(["bash", str(RUNNER), "--candidate-only"], cwd=ROOT,
                                check=False, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout,
                         "x86 project-only C/C++ direct access-header ABI matrix: PASS "
                         "(8 profiles; compile-only; no oracle)\n")

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                         "real project-header compiler evidence requires native Linux x86-64")
    def test_each_hidden_gnu_declaration_is_checked_independently(self) -> None:
        # Keep the ordinary declarations and every existing probe intact. A
        # test that references both hidden names together misses a leak of one.
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            shutil.copytree(ROOT / "include", root / "include")
            probe_dir = root / "compat" / "x86_64"
            probe_dir.mkdir(parents=True)
            for source in (RUNNER, C_PROBE, CXX_PROBE):
                shutil.copy2(source, probe_dir / source.name)
            header = root / "include" / "unistd.h"
            original = header.read_text(encoding="utf-8")
            anchor = "int faccessat(int, const char *, int, int);"
            self.assertEqual(original.count(anchor), 1)
            for symbol in ("eaccess", "euidaccess"):
                for cxx_only in (False, True):
                    with self.subTest(symbol=symbol, cxx_only=cxx_only):
                        leak = f"int {symbol}(const char *, int);"
                        if cxx_only:
                            leak = f"#ifdef __cplusplus\n{leak}\n#endif"
                        header.write_text(original.replace(anchor, f"{anchor}\n{leak}"), encoding="utf-8")
                        result = subprocess.run(["bash", str(probe_dir / RUNNER.name), "--candidate-only"],
                                                cwd=root, check=False, capture_output=True, text=True)
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        profile = "cxx17-strict" if cxx_only else "c-default"
                        self.assertIn(f"candidate {profile} unexpectedly exposes GNU {symbol} declaration", result.stderr)
                        self.assertNotIn("PASS", result.stdout)

    def test_dispatcher_exposes_the_direct_access_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self, ROOT, "access", "run_access_header_abi.sh"
        )


if __name__ == "__main__":
    unittest.main()
