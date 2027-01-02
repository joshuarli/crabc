#!/usr/bin/env python3
"""Check fork runner admission without executing foreign-architecture binaries."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_owned_native_allocator_fork.sh"


class NativeAllocatorForkAdmissionTests(unittest.TestCase):
    def test_backend_and_missing_products_are_rejected_before_work(self):
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory(dir=scratch) as temporary:
                root = Path(temporary)
                uname = root / "uname"
                uname.write_text(f"#!/bin/sh\nprintf '%s\\n' {arch}\n")
                uname.chmod(0o755)
                env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                       "TMPDIR": str(root)}
                for arguments in (["--allocator-" "backend", "bitmap"],
                                  ["--allocator-" "backend", "bitmap", str(root)],
                                  ["--allocator-" "backend", "bitmap", "--static-sysroot", str(root)],
                                  ["--allocator-" "backend", "unknown"]):
                    result = subprocess.run(["bash", str(RUNNER), *arguments], cwd=ROOT,
                                            env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("usage:", result.stderr)
                self.assertEqual({path.name for path in root.iterdir()}, {"uname"})

    def test_default_validates_scratch_before_work_on_both_architectures(self):
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory(dir=scratch) as temporary:
                root = Path(temporary)
                uname = root / "uname"
                uname.write_text(f"#!/bin/sh\nprintf '%s\\n' {arch}\n")
                uname.chmod(0o755)
                result = subprocess.run(["bash", str(RUNNER)], cwd=ROOT,
                                        env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                                             "TMPDIR": str(root / "missing")}, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("TMPDIR must be a physical checkout .work directory", result.stderr)
                self.assertEqual({path.name for path in root.iterdir()}, {"uname"})

    def test_default_builds_select_native_architecture(self):
        scratch = ROOT / ".work/tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch), tempfile.TemporaryDirectory(dir=scratch) as temporary:
                root = Path(temporary)
                uname = root / "uname"
                uname.write_text(f"#!/bin/sh\nprintf '%s\\n' {arch}\n")
                uname.chmod(0o755)
                fake_python = root / "python3"
                fake_python.write_text(
                    "#!/bin/sh\n"
                    "case \"$2\" in\n"
                    "  */scripts/build_x86_64_owned_sysroot.py) printf '%s\\n' \"$@\" >> \"$CAPTURE\"; exit 0 ;;\n"
                    "  */scripts/build_x86_64_owned_dynamic_sysroot.py) printf '%s\\n' \"$@\" >> \"$CAPTURE\"; exit 9 ;;\n"
                    f"  *) exec '{sys.executable}' \"$@\" ;;\n"
                    "esac\n"
                )
                fake_python.chmod(0o755)
                capture = root / "calls"
                result = subprocess.run(["bash", str(RUNNER)], cwd=ROOT,
                                        env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                                             "TMPDIR": str(root), "CAPTURE": str(capture)},
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 9, result.stderr)
                calls = capture.read_text().splitlines()
                self.assertEqual(calls.count("--architecture"), 2)
                self.assertEqual(calls.count(arch), 2)
                self.assertIn(str(ROOT / "scripts/build_x86_64_owned_sysroot.py"), calls)
                self.assertIn(str(ROOT / "scripts/build_x86_64_owned_dynamic_sysroot.py"), calls)


if __name__ == "__main__":
    unittest.main()
