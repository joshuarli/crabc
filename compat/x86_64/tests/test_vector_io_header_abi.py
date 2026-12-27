#!/usr/bin/env python3
"""Native project-only controls for the paired vector-I/O visibility gate."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
C_PROBE = ROOT / "compat/x86_64/vector_io_header_abi_probe.c"
CXX_PROBE = ROOT / "compat/x86_64/vector_io_header_abi_probe.cpp"
PROFILES = (
    "c11-strict", "cxx17-strict", "c11-posix-2008", "c11-xopen-700",
    "c11-bsd", "cxx17-bsd", "c11-gnu", "cxx17-gnu",
    "c11-largefile64", "cxx17-largefile64",
    "c11-bsd-largefile64", "cxx17-bsd-largefile64",
    "c11-gnu-largefile64", "cxx17-gnu-largefile64",
)
POSITIONED_HIDDEN = (
    "c11-strict", "cxx17-strict", "c11-posix-2008", "c11-xopen-700",
    "c11-largefile64", "cxx17-largefile64",
)
GNU_PROFILES = ("c11-gnu", "cxx17-gnu", "c11-gnu-largefile64", "cxx17-gnu-largefile64")


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class VectorIoHeaderAbiTests(unittest.TestCase):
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

    def compile_profile(self, include: Path, profile: str, mode: str,
                        output: Path) -> subprocess.CompletedProcess[str]:
        features = {
            "strict": ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_LARGEFILE64_SOURCE", "-DCRABC_VECTOR_IO_BASE"],
            "posix-2008": ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_LARGEFILE64_SOURCE",
                           "-D_POSIX_C_SOURCE=200809L", "-DCRABC_VECTOR_IO_BASE"],
            "xopen-700": ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_LARGEFILE64_SOURCE",
                          "-D_XOPEN_SOURCE=700", "-DCRABC_VECTOR_IO_BASE"],
            "bsd": ["-U_GNU_SOURCE", "-U_LARGEFILE64_SOURCE", "-D_BSD_SOURCE", "-DCRABC_VECTOR_IO_POSITIONED"],
            "gnu": ["-U_BSD_SOURCE", "-U_LARGEFILE64_SOURCE", "-D_GNU_SOURCE", "-DCRABC_VECTOR_IO_POSITIONED"],
            "largefile64": ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-D_LARGEFILE64_SOURCE", "-DCRABC_VECTOR_IO_BASE"],
            "bsd-largefile64": ["-U_GNU_SOURCE", "-D_BSD_SOURCE", "-D_LARGEFILE64_SOURCE",
                                "-DCRABC_VECTOR_IO_POSITIONED_LARGEFILE64"],
            "gnu-largefile64": ["-U_BSD_SOURCE", "-D_GNU_SOURCE", "-D_LARGEFILE64_SOURCE",
                                "-DCRABC_VECTOR_IO_POSITIONED_LARGEFILE64"],
        }
        modes = {
            "normal": [],
            "positioned-hidden": ["-DCRABC_VECTOR_IO_REQUIRE_POSITIONED_HIDDEN"],
            "gnu-v2-hidden": ["-DCRABC_VECTOR_IO_REQUIRE_GNU_V2_HIDDEN"],
            "gnu-process-vm-hidden": ["-DCRABC_VECTOR_IO_REQUIRE_GNU_PROCESS_VM_HIDDEN"],
            "gnu-rwf-hidden": ["-DCRABC_VECTOR_IO_REQUIRE_GNU_RWF_HIDDEN"],
        }
        arguments = ["-nostdinc", "-I", str(include), "-isystem", str(self.builtin),
                     "-H", "-fno-builtin", *features[profile.split("-", 1)[1]], *modes[mode]]
        if profile.startswith("cxx17"):
            arguments = ["-x", "c++", "-std=c++17", "-nostdinc++", *arguments,
                         "-c", "-o", str(output), str(CXX_PROBE)]
        else:
            arguments = ["-x", "c", "-std=c11", *arguments,
                         "-Werror=implicit-function-declaration", "-fsyntax-only", str(C_PROBE)]
        return subprocess.run([self.compiler, *arguments], env=self.env, cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_positioned_hidden_name_is_independent_of_signature(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "probe.o"
            for profile in POSITIONED_HIDDEN:
                with self.subTest(profile=profile, declaration="absent"):
                    result = self.compile_profile(ROOT / "include", profile, "positioned-hidden", output)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertRegex(result.stderr, r"'preadv' (undeclared|was not declared)")
                    self.assertNotIn("incompatible pointer type", result.stderr)
                    self.assertNotIn("invalid conversion", result.stderr)

            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/uio.h"
            original = header.read_text(encoding="utf-8")
            anchor = "ssize_t readv(int, const struct iovec *, int);"
            self.assertEqual(original.count(anchor), 1)
            # Both a correct LP64 signature and a wrong result type must be
            # observable even when the positioned-name feature gates are hidden.
            for return_type in ("ssize_t", "int"):
                leak = (f"\n#if !defined(_GNU_SOURCE) && !defined(_BSD_SOURCE)\n"
                        f"{return_type} preadv(int, const struct iovec *, int, long);\n#endif")
                try:
                    header.write_text(original.replace(anchor, anchor + leak), encoding="utf-8")
                    for profile in POSITIONED_HIDDEN:
                        with self.subTest(profile=profile, declaration=return_type):
                            result = self.compile_profile(include, profile, "positioned-hidden", output)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn(str(header), result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_normal_profiles_preserve_abi_cxx_linkage_and_largefile_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "probe.o"
            for profile in PROFILES:
                with self.subTest(profile=profile):
                    result = self.compile_profile(ROOT / "include", profile, "normal", output)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if profile.startswith("cxx17"):
                        symbols = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                          env=self.env, text=True)
                        expected = ["readv", "writev"]
                        if profile not in POSITIONED_HIDDEN:
                            expected += ["preadv", "pwritev"]
                        if profile in GNU_PROFILES:
                            expected += ["preadv2", "pwritev2", "process_vm_readv", "process_vm_writev"]
                        for symbol in expected:
                            self.assertRegex(symbols, rf"(?m)\s+{symbol}$")
                        self.assertNotRegex(symbols, r"_Z.*(readv|writev|preadv|pwritev)")
                        if profile in ("cxx17-bsd-largefile64", "cxx17-gnu-largefile64"):
                            self.assertNotRegex(symbols, r"(?m)\s+(preadv64|pwritev64)$")

    def test_other_existing_hidden_modes_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "probe.o"
            for profile in PROFILES:
                if profile in GNU_PROFILES:
                    continue
                for mode, symbol in (("gnu-v2-hidden", "preadv2"),
                                     ("gnu-process-vm-hidden", "process_vm_readv"),
                                     ("gnu-rwf-hidden", "")):
                    with self.subTest(profile=profile, mode=mode):
                        result = self.compile_profile(ROOT / "include", profile, mode, output)
                        if symbol:
                            self.assertNotEqual(result.returncode, 0, result.stdout)
                            self.assertIn(symbol, result.stderr)
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
