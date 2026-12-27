#!/usr/bin/env python3
"""Project-native pure mathematical CPU-set macro behavior; no affinity calls."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_sched_cpu_macros_header_abi.sh"
# All objects are full cpu_set_t values. The _S operations below are deliberately
# limited to one word and a second physical word sentinel checks that logical
# boundary without an out-of-bounds memory access, even for the mutant.
SOURCE = """#define _GNU_SOURCE 1
#include <sched.h>

int main(void)
{
    unsigned result = 0;
    cpu_set_t boundary = {{0, 0x5aUL}};
    CPU_SET_S(64, sizeof(unsigned long), &boundary);
    if (boundary.__bits[0] != 0 || boundary.__bits[1] != 0x5aUL)
        result |= 1;

    cpu_set_t repeated = {{0, 0x5aUL}};
    CPU_SET_S(3, sizeof(unsigned long), &repeated);
    CPU_SET_S(3, sizeof(unsigned long), &repeated);
    if (repeated.__bits[0] != 8UL || repeated.__bits[1] != 0x5aUL)
        result |= 2;

    cpu_set_t left = {{0xa5UL, 0x11UL}};
    cpu_set_t right = {{0x3cUL, 0x22UL}};
    cpu_set_t intersection = {{0, 0x5aUL}};
    CPU_AND_S(sizeof(unsigned long), &intersection, &left, &right);
    if (intersection.__bits[0] != 0x24UL || intersection.__bits[1] != 0x5aUL)
        result |= 4;

    cpu_set_t difference = {{0, 0x5aUL}};
    CPU_XOR_S(sizeof(unsigned long), &difference, &left, &right);
    if (difference.__bits[0] != 0x99UL || difference.__bits[1] != 0x5aUL)
        result |= 8;

    return result;
}
"""


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class SchedCpuMacrosHeaderAbiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
        )}
        cls.env["LC_ALL"] = "C"
        cls.compiler = "/usr/bin/gcc"
        cls.builtin = Path(subprocess.check_output(
            [cls.compiler, "-print-file-name=include"], env=cls.env, text=True,
        ).strip())
        if not cls.builtin.is_absolute() or not cls.builtin.is_dir():
            raise AssertionError("missing raw GCC builtin include directory")

    def test_cpu_set_pure_operations_respect_bit_arithmetic_and_logical_size(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sched.h"
            original = header.read_text(encoding="utf-8")
            variants = (
                ("clean", "", "", 0),
                ("size boundary", "(i)/8U >= (size)", "(i)/8U > (size)", 1),
                ("set toggles", "CPU_SET_S(i, size, set) __CPU_op_S(i, size, set, |=)",
                 "CPU_SET_S(i, size, set) __CPU_op_S(i, size, set, ^=)", 2),
                ("AND becomes OR", "__CPU_op_func_S(AND, &)", "__CPU_op_func_S(AND, |)", 4),
                ("XOR becomes OR", "__CPU_op_func_S(XOR, ^)", "__CPU_op_func_S(XOR, |)", 8),
            )
            obj = root / "probe.o"
            executable = root / "probe"
            for label, old, replacement, expected in variants:
                if old:
                    self.assertEqual(original.count(old), 1)
                try:
                    header.write_text(original.replace(old, replacement) if old else original, encoding="utf-8")
                    for language in ("c", "c++"):
                        with self.subTest(variant=label, language=language):
                            is_cxx = language == "c++"
                            arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
                            if is_cxx:
                                arguments.append("-nostdinc++")
                            arguments += ["-fno-builtin", "-I", str(include), "-isystem", str(self.builtin),
                                          "-c", "-o", str(obj), "-"]
                            compiled = subprocess.run([self.compiler, *arguments], input=SOURCE,
                                                      env=self.env, capture_output=True, text=True, check=False)
                            self.assertEqual(compiled.returncode, 0, compiled.stderr)
                            # Preserve the toolchain's optional stack protector;
                            # no allocator, scheduler, affinity, or other external
                            # calls are allowed in the test object's operations.
                            undefined = subprocess.check_output(["nm", "--undefined-only", str(obj)],
                                                                env=self.env, text=True)
                            references = [line.split() for line in undefined.splitlines() if line.strip()]
                            self.assertIn(references, ([], [["U", "__stack_chk_fail"]]), undefined)
                            linked = subprocess.run([self.compiler, str(obj), "-o", str(executable)],
                                                    env=self.env, capture_output=True, text=True, check=False)
                            self.assertEqual(linked.returncode, 0, linked.stderr)
                            result = subprocess.run([str(executable)], cwd=root, env=self.env, timeout=10,
                                                    capture_output=True, text=True, check=False)
                            self.assertEqual(result.returncode, expected, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
