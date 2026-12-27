#!/usr/bin/env python3
"""Project-native tgmath return-type and selected-symbol regression controls."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_math_complex_header_abi.sh"
WRAPPERS = {
    "hypot": (
        "_Static_assert(_Generic(hypot(1.0f, 2.0f), float: 1, default: 0), "
        '"hypot(float, float) result type");\n'
        "float witness(float a, float b) { return hypot(a, b); }",
        "hypotf",
    ),
    "fma": (
        "_Static_assert(_Generic(fma(1.0f, 2.0f, 3.0f), float: 1, default: 0), "
        '"fma(float, float, float) result type");\n'
        "float witness(float a, float b, float c) { return fma(a, b, c); }",
        "fmaf",
    ),
    "pow": (
        "_Static_assert(_Generic(pow(CMPLXF(0.0f, 0.0f), 2), double complex: 1, default: 0), "
        '"pow(float complex, int) result type");\n'
        "double complex witness(float complex a, int b) { return pow(a, b); }",
        "cpow",
    ),
}


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class MathComplexHeaderAbiTests(unittest.TestCase):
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

    def test_tgmath_selects_the_expected_symbols_with_the_expected_types(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "tgmath.h"
            original = header.read_text(encoding="utf-8")
            variants = (
                ("clean", "", "", "", ""),
                ("binary float dispatch", "__FLT(x) && __FLT(y) ? fun ## f (x, y) :",
                 "__FLT(x) && __FLT(y) ? fun(x, y) :", "hypot", "hypot"),
                ("fma float dispatch", "__FLT(x) && __FLT(y) && __FLT(z) ? fmaf(x, y, z) :",
                 "__FLT(x) && __FLT(y) && __FLT(z) ? fma(x, y, z) :", "fma", "fma"),
                ("mixed pow dispatch", "__FLTCX((x)+(y)) ? cpow(x, y) :",
                 "__FLTCX((x)+(y)) ? cpowf(x, y) :", "pow", "cpowf"),
            )
            output = root / "probe.o"
            for label, old, replacement, affected, wrong_symbol in variants:
                if old:
                    self.assertEqual(original.count(old), 1)
                try:
                    header.write_text(original.replace(old, replacement) if old else original, encoding="utf-8")
                    for mode, mode_flags in (("sse", []), ("x87", ["-mfpmath=387"])):
                        for name, (wrapper, expected) in WRAPPERS.items():
                            with self.subTest(variant=label, mode=mode, name=name):
                                source = "#include <tgmath.h>\n" + wrapper + "\n"
                                arguments = ["-x", "c", "-std=c11", "-D_GNU_SOURCE", "-fno-builtin",
                                             "-nostdinc", "-I", str(include), "-isystem", str(self.builtin),
                                             *mode_flags, "-c", "-o", str(output), "-"]
                                compiled = subprocess.run([self.compiler, *arguments], input=source, env=self.env,
                                                          capture_output=True, text=True, check=False)
                                self.assertEqual(compiled.returncode, 0, compiled.stderr)
                                undefined = subprocess.check_output(["nm", "--undefined-only", str(output)],
                                                                    env=self.env, text=True)
                                symbols = [line.split()[-1] for line in undefined.splitlines() if line.strip()]
                                self.assertEqual(symbols, [wrong_symbol if name == affected else expected])
                                self.assertEqual(symbols == [expected], name != affected)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
