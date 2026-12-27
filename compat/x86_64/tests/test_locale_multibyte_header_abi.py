#!/usr/bin/env python3
"""Project-native MB_CUR_MAX controls with a private, synthetic locale getter."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_locale_multibyte_header_abi.sh"
FEATURES = ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_XOPEN_SOURCE",
            "-U_POSIX_C_SOURCE", "-U_LARGEFILE64_SOURCE", "-U_DEFAULT_SOURCE"]
WRAPPERS = {
    "c": (
        '#include <stdlib.h>\n'
        '_Static_assert(__builtin_types_compatible_p(__typeof__(MB_CUR_MAX), size_t), "MB_CUR_MAX type");\n'
        'size_t witness(void) { return MB_CUR_MAX; }\n'
    ),
    "c++": (
        '#include <stdlib.h>\n'
        'static_assert(__is_same(decltype(MB_CUR_MAX), size_t), "MB_CUR_MAX type");\n'
        'extern "C" size_t witness(void) { return MB_CUR_MAX; }\n'
    ),
}
# This translation unit is compiled separately against the ordinary host
# toolchain; it supplies the private getter and never calls setlocale.
STUB = """#include <stddef.h>
static unsigned calls;
size_t __ctype_get_mb_cur_max(void) {
    ++calls;
    return calls == 1 ? 1 : 4;
}
extern size_t witness(void);
int main(void) {
    calls = 0;
    size_t first = witness();
    if (calls != 1) return 11;
    if (first != 1) return 10;
    size_t second = witness();
    if (calls != 2) return 13;
    if (second != 4) return 12;
    return 0;
}
"""


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class LocaleMultibyteHeaderAbiTests(unittest.TestCase):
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

    def test_mb_cur_max_returns_the_current_getter_value_exactly_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "stdlib.h"
            original = header.read_text(encoding="utf-8")
            anchor = "#define MB_CUR_MAX (__ctype_get_mb_cur_max())"
            self.assertEqual(original.count(anchor), 1)
            variants = (
                ("clean", anchor, True, 0),
                ("constant 1", "#define MB_CUR_MAX ((size_t)1)", False, 11),
                ("constant 4", "#define MB_CUR_MAX ((size_t)4)", False, 11),
                ("unevaluated getter", "#define MB_CUR_MAX (sizeof(__ctype_get_mb_cur_max()))", False, 11),
                ("discard getter result", "#define MB_CUR_MAX (__ctype_get_mb_cur_max(), (size_t)1)", True, 12),
                ("duplicate getter call", "#define MB_CUR_MAX (__ctype_get_mb_cur_max(), __ctype_get_mb_cur_max())",
                 True, 11),
            )
            wrapper_object = root / "wrapper.o"
            stub_object = root / "stub.o"
            executable = root / "probe"
            stub = subprocess.run([self.compiler, "-x", "c", "-std=c11", "-fno-builtin", "-c",
                                   "-o", str(stub_object), "-"], input=STUB, env=self.env,
                                  capture_output=True, text=True, check=False)
            self.assertEqual(stub.returncode, 0, stub.stderr)
            for label, replacement, getter_referenced, expected_status in variants:
                try:
                    header.write_text(original.replace(anchor, replacement), encoding="utf-8")
                    for language, wrapper in WRAPPERS.items():
                        with self.subTest(variant=label, language=language):
                            is_cxx = language == "c++"
                            arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
                            if is_cxx:
                                arguments.append("-nostdinc++")
                            arguments += ["-fno-builtin", "-I", str(include), "-isystem", str(self.builtin),
                                          *FEATURES, "-c", "-o", str(wrapper_object), "-"]
                            compiled = subprocess.run([self.compiler, *arguments], input=wrapper, env=self.env,
                                                      capture_output=True, text=True, check=False)
                            self.assertEqual(compiled.returncode, 0, compiled.stderr)
                            undefined = subprocess.check_output(["nm", "--undefined-only", str(wrapper_object)],
                                                                env=self.env, text=True)
                            symbols = [line.split()[-1] for line in undefined.splitlines() if line.strip()]
                            self.assertEqual(symbols, ["__ctype_get_mb_cur_max"] if getter_referenced else [])
                            linked = subprocess.run([self.compiler, str(wrapper_object), str(stub_object),
                                                     "-o", str(executable)], env=self.env,
                                                    capture_output=True, text=True, check=False)
                            self.assertEqual(linked.returncode, 0, linked.stderr)
                            result = subprocess.run([str(executable)], cwd=root, env=self.env, timeout=10,
                                                    capture_output=True, text=True, check=False)
                            self.assertEqual(result.returncode, expected_status, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
