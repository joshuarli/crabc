#!/usr/bin/env python3
"""Project-native 64-bit endian macro arithmetic from the sys/types.h GNU/BSD view."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_types_header_abi.sh"
# The checks use only local integer values and exact byte permutations; the
# translation unit neither accesses network data nor calls any external code.
SOURCE = """#include <sys/types.h>

#if defined(__cplusplus)
#define TYPE_IS(expr, type) __is_same(decltype(expr), type)
#define ASSERT_TYPE static_assert
#else
#define TYPE_IS(expr, type) __builtin_types_compatible_p(__typeof__(expr), type)
#define ASSERT_TYPE _Static_assert
#endif

ASSERT_TYPE(TYPE_IS(htobe64(0x0123456789abcdefULL), uint64_t), "htobe64 type");
ASSERT_TYPE(TYPE_IS(be64toh(0x0123456789abcdefULL), uint64_t), "be64toh type");
ASSERT_TYPE(TYPE_IS(htole64(0x0123456789abcdefULL), uint64_t), "htole64 type");
ASSERT_TYPE(TYPE_IS(le64toh(0x0123456789abcdefULL), uint64_t), "le64toh type");
ASSERT_TYPE(TYPE_IS(betoh64(0x0123456789abcdefULL), uint64_t), "betoh64 type");
ASSERT_TYPE(TYPE_IS(letoh64(0x0123456789abcdefULL), uint64_t), "letoh64 type");

int main(void)
{
    uint64_t value = 0x0123456789abcdefULL;
    uint64_t swapped = 0xefcdab8967452301ULL;
    unsigned result = 0;
    if (htobe64(value) != swapped) result |= 1;
    if (be64toh(value) != swapped) result |= 2;
    if (htole64(value) != value) result |= 4;
    if (le64toh(value) != value) result |= 8;
    if (betoh64(value) != swapped) result |= 16;
    if (letoh64(value) != value) result |= 32;
    return result;
}
"""


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class TypesHeaderAbiTests(unittest.TestCase):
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

    def test_endian64_conversions_select_the_full_width_byte_permutation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "endian.h"
            original = header.read_text(encoding="utf-8")
            variants = (
                ("clean", "", "", 0),
                ("htobe64 truncates", "#define htobe64(x) __bswap64(x)",
                 "#define htobe64(x) (uint64_t)__bswap32(x)", 1),
                ("be64toh identity", "#define be64toh(x) __bswap64(x)",
                 "#define be64toh(x) (uint64_t)(x)", 2),
                ("htole64 swaps", "#define htole64(x) (uint64_t)(x)",
                 "#define htole64(x) __bswap64(x)", 4),
                ("bswap64 duplicates halves", "return __bswap32(__x)+0ULL<<32 | __bswap32(__x>>32);",
                 "return __bswap32(__x)+0ULL<<32 | __bswap32(__x);", 19),
            )
            obj = root / "probe.o"
            executable = root / "probe"
            for label, old, replacement, expected in variants:
                if old:
                    self.assertEqual(original.count(old), 1)
                try:
                    header.write_text(original.replace(old, replacement) if old else original, encoding="utf-8")
                    for language in ("c", "c++"):
                        for feature, definitions in (
                            ("gnu", ["-D_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE"]),
                            ("bsd", ["-U_GNU_SOURCE", "-D_BSD_SOURCE=1", "-U_DEFAULT_SOURCE"]),
                        ):
                            with self.subTest(variant=label, language=language, feature=feature):
                                is_cxx = language == "c++"
                                arguments = ["-x", language, "-std=c++17" if is_cxx else "-std=c11", "-nostdinc"]
                                if is_cxx:
                                    arguments.append("-nostdinc++")
                                arguments += ["-fno-builtin", "-I", str(include), "-isystem", str(self.builtin),
                                              *definitions, "-c", "-o", str(obj), "-"]
                                compiled = subprocess.run([self.compiler, *arguments], input=SOURCE,
                                                          env=self.env, capture_output=True, text=True, check=False)
                                self.assertEqual(compiled.returncode, 0, compiled.stderr)
                                # Permit only the compiler-generated optional stack check.
                                undefined = subprocess.check_output(["nm", "--undefined-only", str(obj)],
                                                                    env=self.env, text=True)
                                references = [line.split() for line in undefined.splitlines() if line.strip()]
                                self.assertIn(references, ([], [["U", "__stack_chk_fail"]]), undefined)
                                linked = subprocess.run([self.compiler, str(obj), "-o", str(executable)],
                                                        env=self.env, capture_output=True, text=True, check=False)
                                self.assertEqual(linked.returncode, 0, linked.stderr)
                                result = subprocess.run([str(executable)], cwd=root, env=self.env,
                                                        timeout=10, capture_output=True, text=True, check=False)
                                self.assertEqual(result.returncode, expected, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
