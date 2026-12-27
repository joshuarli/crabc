#!/usr/bin/env python3
"""Regression checks for the pinned musl limits/langinfo source forms."""

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


class LimitsLanginfoHeaderSourceTests(unittest.TestCase):
    def test_limits_keeps_musl_x86_branch_and_aarch64_fallback(self) -> None:
        source = (ROOT / "include" / "limits.h").read_text(encoding="utf-8")
        self.assertNotIn("__x86_64__", source)
        self.assertNotIn("__aarch64__", source)
        self.assertIn("#include <bits/alltypes.h> /* __LONG_MAX */", source)
        self.assertIn("#include <bits/limits.h>", source)
        bits = (ROOT / "include/bits/limits.h").read_text(encoding="utf-8")
        self.assertIn("#elif defined(__aarch64__)", bits)
        self.assertIn("#define __LONG_MAX 0x7fffffffffffffffL", (ROOT / "include/bits/alltypes.h").read_text())
        self.assertEqual(source.count("#ifndef _LIMITS_H"), 1)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                         "requires native Linux/x86-64 project-header compiler")
    def test_limits_native_values_and_feature_visibility(self) -> None:
        source = """#include <limits.h>
#ifdef __cplusplus
#define ASSERT static_assert
#define TYPE(expr, typ) __is_same(decltype(expr), typ)
#else
#define ASSERT _Static_assert
#define TYPE(expr, typ) __builtin_types_compatible_p(__typeof__(expr), typ)
#endif
ASSERT(LONG_MAX == __LONG_MAX__ && LONG_MIN == -__LONG_MAX__-1L &&
       ULONG_MAX == 0xffffffffffffffffUL, "long range");
ASSERT(TYPE(LONG_MAX, long) && TYPE(LONG_MIN, long) &&
       TYPE(ULONG_MAX, unsigned long), "long type");
#if defined(_POSIX_C_SOURCE) || defined(_XOPEN_SOURCE) || defined(_GNU_SOURCE) || defined(_BSD_SOURCE)
ASSERT(LONG_BIT == 64 && SSIZE_MAX == __LONG_MAX__, "POSIX long range");
ASSERT(PAGESIZE == 4096, "page size");
#else
#ifdef PAGESIZE
#error "strict pagesize leak"
#endif
#endif
#if defined(_XOPEN_SOURCE) || defined(_GNU_SOURCE) || defined(_BSD_SOURCE)
ASSERT(PAGE_SIZE == 4096, "page size alias");
#else
#ifdef PAGE_SIZE
#error "page size alias leak"
#endif
#endif
"""
        env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
        )}
        env["LC_ALL"] = "C"
        profiles = {
            "strict": [],
            "gnu": ["-D_GNU_SOURCE"],
            "bsd": ["-D_BSD_SOURCE"],
            "posix": ["-D_POSIX_C_SOURCE=200809L"],
            "xopen": ["-D_XOPEN_SOURCE=700"],
        }
        all_profiles = frozenset(profiles)
        # Override only copied headers. Appending an override rather than
        # matching their implementation text keeps the controls independent
        # of equivalent formatting or macro-source changes.
        variants = (
            ("clean", "", "", frozenset(), ""),
            ("32-bit long", "limits.h", "#undef LONG_MAX\n#define LONG_MAX 0x7fffffffL",
             all_profiles, "long range"),
            ("unsigned long limit", "limits.h", "#undef LONG_MAX\n#define LONG_MAX 0x7fffffffffffffffUL",
             all_profiles, "long type"),
            ("wrong page size", "bits/limits.h", "#undef PAGESIZE\n#define PAGESIZE 8192",
             all_profiles - {"strict"}, "page size"),
            ("strict page leak", "limits.h", "#ifndef PAGESIZE\n#define PAGESIZE 4096\n#endif",
             frozenset({"strict"}), "strict pagesize leak"),
        )
        with tempfile.TemporaryDirectory(prefix="crabc-limits-native-") as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            for label, name, override, rejected, diagnostic in variants:
                header = include / name if name else None
                original = header.read_text(encoding="utf-8") if header is not None else ""
                try:
                    if header is not None:
                        header.write_text(original + "\n" + override + "\n", encoding="utf-8")
                    for language, standard in (("c", "c11"), ("c++", "c++17")):
                        for profile, definitions in profiles.items():
                            with self.subTest(variant=label, language=language, profile=profile):
                                compiled = subprocess.run(
                                    ["/usr/bin/gcc", "-x", language, "-std=" + standard,
                                     "-nostdinc", "-I", str(include), "-U_GNU_SOURCE", "-U_BSD_SOURCE",
                                     "-U_DEFAULT_SOURCE", "-U_POSIX_C_SOURCE", "-U_XOPEN_SOURCE",
                                     *definitions, "-fsyntax-only", "-"],
                                    input=source, env=env, capture_output=True, text=True, check=False,
                                )
                                if profile in rejected:
                                    self.assertNotEqual(compiled.returncode, 0, compiled.stderr)
                                    self.assertIn(diagnostic, compiled.stderr)
                                else:
                                    self.assertEqual(compiled.returncode, 0, compiled.stderr)
                finally:
                    if header is not None:
                        header.write_text(original, encoding="utf-8")

    def test_langinfo_reuses_nl_types_and_preserves_item_signature(self) -> None:
        source = (ROOT / "include" / "langinfo.h").read_text(encoding="utf-8")
        self.assertIn("#include <nl_types.h>", source)
        self.assertNotIn("typedef int nl_item;", source)
        self.assertIn("#define CRNCYSTR 0x4000F", source)
        self.assertIn("char *nl_langinfo(nl_item);", source)


if __name__ == "__main__":
    unittest.main()
