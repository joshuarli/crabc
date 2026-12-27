#!/usr/bin/env python3
"""Project-native fd_set bit representation and mutation checks."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_select_header_abi.sh"

# No descriptors are opened and no select/pselect call is made. Compare the
# public macros against the actual array representation at every valid bit.
SOURCE = """#include <sys/select.h>

#if defined(__cplusplus)
static_assert(FD_SETSIZE == 1024 && sizeof(fd_set) == 128 &&
              sizeof(((fd_set *)0)->fds_bits[0]) == 8, "x86 fd_set geometry");
#else
_Static_assert(FD_SETSIZE == 1024 && sizeof(fd_set) == 128 &&
               sizeof(((fd_set *)0)->fds_bits[0]) == 8, "x86 fd_set geometry");
#endif

int main(void)
{
    fd_set values;
    for (unsigned i = 0; i < 16; i++)
        values.fds_bits[i] = ~0UL;
    FD_ZERO(&values);
    for (unsigned i = 0; i < 16; i++)
        if (values.fds_bits[i] != 0) return 1;

    for (int descriptor = 0; descriptor < FD_SETSIZE; descriptor++) {
        FD_SET(descriptor, &values);
        FD_SET(descriptor, &values);
        for (unsigned i = 0; i < 16; i++) {
            unsigned long expected = i == (unsigned)descriptor / 64
                ? 1UL << (descriptor % 64) : 0;
            if (values.fds_bits[i] != expected) return 2;
        }
        for (int other = 0; other < FD_SETSIZE; other++)
            if (!!FD_ISSET(other, &values) != (other == descriptor)) return 3;
        FD_CLR(descriptor, &values);
        FD_CLR(descriptor, &values);
        for (unsigned i = 0; i < 16; i++)
            if (values.fds_bits[i] != 0) return 4;
    }
    return 0;
}
"""


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class SelectHeaderAbiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
        )}
        cls.env["LC_ALL"] = "C"
        cls.compiler = "/usr/bin/gcc"

    def assert_no_external_references(self, obj: Path) -> None:
        undefined = subprocess.check_output(["nm", "--undefined-only", str(obj)],
                                            env=self.env, text=True)
        references = [line.split() for line in undefined.splitlines() if line.strip()]
        # Allow only the optional compiler-generated stack-protector check.
        self.assertIn(references, ([], [["U", "__stack_chk_fail"]]), undefined)

    def compile(self, source: str, include: Path, obj: Path, language: str,
                definitions: list[str], protection: list[str]) -> None:
        args = ["-x", language, "-std=c++17" if language == "c++" else "-std=c11",
                "-nostdinc", "-fno-builtin", "-O2", "-I", str(include),
                *definitions, *protection, "-c", "-o", str(obj), "-"]
        compiled = subprocess.run([self.compiler, *args], input=source, env=self.env,
                                  capture_output=True, text=True, check=False)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)

    def test_fd_set_representation_and_operations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/select.h"
            original = header.read_text(encoding="utf-8")
            variants = (
                ("clean", "", "", 0, 0),
                ("word alias", "(d)/(8*sizeof(long))", "(d)/(8*sizeof(long))%8", 3, 3),
                ("bit alias", "(d)%(8*sizeof(long))", "(d)%32", 3, 3),
                ("partial zero", "__i=sizeof (fd_set)/sizeof (long)",
                 "__i=sizeof (fd_set)/sizeof (long)/2", 1, 1),
                ("clear toggles", "&= ~(1UL", "^= (1UL", 1, 4),
            )
            obj = root / "probe.o"
            executable = root / "probe"
            for label, old, replacement, count, expected in variants:
                if old:
                    self.assertEqual(original.count(old), count)
                try:
                    header.write_text(original.replace(old, replacement) if old else original, encoding="utf-8")
                    for language in ("c", "c++"):
                        for feature, definitions in (
                            ("strict", ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE"]),
                            ("gnu", ["-D_GNU_SOURCE"]),
                        ):
                            for protection in ([], ["-fstack-protector-strong"]):
                                with self.subTest(variant=label, language=language,
                                                  feature=feature, protection=protection):
                                    self.compile(SOURCE, include, obj, language, definitions, protection)
                                    self.assert_no_external_references(obj)
                                    linked = subprocess.run([self.compiler, str(obj), "-o", str(executable)],
                                                            env=self.env, capture_output=True, text=True, check=False)
                                    self.assertEqual(linked.returncode, 0, linked.stderr)
                                    result = subprocess.run([str(executable)], cwd=root, env=self.env,
                                                            timeout=10, capture_output=True, text=True, check=False)
                                    self.assertEqual(result.returncode, expected, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")

    def test_external_reference_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            obj = Path(directory) / "external.o"
            self.compile("extern int unrelated(void); int main(void) { return unrelated(); }",
                         ROOT / "include", obj, "c", [], ["-fstack-protector-strong"])
            with self.assertRaisesRegex(AssertionError, "unrelated"):
                self.assert_no_external_references(obj)

    def test_paired_runner_shell_syntax(self) -> None:
        checked = subprocess.run(["bash", "-n", str(RUNNER)], capture_output=True, text=True, check=False)
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
