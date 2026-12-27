#!/usr/bin/env python3
"""Project-native arithmetic for the 16-bit wait-status header encoding."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "compat/x86_64/run_child_reaping_header_abi.sh"

# The project header and the pinned musl 1.2.6 header use the same encoded
# word contract, including the unusual WIFSIGNALED(0x007f) case. Exhaust all
# 16-bit words, not just statuses produced by an actual kernel. This program
# does not wait for, create, signal, or otherwise interact with processes.
SOURCE = """#include <sys/wait.h>

int main(void)
{
    for (unsigned status = 0; status <= 0xffff; status++) {
        unsigned low = status % 256, high = status / 256;
        if (WEXITSTATUS(status) != high || WSTOPSIG(status) != high ||
            WTERMSIG(status) != low % 128) return 1;
        if (!!WCOREDUMP(status) != (low >= 128)) return 2;
        if (!!WIFCONTINUED(status) != (status == 65535)) return 3;
        if (!!WIFSIGNALED(status) != (status >= 1 && status <= 255)) return 4;
        if (!!WIFSTOPPED(status) != (low == 127 && high != 0)) return 5;
        if (!!WIFEXITED(status) != (low % 128 == 0)) return 6;
    }
    return 0;
}
"""


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class ChildReapingHeaderAbiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
        )}
        cls.env["LC_ALL"] = "C"
        cls.compiler = "/usr/bin/gcc"

    def test_wait_status_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            include = root / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "sys/wait.h"
            original = header.read_text(encoding="utf-8")
            variants = (
                ("clean", "", "", 0),
                ("exit status truncates", "(((s) & 0xff00) >> 8)", "(((s) & 0x7f00) >> 8)", 1),
                ("core always", "#define WCOREDUMP(s) ((s) & 0x80)", "#define WCOREDUMP(s) (0x80)", 2),
                ("continue low byte", "#define WIFCONTINUED(s) ((s) == 0xffff)",
                 "#define WIFCONTINUED(s) (((s) & 0xff) == 0xff)", 3),
                ("signal partition loses core", "(((s)&0xffff)-1U < 0xffu)",
                 "(((s)&0xffff)-1U < 0x7fu)", 4),
                ("stopped one case", "((short)((((s)&0xffff)*0x10001U)>>8) > 0x7f00)",
                 "((s) == 0x137f)", 5),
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
                            ("strict", ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE"]),
                            ("posix", ["-U_GNU_SOURCE", "-U_BSD_SOURCE", "-U_DEFAULT_SOURCE",
                                       "-D_POSIX_C_SOURCE=200809L"]),
                        ):
                            for protection in ([], ["-fstack-protector-strong"]):
                                with self.subTest(variant=label, language=language,
                                                  feature=feature, protection=protection):
                                    args = ["-x", language, "-std=c++17" if language == "c++" else "-std=c11",
                                            "-nostdinc", "-fno-builtin", "-O2", "-I", str(include),
                                            *definitions, *protection, "-c", "-o", str(obj), "-"]
                                    compiled = subprocess.run([self.compiler, *args], input=SOURCE, env=self.env,
                                                              capture_output=True, text=True, check=False)
                                    self.assertEqual(compiled.returncode, 0, compiled.stderr)
                                    undefined = subprocess.check_output(["nm", "--undefined-only", str(obj)],
                                                                        env=self.env, text=True)
                                    references = [line.split() for line in undefined.splitlines() if line.strip()]
                                    # Permit only the optional compiler-generated stack check.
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
