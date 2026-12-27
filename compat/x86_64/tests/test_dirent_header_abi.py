#!/usr/bin/env python3
"""The x86 <dirent.h> gate accepts the project headers and rejects broken ones."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from header_abi_dispatch import assert_header_abi_dispatches
from header_abi_tree import ORACLE_CC, header_tree


ROOT = Path(__file__).resolve().parents[3]
RECORD = "#include <bits/dirent.h>\n"
SEEK_GUARD = "#if defined(_XOPEN_SOURCE) || defined(_GNU_SOURCE) || defined(_BSD_SOURCE)\n"
GETDENTS_GUARD = "#if defined(_GNU_SOURCE) || defined(_BSD_SOURCE)\n"
VERSIONSORT_GUARD = "#ifdef _GNU_SOURCE\n"
LARGEFILE_GUARD = "#if defined(_LARGEFILE64_SOURCE)\n"
FAILED = "dirent header profile failed: "


class DirentHeaderAbiTests(unittest.TestCase):
    @unittest.skipUnless(ORACLE_CC.is_file(), "needs the pinned musl compiler of the x86-64 image")
    def test_the_gate_accepts_the_headers_and_names_what_breaks_them(self) -> None:
        with header_tree("dirent") as tree:
            result = tree.run()
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            self.assertIn("PASS (7 base + 4 large-file profiles", result.stdout)

            for what, header, old, new, message in (
                ("record layout", "bits/dirent.h", "d_name[256]", "d_name[255]", f"candidate c11-gnu {FAILED}"),
                ("member macro", "bits/dirent.h", "#define _DIRENT_HAVE_D_RECLEN\n", "", f"candidate c11-gnu {FAILED}"),
                ("alias", "sys/dir.h", "#define direct dirent", "struct direct { ino_t d_ino; };",
                 f"candidate c11-gnu {FAILED}"),
                ("type value", "dirent.h", "DT_WHT 14", "DT_WHT 13", f"candidate c11-gnu {FAILED}"),
                ("signature", "dirent.h", "dirfd(DIR *)", "dirfd(const DIR *)", f"candidate c11-gnu {FAILED}"),
                ("C++ linkage", "dirent.h", 'extern "C" {', 'extern "C++" {',
                 "candidate cxx17-gnu C++ probe does not retain requested C spelling for closedir"),
                ("extra types", "dirent.h", RECORD, RECORD + "#include <sys/types.h>\n",
                 "c11-gnu candidate trace unexpectedly retained"),
                ("musl header", "dirent.h", RECORD, RECORD + '#include "/opt/musl-1.2.6/include/ctype.h"\n',
                 "c11-gnu candidate trace reached pinned musl"),
            ):
                with self.subTest(what), tree.changed(header, old, new):
                    self.assert_rejected(tree.run(), message)

    @unittest.skipUnless(ORACLE_CC.is_file(), "needs the pinned musl compiler of the x86-64 image")
    def test_the_gate_checks_what_each_profile_shows_and_hides(self) -> None:
        with header_tree("dirent") as tree:
            for what, old, new, message in (
                ("seekdir shown to all", SEEK_GUARD, "#if 1\n", "candidate c11-strict exposed hidden seekdir"),
                ("telldir shown to all", SEEK_GUARD, "long telldir(DIR *);\n" + SEEK_GUARD,
                 "candidate c11-strict exposed hidden telldir"),
                ("getdents shown to all", GETDENTS_GUARD, "int getdents(int, struct dirent *, size_t);\n" + GETDENTS_GUARD,
                 "candidate c11-strict exposed hidden getdents"),
                ("versionsort shown to all", VERSIONSORT_GUARD, "#if 1\n",
                 "candidate c11-strict exposed hidden versionsort"),
                ("seekdir hidden from XOPEN", SEEK_GUARD, GETDENTS_GUARD, f"candidate c11-xopen-700 {FAILED}"),
                ("getdents hidden from BSD", GETDENTS_GUARD, "#if defined(_GNU_SOURCE)\n", f"candidate c11-bsd {FAILED}"),
                ("dirent64 shown to all", LARGEFILE_GUARD, "#if 1\n", f"candidate c11-gnu {FAILED}"),
                ("dirent64 hidden", LARGEFILE_GUARD, "#if 0\n", f"candidate c11-gnu-largefile64 {FAILED}"),
            ):
                with self.subTest(what), tree.changed("dirent.h", old, new):
                    self.assert_rejected(tree.run(), message)

    def assert_rejected(self, result, message: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn("PASS", result.stdout)

    def test_dispatcher_exposes_the_dirent_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self, ROOT, "dirent", "run_dirent_header_abi.sh"
        )


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64"),
                     "requires native Linux/x86-64 project-header compiler")
class DirentLargefileVisibilityTests(unittest.TestCase):
    def test_project_largefile_aliases_are_opt_in(self) -> None:
        # The existing project header puts all nine aliases behind the same
        # _LARGEFILE64_SOURCE guard. Check names without expanding their values.
        aliases = (
            ("dirent64", "dirent"),
            ("readdir64", "readdir"),
            ("readdir64_r", "readdir_r"),
            ("scandir64", "scandir"),
            ("alphasort64", "alphasort"),
            ("versionsort64", "versionsort"),
            ("off64_t", "off_t"),
            ("ino64_t", "ino_t"),
            ("getdents64", "getdents"),
        )
        missing_checks = tuple(aliases[index] for index in (2, 3, 4, 6, 7))
        profiles = (
            ("c", "gnu", False), ("c++", "gnu", False),
            ("c", "strict", False), ("c", "posix", False),
            ("c", "xopen", False), ("c", "bsd", False),
            ("c++", "strict", False),
            ("c", "gnu", True), ("c++", "gnu", True),
            ("c", "strict", True), ("c++", "strict", True),
        )
        features = {
            "gnu": ["-D_GNU_SOURCE"],
            "strict": ["-U_GNU_SOURCE"],
            "posix": ["-U_GNU_SOURCE", "-D_POSIX_C_SOURCE=200809L"],
            "xopen": ["-U_GNU_SOURCE", "-D_XOPEN_SOURCE=700"],
            "bsd": ["-U_GNU_SOURCE", "-D_BSD_SOURCE"],
        }
        env = {key: value for key, value in os.environ.items() if key not in (
            "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
            "GCC_EXEC_PREFIX", "GCC_SPECS", "COMPILER_PATH",
        )}
        env["LC_ALL"] = "C"
        compiler = "/usr/bin/gcc"
        builtin = Path(subprocess.check_output(
            [compiler, "-print-file-name=include"], env=env, text=True,
        ).strip())
        self.assertTrue(builtin.is_absolute() and builtin.is_dir())
        variants = [("clean", ()), *((name, ((name, target),)) for name, target in missing_checks),
                    ("all five", missing_checks)]

        with tempfile.TemporaryDirectory() as directory:
            include = Path(directory) / "include"
            shutil.copytree(ROOT / "include", include)
            header = include / "dirent.h"
            original = header.read_text(encoding="utf-8")
            self.assertEqual(original.count(LARGEFILE_GUARD), 1)
            for label, leaks in variants:
                injection = ("#ifndef _LARGEFILE64_SOURCE\n"
                             + "".join(f"#define {name} {target}\n" for name, target in leaks)
                             + "#endif\n")
                try:
                    header.write_text(original.replace(LARGEFILE_GUARD, injection + LARGEFILE_GUARD)
                                      if leaks else original, encoding="utf-8")
                    for language, feature, largefile in profiles:
                        with self.subTest(variant=label, language=language, feature=feature, largefile=largefile):
                            expected = {name for name, _ in leaks} if not largefile else set()
                            source = "#include <dirent.h>\n" + "".join(
                                f"#if defined({name}) != {int(largefile)}\n"
                                f'#error "CRABC_ALIAS_VISIBILITY_{name}"\n#endif\n'
                                for name, _ in aliases
                            )
                            arguments = ["-x", language,
                                         "-std=c++17" if language == "c++" else "-std=c11",
                                         "-nostdinc"]
                            if language == "c++":
                                arguments.append("-nostdinc++")
                            arguments += ["-I", str(include), "-isystem", str(builtin),
                                          "-fno-builtin", *features[feature],
                                          "-D_LARGEFILE64_SOURCE" if largefile else "-U_LARGEFILE64_SOURCE",
                                          "-fsyntax-only", "-"]
                            result = subprocess.run([compiler, *arguments], input=source,
                                                    env=env, capture_output=True, text=True, check=False)
                            if expected:
                                self.assertNotEqual(result.returncode, 0, result.stdout)
                            else:
                                self.assertEqual(result.returncode, 0, result.stderr)
                            observed = {name for name, _ in aliases
                                        if f'"CRABC_ALIAS_VISIBILITY_{name}"' in result.stderr}
                            self.assertEqual(observed, expected, result.stderr)
                finally:
                    header.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    unittest.main()
