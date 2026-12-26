#!/usr/bin/env python3
"""The x86 <dirent.h> gate accepts the project headers and rejects broken ones."""

from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
