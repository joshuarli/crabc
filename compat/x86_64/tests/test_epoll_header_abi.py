#!/usr/bin/env python3
"""The x86 <sys/epoll.h> gate accepts the project header and rejects broken ones."""

from __future__ import annotations

import unittest
from pathlib import Path

from header_abi_dispatch import assert_header_abi_dispatches
from header_abi_tree import ORACLE_CC, header_tree


ROOT = Path(__file__).resolve().parents[3]
PACKED = "__attribute__ ((__packed__))"
NO_FEATURE_MACRO = "!defined(_GNU_SOURCE) && !defined(_POSIX_C_SOURCE) && !defined(_XOPEN_SOURCE) && !defined(_BSD_SOURCE)"


class EpollHeaderAbiTests(unittest.TestCase):
    @unittest.skipUnless(ORACLE_CC.is_file(), "needs the pinned musl compiler of the x86-64 image")
    def test_the_gate_accepts_the_header_and_names_what_breaks_it(self) -> None:
        with header_tree("epoll") as tree:
            result = tree.run()
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            self.assertIn("PASS (7 profiles; compile-only)", result.stdout)

            for what, old, new, message in (
                ("unpacked event", PACKED, "", "c11-gnu project-header candidate failed: "),
                ("ioctl type", "EPOLL_IOC_TYPE 0x8A", "EPOLL_IOC_TYPE 0x8B", "c11-gnu project-header candidate failed: "),
                ("signature", "epoll_pwait(int, struct epoll_event *, int, int, const sigset_t *)",
                 "epoll_pwait(int, struct epoll_event *, int, int, sigset_t *)", "c11-gnu project-header candidate failed: "),
                ("musl header", "#include <stdint.h>", "#include <stdint.h>\n#include \"/opt/musl-1.2.6/include/ctype.h\"",
                 "c11-gnu candidate trace reached pinned musl"),
                ("host header", "#include <stdint.h>", "#include <stdint.h>\n#include \"/usr/include/ctype.h\"",
                 "c11-gnu candidate trace escaped its declared header roots"),
            ):
                with self.subTest(what), tree.changed("sys/epoll.h", old, new):
                    self.assert_rejected(tree.run(), message)

    @unittest.skipUnless(ORACLE_CC.is_file(), "needs the pinned musl compiler of the x86-64 image")
    def test_each_profile_is_compiled(self) -> None:
        with header_tree("epoll") as tree:
            for profile, condition in (
                ("cxx17-gnu", "defined(__cplusplus)"),
                ("c11-strict", f"!defined(__cplusplus) && {NO_FEATURE_MACRO}"),
                ("c11-posix-2008", "defined(_POSIX_C_SOURCE) && !defined(__cplusplus)"),
                ("c11-xopen-700", "defined(_XOPEN_SOURCE) && !defined(__cplusplus)"),
                ("c11-bsd", "defined(_BSD_SOURCE) && !defined(__cplusplus)"),
            ):
                broken = f"\n#if !({condition})\n{PACKED}\n#endif\n"
                with self.subTest(profile), tree.changed("sys/epoll.h", PACKED, broken):
                    self.assert_rejected(tree.run(), f"{profile} project-header candidate failed: ")

    def assert_rejected(self, result, message: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn("PASS", result.stdout)

    def test_dispatcher_exposes_the_epoll_header_gate(self) -> None:
        assert_header_abi_dispatches(
            self, ROOT, "epoll", "run_epoll_header_abi.sh"
        )


if __name__ == "__main__":
    unittest.main()
