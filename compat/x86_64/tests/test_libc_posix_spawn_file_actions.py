#!/usr/bin/env python3
"""Contracts for the opt-in native x86 POSIX spawn file-actions provider."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


class X86LibcPosixSpawnFileActionsTests(unittest.TestCase):
    def test_raw_record_access_does_not_emit_rust_ub_panic_dependencies(self) -> None:
        implementation = (
            ROOT
            / "libc"
            / "src"
            / "c_abi"
            / "x86_64"
            / "posix_spawn_file_actions.rs"
        ).read_text(encoding="utf-8")

        for required in (
            "ptr::addr_of!((*file_actions).actions)",
            "ptr::addr_of_mut!((*operation).next).write(old_head)",
            "ptr::addr_of_mut!((*old_head).prev).write(operation)",
            "ptr::addr_of_mut!((*file_actions).actions).write",
            "ptr::read(path.cast::<u8>().add(index))",
            "ptr::write(destination.add(index), byte)",
        ):
            self.assertIn(required, implementation)
        self.assertNotIn("ptr::copy_nonoverlapping", implementation)

    def test_lifecycle_provider_uses_the_owned_allocator_boundary(self) -> None:
        runner = (
            ROOT / "compat" / "x86_64" / "run_libc_posix_spawn_file_actions.sh"
        ).read_text(encoding="utf-8")

        for required in (
            "source-sealed owned bitmap product",
            "build_x86_64_owned_sysroot.py",
            "_validate_static_product",
            "posix_spawn_file_actions_init posix_spawn_file_actions_destroy",
            "posix_spawn_file_actions_addclose posix_spawn_file_actions_adddup2",
            "posix_spawn_file_actions_addopen posix_spawn_file_actions_addchdir_np",
            "posix_spawn_file_actions_addfchdir_np malloc free",
            '"$product/usr/lib/crt1.o"',
            '"$archive" "$product/usr/lib/libcrabc-builtins.a"',
            "pinned-musl allocator implementation",
            "pinned-musl file-actions implementation",
            'cmp -s "$reference_stdout" "$candidate_stdout"',
            'cmp -s "$reference_stderr" "$candidate_stderr"',
        ):
            self.assertIn(required, runner)
        self.assertNotIn("-nostdlib", runner)
        self.assertNotIn("libc_posix_spawn_file_actions_start.S", runner)
        self.assertFalse(
            (ROOT / "compat" / "x86_64" / "libc_posix_spawn_file_actions_start.S").exists()
        )


if __name__ == "__main__":
    unittest.main()
