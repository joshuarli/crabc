#!/usr/bin/env python3
"""Contracts for the opt-in native x86 crabc-libc allocator wrapper."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]


class X86LibcAllocatorRuntimeTests(unittest.TestCase):
    def test_feature_is_opt_in_and_uses_the_native_wrapper(self) -> None:
        manifest = (ROOT / "libc" / "Cargo.toml").read_text(encoding="utf-8")
        crate_root = (ROOT / "libc" / "src" / "lib.rs").read_text(
            encoding="utf-8"
        )
        target_root = (
            ROOT / "libc" / "src" / "c_abi" / "x86_64" / "static_c_abi.rs"
        ).read_text(encoding="utf-8")
        wrapper = (ROOT / "libc" / "src" / "allocator.rs").read_text(
            encoding="utf-8"
        )

        self.assertIn("default = []", manifest)
        self.assertIn('x86-allocator-runtime = ["dep:crabc-allocator"]', manifest)
        self.assertIn('optional = true', manifest)
        self.assertIn('target_arch = "x86_64"', crate_root)
        self.assertIn('mod x86_64_static_c_abi;', crate_root)
        self.assertNotIn('crabc_x86_allocator_runtime', crate_root)
        self.assertIn('#[cfg(crabc_x86_allocator_runtime)]', target_root)
        self.assertIn('include!("../../allocator.rs");', target_root)
        self.assertIn("crabc_allocator::abi::malloc(size)", wrapper)
        self.assertIn("cabi_set_allocator_errno(EINVAL);", wrapper)
        self.assertIn("crabc_allocator::abi::realloc", wrapper)
        self.assertIn("return malloc(new_size);", wrapper)
        self.assertIn("CRABC_ALLOCATOR_ALIGNMENT", wrapper)
        self.assertIn("MUSL_MALLOCNG_MAX_ALIGNMENT", wrapper)
        self.assertIn("size > usize::MAX - alignment", wrapper)
        self.assertIn("let allocation = aligned_alloc(alignment, size);", wrapper)
        self.assertIn("alignment == 0", wrapper)
        self.assertIn("pub unsafe extern \"C\" fn reallocarray", wrapper)
        self.assertIn("pub unsafe extern \"C\" fn memalign", wrapper)
        self.assertIn("pub unsafe extern \"C\" fn valloc", wrapper)
        self.assertNotIn("ERRNO = ENOMEM", wrapper)

    def test_probe_and_runner_keep_the_owned_boundary_closed(self) -> None:
        probe = (
            ROOT / "compat" / "x86_64" / "libc_allocator_runtime_probe.c"
        ).read_text(encoding="utf-8")
        runner = (
            ROOT / "compat" / "x86_64" / "run_libc_allocator_runtime.sh"
        ).read_text(encoding="utf-8")

        for required in (
            "malloc(0)",
            "free(NULL)",
            "malloc((size_t)-1)",
            "calloc((size_t)-1, 2)",
            "realloc(block, (size_t)-1)",
            "realloc(NULL, 17)",
            "realloc(block, 0)",
            "reallocarray(NULL, 4, sizeof(*block))",
            "reallocarray(resized, (size_t)-1, 2)",
            "(uintptr_t)resized % 16",
            "aligned_alloc(64, 128)",
            "aligned_alloc(64, (size_t)-64)",
            "aligned_alloc(musl_mallocng_max_alignment, 1)",
            "aligned_alloc(64, 65)",
            "aligned_alloc(3, 64)",
            "aligned_alloc(0, 7)",
            "posix_memalign(&aligned, sizeof(void *) / 2, 64)",
            "posix_memalign(&aligned, 24, 64)",
            "posix_memalign(&aligned, 64, 1)",
            "posix_memalign(&aligned, 64, (size_t)-1)",
            "posix_memalign(&aligned, musl_mallocng_max_alignment, 1)",
            "memalign(64, 19)",
            "memalign(0, 7)",
            "valloc(7)",
            "errno != EINVAL",
            "errno != EDOM",
            "reuse topology is allocator-private",
        ):
            self.assertIn(required, probe)

        for required in (
            "source-sealed owned bitmap static product",
            "x86-allocator-runtime",
            "build_x86_64_owned_sysroot.py",
            "_validate_static_product",
            "owned archive has wrong binding for $symbol",
            "libc\\.a\\((aligned_alloc|calloc|free|libc_calloc|lite_malloc|malloc|malloc_usable_size|memalign|posix_memalign|realloc|reallocarray|replaced|valloc)\\.lo\\)",
            "TLSGD|TLSLD|TLSDESC",
            "glibc|ld-linux|libc\\.so\\.6",
            "env -i LC_ALL=C TZ=UTC",
        ):
            self.assertIn(required, runner)


if __name__ == "__main__":
    unittest.main()
