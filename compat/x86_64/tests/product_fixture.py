from functools import cache
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

COMPAT = Path(__file__).resolve().parents[1]


@cache
def legacy_provider_elf() -> bytes:
    scratch = COMPAT.parents[1] / ".work" / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="allocator-fixture.", dir=scratch) as directory:
        source = Path(directory) / "fixture.c"
        library = Path(directory) / "fixture.so"
        source.write_text("void legacy_provider(void) {}\n")
        subprocess.run(["cc", "-shared", "-fPIC", str(source), "-o", str(library)], check=True)
        return library.read_bytes()


@cache
def bitmap_archive() -> bytes:
    """Small real archive exposing a Rust-shaped bitmap provider symbol."""
    scratch = COMPAT.parents[1] / ".work/tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bitmap-fixture.", dir=scratch) as directory:
        root = Path(directory)
        (root / "provider.c").write_text("void _RNvC15crabc_allocator8provider(void) {}\n")
        subprocess.run(["cc", "-c", str(root / "provider.c"), "-o", str(root / "provider.o")], check=True)
        subprocess.run(["ar", "rcs", str(root / "libc.a"), str(root / "provider.o")], check=True)
        return (root / "libc.a").read_bytes()


@cache
def bitmap_provider_elf() -> bytes:
    """Small shared ELF with the bitmap Rust provider symbol."""
    scratch = COMPAT.parents[1] / ".work/tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bitmap-shared-fixture.", dir=scratch) as directory:
        root = Path(directory)
        (root / "provider.c").write_text("void _RNvC15crabc_allocator8provider(void) {}\n")
        subprocess.run(["cc", "-shared", "-fPIC", str(root / "provider.c"), "-o", str(root / "libc.so")], check=True)
        return (root / "libc.so").read_bytes()


@cache
def bitmap_provider_archive() -> bytes:
    scratch = COMPAT.parents[1] / ".work/tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bitmap-archive-fixture.", dir=scratch) as directory:
        root = Path(directory)
        (root / "provider.c").write_text("void _RNvC15crabc_allocator8provider(void) {}\n")
        subprocess.run(["cc", "-c", str(root / "provider.c"), "-o", str(root / "provider.o")], check=True)
        subprocess.run(["ar", "rcs", str(root / "libc.a"), str(root / "provider.o")], check=True)
        return (root / "libc.a").read_bytes()


def debug_bitmap_provenance(linkage: str) -> dict:
    return {"build_profile": "debug", "allocator_backend": "bitmap", "allocator_lifecycle_test_audit": False,
            "accepted_allocator": None, "shared_mimalloc_hidden_exports": {"status": "not-selected-bitmap"},
            "source_runtime": {"features": f"x86-owned-{linkage}-runtime", "cargo_profile": "dev", "c_allocator": None}}


def seed_product_inputs(checkout: Path) -> None:
    """Copy the product inputs outside the product trees into a fixture checkout."""

    if str(COMPAT) not in sys.path:
        sys.path.insert(0, str(COMPAT))
    import source_seal

    for relative in source_seal.product_files(source_seal.ROOT):
        if relative.split("/", 1)[0] not in source_seal.PRODUCT_TREES:
            target = checkout / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source_seal.ROOT / relative, target)


def write_compatibility_provenance(product: Path, *, dynamic: bool) -> None:
    metadata = product / "share/crabc"
    metadata.mkdir(parents=True, exist_ok=True)
    entry = "Scrt1.o" if dynamic else "rcrt1.o"
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    (metadata / "crt.provenance.json").write_text(json.dumps({
        "hardening_profile": "compatibility",
        "objects": {entry: {"sha256": digest(product / "usr/lib" / entry)}},
    }))
    if dynamic:
        (metadata / "loader.provenance.json").write_text(json.dumps({
            "cargo": {"rustflags": "-C panic=abort"},
            "artifact": {"path": "lib/ld-crabc-x86_64.so.1",
                         "sha256": digest(product / "lib/ld-crabc-x86_64.so.1")},
        }))


def requires_debug_dynamic_product(test):
    if str(COMPAT) not in sys.path:
        sys.path.insert(0, str(COMPAT))
    from native_arch import native_arch

    return unittest.skipIf(native_arch()["arch"] == "aarch64",
                           "AArch64 dynamic products support only the release profile")(test)
