#!/usr/bin/env python3
"""Sealed private Linux/x86-64 static compiler-driver seed.

This file is installed verbatim as ``bin/crabc-cc`` by
``scripts/build_x86_64_owned_sysroot.py``.  It is deliberately a small,
fail-closed link boundary: source translation may use the pinned development
environment, while every target header, CRT object, library, and compiler
helper is named from the installed tree next to this driver.  It does not
admit dynamic linking, target search paths, linker injection, or a host
compiler runtime.

The two link modes are a planned owned-static product seed only.  Their
presence is not evidence that the static-product coverage, either sysroot
family, or x86-64 support has completed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

sys.dont_write_bytecode = True
if Path(__file__).resolve().parent.name in ("bin", "crabc"):
    directory = Path(__file__).resolve().parent
    sys.path.insert(0, str(directory.parent / "share/crabc" if directory.name == "bin" else directory))
    from native_runtime_profile import NativeRuntimeProfile
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from compat.x86_64.native_runtime_profile import NativeRuntimeProfile


TARGET = "x86_64-unknown-linux-musl"
DRIVER_FORMAT = "crabc-x86-64-sealed-static-driver-v1"
SYSROOT_FORMAT = "crabc-x86-64-owned-static-sysroot-v1"
LINK_RECEIPT_SCHEMA = 1
APPLICATION_OBJECTS = "<application-objects>"
OUTPUT = "<output>"
MANIFEST_RELATIVE_PATH = "share/crabc/manifest.json"
# A combined four-mode sysroot (scripts/build_x86_64_owned_combined_sysroot.py)
# owns MANIFEST_RELATIVE_PATH and keeps this product's own manifest at a fixed
# placement. Product metadata may move only within share/crabc/; this product's
# usr/lib/Scrt1.o, which no static mode links, is the one file it may leave out
# in favor of the dynamic product's PIE entry at that path.
COMBINED_SYSROOT_FORMAT = "crabc-x86-64-owned-sysroot-v1"
COMBINED_STATIC_MANIFEST = "share/crabc/static/manifest.json"
PRODUCT_METADATA_PREFIX = "share/crabc/"
COMBINED_UNINSTALLED_STATIC_PATHS = frozenset({"usr/lib/Scrt1.o"})

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1
EM_X86_64 = 62
ELF64_HEADER_SIZE = 64
ELF64_SECTION_HEADER_SIZE = 64
SHT_LLVM_LINKER_OPTIONS = 0x6FFF4C01
SHT_LLVM_DEPENDENT_LIBRARIES = 0x6FFF4C04
FORBIDDEN_APPLICATION_SECTION_TYPES = frozenset(
    {SHT_LLVM_LINKER_OPTIONS, SHT_LLVM_DEPENDENT_LIBRARIES}
)


class DriverError(RuntimeError):
    """The invocation would escape the installed owned-static boundary."""


@dataclass(frozen=True)
class StaticMode:
    """One target-ELF mode and the CRT object which owns its entry path."""

    identifier: str
    elf_type: str
    crt_object: str
    compiler_flag: str
    linker_flags: tuple[str, ...]


STATIC_ET_EXEC = StaticMode(
    identifier="static-et-exec",
    elf_type="ET_EXEC",
    crt_object="crt1.o",
    compiler_flag="-fno-pie",
    linker_flags=(),
)
STATIC_PIE = StaticMode(
    identifier="static-pie",
    elf_type="ET_DYN",
    crt_object="rcrt1.o",
    compiler_flag="-fPIE",
    linker_flags=("-pie",),
)
STATIC_MODES = {mode.identifier: mode for mode in (STATIC_ET_EXEC, STATIC_PIE)}

REQUIRED_RUNTIME_PATHS = (
    "usr/lib/crt1.o",
    "usr/lib/rcrt1.o",
    "usr/lib/crti.o",
    "usr/lib/crtn.o",
    "usr/lib/libc.a",
    "usr/lib/libcrabc-builtins.a",
)

# Header, CRT, library, and linker controls are all target-runtime authority.
# Letting an application supply any one of these would make a successful link
# unable to prove which runtime it consumed.  This intentionally conservative
# seed accepts ordinary source/object inputs and non-runtime translation flags
# only; broader application flag support belongs to a later product contract.
REJECTED_FLAGS_WITH_VALUE = frozenset(
    {
        "-I",
        "-isystem",
        "-iquote",
        "-idirafter",
        "-include",
        "-imacros",
        "-isysroot",
        "--sysroot",
        "-L",
        "-l",
        "-B",
        "-Xlinker",
        "-T",
        "-u",
        "-e",
        "-rtlib",
        "-stdlib",
    }
)
REJECTED_FLAG_PREFIXES = (
    "-I",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-include",
    "-imacros",
    "-isysroot",
    "--sysroot=",
    "-L",
    "-l",
    "-B",
    # GCC spells direct preprocessor/assembler argv forwarding as ``-Wp,``
    # and ``-Wa,``.  They are not diagnostic ``-W`` flags and can re-open the
    # sealed target-input boundary.
    "-Wp,",
    "-Wa,",
    "-Wl,",
    "-Xlinker",
    "-rtlib=",
    "-stdlib=",
)
REJECTED_EXACT_FLAGS = frozenset(
    {
        "-shared",
        "-dynamic",
        "-rdynamic",
        "-pie",
        "-no-pie",
        "-fPIC",
        "-fpic",
        "-fPIE",
        "-fpie",
        "-nostdinc",
        "-nostdlib",
        "-nodefaultlibs",
        "-nostartfiles",
        "-static-libgcc",
        "-static-libstdc++",
    }
)
REJECTED_APPLICATION_OBJECT_NAMES = frozenset(
    {
        "crt1.o",
        "Scrt1.o",
        "rcrt1.o",
        "crti.o",
        "crtn.o",
        "crtbegin.o",
        "crtend.o",
        "libgcc.o",
        "compiler-rt.o",
    }
)


def installed_root(program: Path | None = None) -> Path:
    """Return the installed tree owning the executable driver, never CWD."""

    executable = (program or Path(__file__)).resolve()
    if executable.parent.name != "bin":
        raise DriverError("crabc-cc must be installed at <sysroot>/bin/crabc-cc")
    return executable.parent.parent


def require_regular(path: Path, description: str) -> None:
    if not path.is_file() or path.is_symlink():
        raise DriverError(f"owned {description} is missing or unsafe: {path}")


def installed_tree(root: Path) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Return the regular-file hashes, symlink targets and other entries below ``root``.

    Paths are relative POSIX spellings. Every directory is opened O_NOFOLLOW
    relative to its parent, so a symlinked directory is reported as a symlink
    and never entered, and each file is hashed from the entry just listed.
    """

    regular: dict[str, str] = {}
    links: dict[str, str] = {}
    other: list[str] = []
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    pending = [("", os.open(root, flags | os.O_DIRECTORY))]
    try:
        while pending:
            directory, parent = pending.pop()
            try:
                with os.scandir(parent) as children:
                    entries = [(f"{directory}/{child.name}" if directory else child.name, child.name,
                                child.stat(follow_symlinks=False).st_mode) for child in children]
                for relative, name, mode in entries:
                    if stat.S_ISLNK(mode):
                        links[relative] = os.readlink(name, dir_fd=parent)
                    elif stat.S_ISDIR(mode):
                        pending.append((relative, os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)))
                    elif stat.S_ISREG(mode):
                        descriptor = os.open(name, flags | os.O_NONBLOCK, dir_fd=parent)
                        try:
                            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                                other.append(relative)
                                continue
                            digest = hashlib.sha256()
                            while block := os.read(descriptor, 1 << 16):
                                digest.update(block)
                            regular[relative] = digest.hexdigest()
                        finally:
                            os.close(descriptor)
                    else:
                        other.append(relative)
            finally:
                os.close(parent)
    finally:
        for _, descriptor in pending:
            os.close(descriptor)
    return regular, links, sorted(other)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_manifest(path: Path, description: str) -> dict:
    require_regular(path, description)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise DriverError(f"owned {description} is unreadable: {path}") from error
    if not isinstance(manifest, dict):
        raise DriverError(f"owned {description} is not an object")
    return manifest


def payload_hashes(files: object, description: str) -> dict[str, str]:
    """Return one safe relative-path to SHA-256 map from a manifest record."""

    if not isinstance(files, dict) or not files:
        raise DriverError(f"owned {description} has no regular-file payload hashes")
    result: dict[str, str] = {}
    for relative, expected_hash in files.items():
        if not isinstance(relative, str) or not isinstance(expected_hash, str):
            raise DriverError(f"owned {description} has an invalid payload hash record")
        candidate = Path(relative)
        if (
            candidate.is_absolute()
            or not candidate.parts
            or any(part in {"", ".", ".."} for part in candidate.parts)
        ):
            raise DriverError(f"owned {description} has an unsafe payload path: {relative}")
        if len(expected_hash) != 64 or any(character not in "0123456789abcdef" for character in expected_hash):
            raise DriverError(f"owned {description} has an invalid payload hash: {relative}")
        result[relative] = expected_hash
    return result


def profile_from_manifest(manifest: dict) -> NativeRuntimeProfile:
    try:
        return NativeRuntimeProfile(manifest["hardening_profile"])
    except (KeyError, TypeError, ValueError) as error:
        raise DriverError("owned manifest has an invalid native runtime profile") from error


def static_product_payload_files(manifest: dict, *, architecture: str = "x86_64") -> dict[str, str]:
    """Validate one static product manifest record and return its payload.

    The installed driver can verify seal syntax and installed bytes; source
    identity is checked while the product is built and qualified.
    """

    product_format = "crabc-aarch64-owned-static-sysroot-v1" if architecture == "aarch64" else SYSROOT_FORMAT
    target = "aarch64-unknown-linux-musl" if architecture == "aarch64" else TARGET
    if manifest.get("format") != product_format or manifest.get("target") != target:
        raise DriverError("owned manifest does not identify this x86 static sysroot")
    profile = profile_from_manifest(manifest)
    source_sha256 = manifest.get("source_sha256")
    if (not isinstance(source_sha256, str) or len(source_sha256) != 64
            or any(character not in "0123456789abcdef" for character in source_sha256)):
        raise DriverError("owned static manifest source seal is missing or invalid")
    installed = manifest.get("installed")
    driver = manifest.get("sealed_static_driver")
    if not isinstance(installed, dict) or installed.get("sealed_static_driver") != "bin/crabc-cc":
        raise DriverError("owned manifest does not bind the sealed static driver")
    driver_format = "crabc-aarch64-sealed-static-driver-v1" if architecture == "aarch64" else DRIVER_FORMAT
    if not isinstance(driver, dict) or driver.get("format") != driver_format:
        raise DriverError("owned manifest sealed static driver record drifted")
    if driver.get("status") != "planned-owned-static-product-seed-not-family-completion-not-public-support":
        raise DriverError("owned manifest sealed static driver status drifted")
    if driver.get("modes") != profile.static_modes:
        raise DriverError("owned manifest static modes differ from its profile")
    return payload_hashes(installed.get("files"), "manifest")


def manifest_payload_files(root: Path) -> dict[str, str]:
    """Load the builder's regular-file hash boundary without trusting CWD."""

    return static_product_payload_files(load_manifest(root / MANIFEST_RELATIVE_PATH, "manifest"))


def combined_manifest_payload(root: Path, manifest: dict, *, architecture: str = "x86_64") -> tuple[dict[str, str], dict[str, str]]:
    """Return the exact files and aliases of a combined tree embedding this product.

    The combined manifest owns the whole tree. The embedded static product
    manifest must validate as the standalone one does, and each of its files
    must be installed with its recorded hash at its own path, except moved
    product metadata and the one unlinked entry object named above.
    """

    target = "aarch64-unknown-linux-musl" if architecture == "aarch64" else TARGET
    if manifest.get("schema") != 1 or manifest.get("target") != target:
        label = "arm64" if architecture == "aarch64" else "x86"
        raise DriverError(f"owned manifest does not identify an {label} combined sysroot")
    profile = profile_from_manifest(manifest)
    if manifest.get("modes") != list(profile.combined_modes):
        raise DriverError("owned combined manifest modes differ from its profile")
    files = payload_hashes(manifest.get("files"), "combined manifest")
    links = manifest.get("symlinks")
    products = manifest.get("products")
    expected_aliases = profile.aliases_for_architecture(architecture)
    if links != expected_aliases or not isinstance(products, dict) or not isinstance(products.get("static"), dict):
        raise DriverError("owned combined manifest has no alias or product record")
    for link, target in links.items():
        if (not isinstance(link, str) or not isinstance(target, str)
                or (architecture == "x86_64" and "/" in target)
                or target in {"", ".", ".."} or os.path.isabs(target)
                or os.path.normpath(str(Path(link).parent / target)).startswith("../")
                or os.path.normpath(str(Path(link).parent / target)) not in files):
            raise DriverError(f"owned combined manifest has an unsafe alias: {link}")
    product = products["static"]
    placements = product.get("placements")
    static_format = "crabc-aarch64-owned-static-sysroot-v1" if architecture == "aarch64" else SYSROOT_FORMAT
    if (product.get("format") != static_format or product.get("manifest") != COMBINED_STATIC_MANIFEST
            or COMBINED_STATIC_MANIFEST not in files or not isinstance(placements, dict)):
        raise DriverError("owned combined sysroot does not embed this static product")
    static_manifest = load_manifest(root / COMBINED_STATIC_MANIFEST, "embedded static manifest")
    dynamic_manifest = load_manifest(root / "share/crabc/dynamic/manifest.json", "embedded dynamic manifest")
    if profile_from_manifest(static_manifest) is not profile or profile_from_manifest(dynamic_manifest) is not profile:
        raise DriverError("owned combined product profiles differ")
    embedded = static_product_payload_files(static_manifest, architecture=architecture)
    if architecture == "aarch64":
        dynamic = products.get("dynamic")
        dynamic_placements = dynamic.get("placements") if isinstance(dynamic, dict) else None
        state_path = dynamic_placements.get("share/crabc/dynamic-product-state.json") if isinstance(dynamic_placements, dict) else None
        if not isinstance(state_path, str) or state_path not in files:
            raise DriverError("owned combined dynamic state is missing")
        state = load_manifest(root / state_path, "embedded dynamic state")
        if (state.get("schema") != "crabc.x86_64-owned-dynamic-materialization/v1"
                or state.get("source_sha256") != static_manifest.get("source_sha256")
                or state.get("allocator_backend") != static_manifest.get("allocator_backend")
                or state.get("allocator_lifecycle_test_audit") != static_manifest.get("allocator_lifecycle_test_audit")):
            raise DriverError("owned combined product state differs")
    for relative, expected_hash in embedded.items():
        if relative not in placements:
            raise DriverError(f"owned combined sysroot does not place static payload: {relative}")
        placed = placements[relative]
        if placed is None and relative in COMBINED_UNINSTALLED_STATIC_PATHS:
            continue
        movable = relative.startswith(PRODUCT_METADATA_PREFIX) and isinstance(placed, str) \
            and placed.startswith(PRODUCT_METADATA_PREFIX)
        if placed != relative and not movable:
            raise DriverError(f"owned combined sysroot moved static payload: {relative}")
        if files.get(placed) != expected_hash:
            raise DriverError(f"owned combined sysroot does not install static payload unchanged: {relative}")
    return files, links


def validate_manifest_payload(root: Path, *, architecture: str = "x86_64") -> None:
    """Bind driver execution to the immutable installed regular-file payload.

    The tree is either this static product or a combined four-mode sysroot
    embedding it. Either way its regular files, and the combined tree's
    manifested loader aliases, are exact.
    """

    manifest = load_manifest(root / MANIFEST_RELATIVE_PATH, "manifest")
    combined_format = "crabc-aarch64-owned-sysroot-v1" if architecture == "aarch64" else COMBINED_SYSROOT_FORMAT
    if manifest.get("format") == combined_format:
        files, links = combined_manifest_payload(root, manifest, architecture=architecture)
    else:
        files, links = static_product_payload_files(manifest, architecture=architecture), {}
    expected_files = set(files)
    observed_hashes, observed_links, other = installed_tree(root)
    observed_files = set(observed_hashes)
    unexpected_links = sorted(set(observed_links) - set(links))
    if unexpected_links:
        raise DriverError(f"owned installed tree contains a symlink: {unexpected_links[0]}")
    if other:
        raise DriverError(f"owned installed tree contains a non-regular entry: {other[0]}")
    observed_files.discard(MANIFEST_RELATIVE_PATH)
    undeclared = sorted(observed_files - expected_files)
    if undeclared:
        raise DriverError(f"owned manifest has an undeclared installed regular file: {undeclared[0]}")
    missing = sorted(expected_files - observed_files)
    if missing:
        raise DriverError(f"owned manifest payload is missing: {missing[0]}")
    if observed_links != links:
        raise DriverError("owned installed aliases differ from the combined manifest")
    for relative, expected_hash in files.items():
        if observed_hashes[relative] != expected_hash:
            raise DriverError(f"owned manifest payload hash mismatch: {relative}")


def validate_crt_provenance(root: Path, receipt_path: str, profile: NativeRuntimeProfile,
                            entry: str = "rcrt1.o") -> None:
    receipt = load_manifest(root / receipt_path, "CRT provenance")
    try:
        if (receipt["hardening_profile"] != profile.value
                or receipt["objects"][entry]["sha256"] != sha256_file(root / "usr/lib" / entry)):
            raise DriverError("installed CRT profile or PIE entry object does not match product")
    except (KeyError, TypeError) as error:
        raise DriverError("invalid installed CRT provenance") from error


def validate_bitmap_provenance(root: Path, manifest: dict, receipt_path: str) -> None:
    files = payload_hashes(manifest.get("installed", {}).get("files"), "manifest")
    metadata = "share/crabc/libc-static.provenance.json"
    if manifest.get("allocator_backend") != "bitmap":
        if manifest.get("build_profile") == "debug":
            raise DriverError("debug static product requires explicit bitmap allocator identity")
        if metadata in files:
            receipt = load_manifest(root / receipt_path, "allocator provenance")
            provider = receipt.get("allocator_backend")
            if isinstance(provider, dict) and provider.get("implementation") == "Crabc Rust bitmap allocator":
                raise DriverError("bitmap provider differs from the static manifest")
        return
    if (metadata not in files or files[metadata] != sha256_file(root / receipt_path)
            or files.get("usr/lib/libc.a") != sha256_file(root / "usr/lib/libc.a")):
        raise DriverError("bitmap archive is not bound to the static manifest")
    receipt = load_manifest(root / receipt_path, "bitmap provenance")
    graph = receipt.get("dependency_graph")
    provider = receipt.get("allocator_backend")
    archive = receipt.get("archive")
    purity = manifest.get("purity")
    inputs = purity.get("target_runtime_inputs") if isinstance(purity, dict) else None
    if manifest.get("build_profile") == "debug":
        runtime = receipt.get("source_runtime")
        if (manifest.get("allocator_lifecycle_test_audit") is not False
                or receipt.get("build_profile") != "debug"
                or receipt.get("allocator_backend") != "bitmap"
                or receipt.get("allocator_lifecycle_test_audit") is not False
                or receipt.get("accepted_allocator", False) is not None
                or not isinstance(runtime, dict) or runtime.get("features") != "x86-owned-static-runtime"
                or runtime.get("cargo_profile") != "dev" or runtime.get("c_allocator", False) is not None
                or not isinstance(archive, dict) or archive.get("name") != "libc.a"
                or archive.get("sha256") != files["usr/lib/libc.a"]
                or not isinstance(inputs, list)
                or "Crabc Rust bitmap allocator in the selected crabc-libc Rust object" not in inputs):
            raise DriverError("debug bitmap provider provenance differs from the static archive")
        return
    if (manifest.get("build_profile") != "release"
            or manifest.get("allocator_lifecycle_test_audit") is not False
            or not isinstance(inputs, list)
            or "Crabc Rust bitmap allocator in the selected crabc-libc Rust object" not in inputs
            or not isinstance(graph, dict) or graph.get("bitmap_allocator_selected") is not True
            or graph.get("native_allocator_selected") is not False
            or not isinstance(provider, dict) or provider.get("implementation") != "Crabc Rust bitmap allocator"
            or receipt.get("allocator_lifecycle_test_audit") is not False
            or not isinstance(archive, dict) or archive.get("name") != "libc.a"
            or archive.get("sha256") != files["usr/lib/libc.a"]):
        raise DriverError("bitmap provider provenance differs from the static archive")


def validate_installed_runtime(root: Path, *, architecture: str = "x86_64") -> NativeRuntimeProfile:
    """Fail before source translation if the installed static boundary is absent."""

    validate_manifest_payload(root, architecture=architecture)
    include = root / "usr" / "include"
    if not include.is_dir() or include.is_symlink():
        raise DriverError(f"owned installed headers are missing or unsafe: {include}")
    for relative in REQUIRED_RUNTIME_PATHS:
        require_regular(root / relative, relative)
    manifest = load_manifest(root / MANIFEST_RELATIVE_PATH, "manifest")
    receipt_path = "share/crabc/crt.provenance.json"
    allocator_receipt = "share/crabc/libc-static.provenance.json"
    combined_format = "crabc-aarch64-owned-sysroot-v1" if architecture == "aarch64" else COMBINED_SYSROOT_FORMAT
    if manifest.get("format") == combined_format:
        receipt_path = manifest["products"]["static"]["placements"].get(receipt_path)
        allocator_receipt = manifest["products"]["static"]["placements"].get(allocator_receipt)
        manifest = load_manifest(root / COMBINED_STATIC_MANIFEST, "embedded static manifest")
    if not isinstance(receipt_path, str) or "share/crabc/crt.provenance.json" not in static_product_payload_files(manifest, architecture=architecture):
        raise DriverError("installed CRT provenance is not bound to the static product")
    profile = profile_from_manifest(manifest)
    validate_crt_provenance(root, receipt_path, profile)
    if manifest.get("allocator_backend") == "bitmap" and not isinstance(allocator_receipt, str):
        raise DriverError("installed allocator provenance placement is missing")
    if isinstance(allocator_receipt, str):
        validate_bitmap_provenance(root, manifest, allocator_receipt)
    return profile


def static_mode(identifier: str) -> StaticMode:
    try:
        return STATIC_MODES[identifier]
    except KeyError as error:
        raise DriverError(f"unsupported owned static mode: {identifier}") from error


def owned_link_plan(root: Path, mode: StaticMode, *, architecture: str = "x86_64") -> list[str]:
    """Return the complete explicit linker plan with only an application hole."""

    library = root / "usr" / "lib"
    return [
        "mold",
        "-static",
        *mode.linker_flags,
        "--no-dynamic-linker",
        "--no-undefined",
        # Publish .eh_frame through PT_GNU_EH_FRAME for dl_iterate_phdr
        # unwinders, as GCC's driver does for every ordinary link.
        "--eh-frame-hdr",
        "--gc-sections",
        "-z",
        "relro",
        "-z",
        "now",
        "-e",
        "_start",
        str(library / mode.crt_object),
        str(library / "crti.o"),
        APPLICATION_OBJECTS,
        *(["--start-group"] if architecture == "aarch64" else []),
        str(library / "libc.a"),
        str(library / "libcrabc-builtins.a"),
        *(["--end-group"] if architecture == "aarch64" else []),
        str(library / "crtn.o"),
        "-o",
        OUTPUT,
    ]


def plan_record(root: Path, mode: StaticMode, *, architecture: str = "x86_64") -> dict[str, object]:
    """Serialize the inspected, deterministic link contract without executing it."""

    return {
        "schema": 1,
        "format": DRIVER_FORMAT if architecture == "x86_64" else "crabc-aarch64-sealed-static-driver-v1",
        "target": TARGET if architecture == "x86_64" else "aarch64-unknown-linux-musl",
        "status": "planned-owned-static-product-seed-not-family-completion-not-public-support",
        "mode": {
            "id": mode.identifier,
            "elf_type": mode.elf_type,
            "crt_object": mode.crt_object,
            "interpreter": "absent",
        },
        "headers": str(root / "usr" / "include"),
        "owned_target_inputs": [
            str(root / relative) if architecture == "aarch64" else str(root / "usr" / relative)
            for relative in REQUIRED_RUNTIME_PATHS
        ],
        "rejected_ambient_target_inputs": [
            "headers",
            "CRT",
            "libc",
            "libgcc",
            "compiler-rt",
            "loader",
        ],
        "not_proven_by_this_seed": [
            "complete libc archive closure",
            "complete compiler-helper closure",
            "declared static-product coverage suite",
            "sysroot.static-tls family completion",
            "sysroot.owned-artifact family completion",
            "x86-64 promotion or public support" if architecture == "x86_64" else "aarch64 promotion or public support",
        ],
        "linker": owned_link_plan(root, mode, architecture=architecture),
    }


@dataclass(frozen=True)
class Invocation:
    mode: StaticMode
    compile_only: bool
    print_link_plan: bool
    link_receipt: Path | None
    output: Path | None
    sources: tuple[Path, ...]
    objects: tuple[Path, ...]
    compiler_flags: tuple[str, ...]


def rejects_runtime_flag(argument: str) -> bool:
    if argument in REJECTED_EXACT_FLAGS or argument in REJECTED_FLAGS_WITH_VALUE:
        return True
    return argument.startswith(REJECTED_FLAG_PREFIXES)


def rejects_runtime_object(path: Path) -> bool:
    """Do not let a named application object impersonate target runtime input."""

    name = path.name
    return (
        name in REJECTED_APPLICATION_OBJECT_NAMES
        or name.startswith(("libgcc", "compiler-rt"))
        or "compiler-rt" in path.as_posix()
    )


def parse_invocation(arguments: Sequence[str], *,
                     hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY) -> Invocation:
    """Parse a deliberately narrow application surface without fallback flags."""

    if not isinstance(hardening_profile, NativeRuntimeProfile):
        raise DriverError("unknown native runtime profile")
    mode = STATIC_PIE if hardening_profile is NativeRuntimeProfile.HARDENED else STATIC_ET_EXEC
    mode_selected = False
    compile_only = False
    print_link_plan = False
    link_receipt: Path | None = None
    output: Path | None = None
    sources: list[Path] = []
    objects: list[Path] = []
    compiler_flags: list[str] = []
    debug_requested = False
    explicit_uncompressed_debug = False
    index = 0

    while index < len(arguments):
        argument = arguments[index]
        if argument == "--print-link-plan":
            print_link_plan = True
        elif argument == "--link-receipt":
            index += 1
            if index == len(arguments) or arguments[index].startswith("-"):
                raise DriverError("--link-receipt requires a non-option JSON path")
            if link_receipt is not None:
                raise DriverError("--link-receipt may be specified only once")
            link_receipt = Path(arguments[index])
        elif argument in {"-static", "--static-et-exec"}:
            if mode_selected:
                raise DriverError("select exactly one owned static link mode")
            mode = STATIC_ET_EXEC
            mode_selected = True
        elif argument in {"-static-pie", "--static-pie"}:
            if mode_selected:
                raise DriverError("select exactly one owned static link mode")
            mode = STATIC_PIE
            mode_selected = True
        elif argument == "-c":
            compile_only = True
        elif argument == "-o":
            index += 1
            if index == len(arguments) or arguments[index].startswith("-"):
                raise DriverError("-o requires a non-option output path")
            output = Path(arguments[index])
        elif rejects_runtime_flag(argument):
            raise DriverError(f"unowned target-runtime flag is rejected: {argument}")
        elif argument == "-pthread":
            compiler_flags.append(argument)
        elif argument.startswith("-gz"):
            if argument != "-gz=none":
                raise DriverError(
                    "the sealed driver requires uncompressed debug data; use -gz=none"
                )
            if explicit_uncompressed_debug:
                raise DriverError("-gz=none may be specified only once")
            explicit_uncompressed_debug = True
            compiler_flags.append(argument)
        elif argument.startswith("-"):
            if argument.startswith(("-D", "-U", "-O", "-g", "-std=", "-W", "-fno-")):
                compiler_flags.append(argument)
                # Retain the existing family of admitted GCC debug spellings
                # while making every debug-producing one linkable.  `-g0`
                # explicitly requests no debug payload and must preserve the
                # no-debug command path unchanged.
                # GCC applies these options in command-line order.  In
                # particular, ``-g -g0`` deliberately returns to a
                # no-debug translation, while ``-g0 -g`` re-enables DWARF.
                # Track the final admitted debug request so the injected
                # representation flag follows the actual compiler state.
                if argument.startswith("-g"):
                    debug_requested = argument != "-g0"
            else:
                raise DriverError(f"unsupported driver flag: {argument}")
        else:
            path = Path(argument)
            if path.suffix == ".c":
                sources.append(path)
            elif path.suffix == ".o":
                if rejects_runtime_object(path):
                    raise DriverError(f"unowned target-runtime object is rejected: {argument}")
                objects.append(path)
            else:
                raise DriverError(f"only admitted application .c and .o inputs are supported: {argument}")
        index += 1

    if hardening_profile is NativeRuntimeProfile.HARDENED and mode is STATIC_ET_EXEC:
        raise DriverError("hardened static products require static PIE")
    if print_link_plan:
        if compile_only or link_receipt is not None or output is not None or sources or objects or compiler_flags:
            raise DriverError("--print-link-plan accepts only one optional static mode")
        return Invocation(mode, False, True, None, None, (), (), ())
    if compile_only and link_receipt is not None:
        raise DriverError("--link-receipt is available only for a link invocation")
    if link_receipt is not None and sources:
        raise DriverError(
            "--link-receipt requires caller-owned application object (.o) inputs"
        )
    if compile_only and objects:
        raise DriverError("-c accepts source files, not prebuilt application objects")
    if compile_only and len(sources) != 1:
        raise DriverError("-c requires exactly one admitted application source")
    if not compile_only and not (sources or objects):
        raise DriverError("linking requires at least one admitted application source or object")
    if explicit_uncompressed_debug and not debug_requested:
        raise DriverError("-gz=none requires an admitted debug-generation flag")
    if debug_requested and not explicit_uncompressed_debug:
        compiler_flags.append("-gz=none")
    return Invocation(
        mode,
        compile_only,
        False,
        link_receipt,
        output,
        tuple(sources),
        tuple(objects),
        tuple(compiler_flags),
    )


def clean_environment() -> dict[str, str]:
    """Do not propagate ambient include/library/toolchain controls to children."""

    return {
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "SOURCE_DATE_EPOCH": "1",
        "TZ": "UTC",
    }


def resolved_path(path: Path, description: str) -> Path:
    """Resolve an existing or prospective path without masking unsafe loops."""

    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError) as error:
        raise DriverError(f"{description} is unsafe: {path}") from error


def is_within_installed_root(root: Path, path: Path) -> bool:
    """Whether a resolved path belongs to this driver's sealed payload root."""

    try:
        resolved_path(path, "application path").relative_to(
            resolved_path(root, "installed sysroot")
        )
    except ValueError:
        return False
    return True


def reject_existing_symlink_components(path: Path, description: str) -> None:
    """Reject output routing through any existing symlink, including a parent."""

    absolute = path if path.is_absolute() else Path.cwd() / path
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current /= part
        if current.is_symlink():
            raise DriverError(f"{description} traverses an existing symlink: {path}")


def validate_application_output(root: Path, output: Path) -> None:
    """Keep compiler/linker writes outside the immutable installed sysroot."""

    reject_existing_symlink_components(output, "application output")
    if is_within_installed_root(root, output):
        raise DriverError(f"application output must not modify the installed sysroot: {output}")


def validate_application_output_disjoint(
    output: Path, application_inputs: Sequence[Path]
) -> None:
    """Keep a compiler/linker output distinct from every consumed application file."""

    normalized_output = resolved_path(output, "application output")
    for application_input in application_inputs:
        normalized_input = resolved_path(application_input, "admitted application input")
        # An input may be prospective, such as the link output a sidecar is
        # checked against. A path that does not exist cannot share an inode;
        # only its resolved spelling can collide.
        try:
            aliases_input = normalized_output == normalized_input or (
                normalized_output.exists() and normalized_input.exists()
                and normalized_output.samefile(normalized_input)
            )
        except OSError as error:
            raise DriverError(
                f"application output/input alias check is unsafe: {output}"
            ) from error
        if aliases_input:
            raise DriverError(
                f"application output collides with admitted application input: {output}"
            )


def require_application_file(root: Path, path: Path, kind: str) -> Path:
    """Admit an external regular application input, never a sealed-root file."""

    resolved = resolved_path(path, f"admitted application {kind}")
    if not resolved.is_file() or path.is_symlink():
        raise DriverError(f"admitted application {kind} is missing or unsafe: {path}")
    if is_within_installed_root(root, resolved):
        raise DriverError(f"admitted application {kind} is inside the installed sysroot: {path}")
    return resolved


def require_x86_64_relocatable_object(root: Path, path: Path, *, architecture: str = "x86_64") -> Path:
    """Admit only a structurally complete Linux/x86-64 ET_REL object.

    linker dispatches a named input by file contents, not by its ``.o`` suffix.
    In particular, linker scripts and thin archives can make a caller-owned
    path add further ambient inputs.  The two LLVM section types below carry
    linker-control metadata rather than ordinary object payload: dependent
    libraries make linker search or open another library, while linker options
    reserve a second route for embedded linker authority.  Reject both before
    the fixed plan reaches linker.
    """

    object_path = require_application_file(root, path, "object")

    def malformed(detail: str) -> None:
        raise DriverError(
            f"admitted application object is not a Linux/{architecture.replace('_', '-')} ELF64 ET_REL object: "
            f"{path} ({detail})"
        )

    try:
        file_size = object_path.stat().st_size
        with object_path.open("rb") as stream:
            header = stream.read(ELF64_HEADER_SIZE)
            if len(header) != ELF64_HEADER_SIZE:
                malformed("truncated ELF header")
            if (
                header[:4] != ELF_MAGIC
                or header[4] != ELFCLASS64
                or header[5] != ELFDATA2LSB
                or header[6] != EV_CURRENT
            ):
                malformed("not an ELF64 little-endian current object")
            if (
                int.from_bytes(header[16:18], "little") != ET_REL
                or int.from_bytes(header[18:20], "little") != (EM_X86_64 if architecture == "x86_64" else 183)
                or int.from_bytes(header[20:24], "little") != EV_CURRENT
                or int.from_bytes(header[52:54], "little") != ELF64_HEADER_SIZE
            ):
                malformed("wrong ELF type, machine, version, or header size")

            section_table_offset = int.from_bytes(header[40:48], "little")
            section_header_size = int.from_bytes(header[58:60], "little")
            encoded_section_count = int.from_bytes(header[60:62], "little")
            if section_header_size != ELF64_SECTION_HEADER_SIZE:
                malformed("unexpected section-header size")
            if (
                section_table_offset < ELF64_HEADER_SIZE
                or section_table_offset > file_size - ELF64_SECTION_HEADER_SIZE
            ):
                malformed("missing or out-of-bounds section table")

            stream.seek(section_table_offset)
            first_section = stream.read(ELF64_SECTION_HEADER_SIZE)
            if len(first_section) != ELF64_SECTION_HEADER_SIZE:
                malformed("truncated first section header")
            if int.from_bytes(first_section[4:8], "little") != 0:
                malformed("section zero is not SHT_NULL")
            section_count = encoded_section_count or int.from_bytes(
                first_section[32:40], "little"
            )
            if (
                section_count == 0
                or section_count
                > (file_size - section_table_offset) // ELF64_SECTION_HEADER_SIZE
            ):
                malformed("invalid section count")

            for index in range(section_count):
                section = (
                    first_section
                    if index == 0
                    else stream.read(ELF64_SECTION_HEADER_SIZE)
                )
                if len(section) != ELF64_SECTION_HEADER_SIZE:
                    malformed("truncated section header")
                section_type = int.from_bytes(section[4:8], "little")
                if section_type in FORBIDDEN_APPLICATION_SECTION_TYPES:
                    raise DriverError(
                        "admitted application object contains forbidden LLVM linker-control "
                        f"section: {path}"
                    )
    except OSError as error:
        raise DriverError(f"admitted application object is unreadable: {path}") from error
    return object_path


def run_checked(command: Sequence[str]) -> None:
    completed = subprocess.run(
        list(command),
        env=clean_environment(),
        stdin=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode != 0:
        raise DriverError(f"owned static command failed ({completed.returncode}): {' '.join(command)}")


def receipt_sidecars(root: Path, receipt: Path) -> tuple[Path, Path, Path]:
    """Reserve a regular, relative receipt/map/trace set owned by this driver.

    The application may choose where its evidence is written, but it cannot
    pass that value through to linker as an arbitrary linker flag.  The map and
    trace names are mechanically derived here, and every sidecar must be new;
    this prevents a link audit request from following or overwriting a
    pre-existing target.
    """

    if receipt.is_absolute() or not receipt.parts or receipt.suffix != ".json":
        raise DriverError("--link-receipt requires a relative .json path")
    if any(part in {"", ".", ".."} for part in receipt.parts):
        raise DriverError("--link-receipt path is unsafe")
    parent = receipt.parent
    if not parent.is_dir() or parent.is_symlink():
        raise DriverError("--link-receipt parent is missing or unsafe")
    map_path = receipt.with_suffix(".map")
    trace_path = receipt.with_suffix(".trace")
    for path in (receipt, map_path, trace_path):
        reject_existing_symlink_components(path, "--link-receipt sidecar")
        if is_within_installed_root(root, path):
            raise DriverError("--link-receipt must not modify the installed sysroot")
        if path.exists() or path.is_symlink():
            raise DriverError(f"--link-receipt sidecar already exists or is unsafe: {path}")
    return receipt, map_path, trace_path


def validate_receipt_output_disjoint(root: Path, output: Path, receipt: Path) -> None:
    """Reject a link output which aliases any driver-owned audit sidecar.

    The receipt is created after linker has written its map and trace.  An output
    collision would otherwise make the successful link erase an audit artifact
    or make receipt creation fail after target code was already produced.  Use
    resolved prospective paths so ``./receipt.json``, an absolute spelling,
    and lexical parent traversal cannot evade the pairwise-disjoint boundary.
    """

    normalized_output = resolved_path(output, "application output")
    for label, sidecar in zip(("JSON", "map", "trace"), receipt_sidecars(root, receipt)):
        if normalized_output == resolved_path(sidecar, "--link-receipt sidecar"):
            raise DriverError(
                f"application output collides with --link-receipt {label} sidecar: {output}"
            )


def validate_link_trace(
    root: Path, mode: StaticMode, applications: Sequence[Path], trace_path: Path
) -> None:
    """Require linker's actual inputs to equal the sealed plan plus application objects.

    The fixed command line is a declaration, while ``--trace`` is the linker
    observation.  A receipt is meaningful only when those agree: the three
    direct CRT objects, selected ``libc.a`` members, and the caller objects
    must all appear, and nothing else may appear.

    The linker traces an archive only when it extracts a member. ``libc.a``
    always supplies the CRT's startup entry. The owned compiler-helper archive
    is admitted but conditional: a helper-free link extracts nothing.
    """

    require_regular(trace_path, "link trace")
    try:
        trace_lines = trace_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise DriverError(f"owned static link trace is unreadable: {trace_path}") from error

    library = root / "usr" / "lib"
    direct_inputs = (
        library / mode.crt_object,
        library / "crti.o",
        *applications,
        library / "crtn.o",
    )
    archive_inputs = (library / "libc.a", library / "libcrabc-builtins.a")
    direct_texts = {str(path) for path in direct_inputs}
    expected = direct_texts | {str(library / "libc.a")}
    seen: set[str] = set()
    for line in trace_lines:
        line = line.removeprefix("trace: ")
        if not line:
            continue
        if line in direct_texts:
            seen.add(line)
            continue
        for archive in archive_inputs:
            archive_text = str(archive)
            if line == archive_text or (
                line.startswith(f"{archive_text}(") and line.endswith(")")
            ):
                seen.add(archive_text)
                break
        else:
            raise DriverError(f"owned static link trace contains unadmitted input: {line}")
    missing = sorted(expected - seen)
    if missing:
        raise DriverError(f"owned static link trace omitted expected input: {missing[0]}")


def receipt_file_path(path: Path, receipt: Path) -> str:
    """Record relative files below the receipt directory without parent traversal.

    Absolute inputs retain physical absolute paths. Other files outside the
    receipt directory require absolute paths because receipt readers reject
    lexical parent traversal.
    """

    physical = resolved_path(path, "link receipt file")
    if not path.is_absolute():
        try:
            return str(physical.relative_to(resolved_path(receipt.parent, "link receipt directory")))
        except ValueError:
            pass
    return str(physical)


def receipt_input_records(root: Path, mode: StaticMode, applications: Sequence[Path], receipt: Path) -> list[dict[str, str]]:
    """Hash the exact target inputs consumed by one sealed static link."""

    library = root / "usr" / "lib"
    runtime = (
        ("crt-entry", library / mode.crt_object),
        ("crt-prologue", library / "crti.o"),
        ("libc", library / "libc.a"),
        ("builtins", library / "libcrabc-builtins.a"),
        ("crt-epilogue", library / "crtn.o"),
    )
    records = [
        {
            "role": role,
            "path": str(path.relative_to(root)),
            "sha256": sha256_file(path),
        }
        for role, path in runtime
    ]
    records.extend(
        {
            "role": "application",
            "path": receipt_file_path(path, receipt),
            "sha256": sha256_file(path),
        }
        for path in applications
    )
    return records


def write_link_receipt(
    root: Path,
    mode: StaticMode,
    applications: Sequence[Path],
    output: Path,
    linker_path: Path,
    receipt: Path,
    map_path: Path,
    trace_path: Path,
    *, architecture: str = "x86_64",
) -> None:
    """Write a stable receipt after linker produced the driver-owned sidecars."""

    require_regular(output, "link output")
    require_regular(linker_path, "resolved linker")
    require_regular(map_path, "link map")
    require_regular(trace_path, "link trace")
    record = {
        "schema": LINK_RECEIPT_SCHEMA,
        "format": DRIVER_FORMAT if architecture == "x86_64" else "crabc-aarch64-sealed-static-driver-v1",
        "target": TARGET if architecture == "x86_64" else "aarch64-unknown-linux-musl",
        "mode": {
            "id": mode.identifier,
            "elf_type": mode.elf_type,
            "crt_object": mode.crt_object,
            "interpreter": "absent",
        },
        "resolved_linker": {
            "path": str(resolved_path(linker_path, "resolved linker")),
            "sha256": sha256_file(linker_path),
        },
        "owned_link_contract": owned_link_plan(root, mode, architecture=architecture),
        "input_receipts": receipt_input_records(root, mode, applications, receipt),
        "output": {"path": receipt_file_path(output, receipt), "sha256": sha256_file(output)},
        "map": {"path": receipt_file_path(map_path, receipt), "sha256": sha256_file(map_path)},
        "trace": {"path": receipt_file_path(trace_path, receipt), "sha256": sha256_file(trace_path)},
    }
    try:
        with receipt.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(record, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
    except OSError as error:
        raise DriverError(f"cannot write owned link receipt: {receipt}") from error


def run_link_with_receipt(
    root: Path,
    mode: StaticMode,
    applications: Sequence[Path],
    command: Sequence[str],
    receipt: Path,
) -> tuple[Path, Path, Path]:
    """Run linker with internally-selected trace/map evidence, never user flags."""

    receipt, map_path, trace_path = receipt_sidecars(root, receipt)
    if len(command) < 3 or command[-2] != "-o":
        raise DriverError("sealed link plan has no terminal output")
    audited_command = [
        *command[:-2],
        "--trace",
        f"-Map={map_path}",
        *command[-2:],
    ]
    try:
        with trace_path.open("x", encoding="utf-8", newline="\n") as trace:
            completed = subprocess.run(
                audited_command,
                env=clean_environment(),
                stdin=subprocess.DEVNULL,
                stdout=trace,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
    except OSError as error:
        raise DriverError("owned static linker could not start") from error
    if completed.returncode != 0:
        detail = completed.stderr.strip()
        suffix = f": {detail}" if detail else ""
        raise DriverError(f"owned static command failed ({completed.returncode}){suffix}")
    validate_link_trace(root, mode, applications, trace_path)
    return receipt, map_path, trace_path


def compiler() -> str:
    path = shutil.which("gcc", path=clean_environment()["PATH"])
    if path is None:
        raise DriverError("the fixed-image source translator gcc is unavailable")
    return path


def linker(root: Path) -> str:
    path = Path("/usr/bin/mold")
    require_regular(path, "image-owned mold linker")
    if not os.access(path, os.X_OK):
        raise DriverError("the image-owned mold linker is not executable")
    return str(path)


# Installed drivers translate applications as hosted C in the pinned musl
# oracle compiler's default mode: `__STDC_HOSTED__` is 1, GCC builtins may
# rewrite calls (for example `printf("...\n")` into `puts`), and the GCC
# default `-fstack-protector-strong` guards local arrays through the
# `%fs:0x28` canary and `__stack_chk_fail`, both owned by the products. The
# protector is spelled explicitly so the contract does not depend on how the
# host GCC was configured. Callers may still append admitted `-fno-` flags.
HOSTED_TRANSLATION_FLAGS = ("-fstack-protector-strong",)

# GCC otherwise calls a helper for each atomic operation on AArch64. The
# compiler-helper archive has the ones Rust needs, not GCC's `_sync` variants.
AARCH64_ATOMICS_FLAG = "-mno-outline-atomics"


def compile_source(root: Path, mode: StaticMode, source: Path, output: Path, flags: Sequence[str]) -> None:
    run_checked(
        [
            compiler(),
            "-nostdinc",
            "-isystem",
            str(root / "usr" / "include"),
            *(["-isystem", str(root / "usr/include/crabc-linux-uapi")]
              if (root / "usr/include/crabc-linux-uapi").is_dir() else []),
            *HOSTED_TRANSLATION_FLAGS,
            *flags,
            # Place the mode last so an admitted optimization/debug flag cannot
            # alter the selected ET_EXEC versus static-PIE code-generation mode.
            mode.compiler_flag,
            "-c",
            str(require_application_file(root, source, "source")),
            "-o",
            str(output),
        ]
    )


def materialize_link_plan(root: Path, mode: StaticMode, applications: Sequence[Path], output: Path) -> list[str]:
    plan = owned_link_plan(root, mode)
    result: list[str] = []
    for item in plan:
        if item == "mold":
            result.append(linker(root))
        elif item == APPLICATION_OBJECTS:
            result.extend(str(path) for path in applications)
        elif item == OUTPUT:
            result.append(str(output))
        else:
            result.append(item)
    return result


def execute(root: Path, invocation: Invocation) -> None:
    if invocation.print_link_plan:
        print(json.dumps(plan_record(root, invocation.mode), indent=2, sort_keys=True))
        return
    if invocation.compile_only:
        source = invocation.sources[0]
        output = invocation.output or source.with_suffix(".o")
        validate_application_output(root, output)
        source_path = require_application_file(root, source, "source")
        validate_application_output_disjoint(output, (source_path,))
        compile_source(root, invocation.mode, source, output, invocation.compiler_flags)
        return

    with tempfile.TemporaryDirectory(prefix="crabc-cc-static.") as temporary:
        temporary_root = Path(temporary)
        output = invocation.output or Path("a.out")
        validate_application_output(root, output)
        if invocation.link_receipt is not None:
            validate_receipt_output_disjoint(root, output, invocation.link_receipt)
        source_inputs = [
            require_application_file(root, path, "source") for path in invocation.sources
        ]
        objects = [
            require_x86_64_relocatable_object(root, path) for path in invocation.objects
        ]
        validate_application_output_disjoint(output, (*source_inputs, *objects))
        for index, source in enumerate(source_inputs):
            object_path = temporary_root / f"application-{index}.o"
            compile_source(root, invocation.mode, source, object_path, invocation.compiler_flags)
            objects.append(object_path)
        command = materialize_link_plan(root, invocation.mode, objects, output)
        if invocation.link_receipt is None:
            run_checked(command)
        else:
            receipt, map_path, trace_path = run_link_with_receipt(
                root,
                invocation.mode,
                objects,
                command,
                invocation.link_receipt,
            )
            write_link_receipt(
                root,
                invocation.mode,
                objects,
                output,
                Path(command[0]),
                receipt,
                map_path,
                trace_path,
            )


def execute_aarch64(root: Path, arguments: Sequence[str], manifest: dict) -> None:
    validate_installed_runtime(root, architecture="aarch64")
    cortex_flag = "-Wl,--fix-cortex-a53-843419"
    if arguments.count(cortex_flag) > 1:
        raise DriverError("duplicate cortex-a53 linker option")
    fix_cortex = cortex_flag in arguments
    profile = profile_from_manifest(manifest)
    if "-no-pie" in arguments and profile is NativeRuntimeProfile.HARDENED:
        raise DriverError("hardened static products require static PIE")
    invocation = parse_invocation([arg for arg in arguments if arg not in {"-no-pie", cortex_flag}],
                                  hardening_profile=profile)
    static_pie = invocation.mode is STATIC_PIE
    if fix_cortex and (invocation.compile_only or invocation.print_link_plan):
        raise DriverError("cortex-a53 linker option requires a link")
    static_mode = STATIC_PIE if static_pie else STATIC_ET_EXEC
    if invocation.print_link_plan:
        print(json.dumps(plan_record(root, static_mode, architecture="aarch64"), indent=2, sort_keys=True))
        return
    sources = [require_application_file(root, source, "source") for source in invocation.sources]
    inputs = [require_x86_64_relocatable_object(root, obj, architecture="aarch64") for obj in invocation.objects]
    output = invocation.output or (sources[0].with_suffix(".o") if invocation.compile_only else Path("a.out"))
    validate_application_output(root, output)
    if invocation.link_receipt is not None:
        validate_receipt_output_disjoint(root, output, invocation.link_receipt)
    validate_application_output_disjoint(output, (*sources, *inputs))
    with tempfile.TemporaryDirectory(prefix="crabc-aarch64-cc.") as temporary:
        objects = list(inputs)
        for index, source in enumerate(sources):
            obj = output if invocation.compile_only else Path(temporary) / f"application-{index}.o"
            run_checked(["/usr/local/bin/crabc-aarch64-mold-gcc", "-nostdinc", "-isystem", str(root / "usr/include"), *HOSTED_TRANSLATION_FLAGS, AARCH64_ATOMICS_FLAG, *invocation.compiler_flags, "-fPIE" if static_pie else "-fno-pie", "-c", str(source), "-o", str(obj)])
            objects.append(obj)
        if invocation.compile_only:
            return
        command = []
        for item in owned_link_plan(root, static_mode, architecture="aarch64"):
            if item == "mold":
                command.append(linker(root))
            elif item == APPLICATION_OBJECTS:
                command.extend(str(obj) for obj in objects)
            elif item == OUTPUT:
                command.append(str(output))
            else:
                command.append(item)
        if fix_cortex:
            command.insert(1, "--fix-cortex-a53-843419")
        if invocation.link_receipt is None:
            run_checked(command)
        else:
            receipt, map_path, trace_path = run_link_with_receipt(root, static_mode, objects, command, invocation.link_receipt)
            write_link_receipt(root, static_mode, objects, output, Path(command[0]), receipt, map_path, trace_path, architecture="aarch64")


def main(arguments: Sequence[str] | None = None) -> int:
    try:
        root = installed_root()
        manifest = load_manifest(root / MANIFEST_RELATIVE_PATH, "manifest")
        if manifest.get("format") in ("crabc-aarch64-owned-static-sysroot-v1", "crabc-aarch64-owned-sysroot-v1"):
            if manifest.get("target") != "aarch64-unknown-linux-musl":
                raise DriverError("aarch64 sysroot target mismatch")
            execute_aarch64(root, sys.argv[1:] if arguments is None else arguments, manifest)
            return 0
        profile = validate_installed_runtime(root)
        execute(root, parse_invocation(sys.argv[1:] if arguments is None else arguments,
                                       hardening_profile=profile))
    except DriverError as error:
        print(f"crabc-cc: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
