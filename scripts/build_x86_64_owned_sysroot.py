#!/usr/bin/env python3
"""Assemble the private, static-only Linux/x86-64 owned-sysroot slice.

This builder installs only contracts that already have independent native x86
evidence: the regular-file project header tree, the five Rust CRT objects, a
reconstructed crabc-libc archive, and the bounded Rust compiler-helper archive.
It installs a deliberately narrow sealed ``bin/crabc-cc`` product seed in
addition to those runtime files.  The driver names only installed static
inputs for ET_EXEC or static-PIE and rejects ambient target-runtime injection;
it does not establish the product coverage, either sysroot family, or x86
platform support.  Shared libc, a dynamic loader, and compatibility
linker-script aliases remain deliberately absent.
"""

from __future__ import annotations

import argparse
import hashlib
import contextlib
from enum import Enum
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Sequence


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.check_symbols import rust_bitmap_symbol
from scripts.rust_toolchain import pinned_toolchain
from scripts import native_build_tools
from compat.x86_64 import public_surface, source_seal
from compat.x86_64.native_runtime_profile import NativeRuntimeProfile
from compat.x86_64.native_arch import native_arch
TARGET = native_arch("x86_64")["target_triple"]
FORMAT = "crabc-x86-64-owned-static-sysroot-v1"
PINNED_TOOLCHAIN = pinned_toolchain(ROOT)
PINNED_CARGO_HOME = Path("/opt/cargo")
PINNED_RUSTUP_HOME = Path("/opt/rustup")
PINNED_TARGET_TOOLS = ("llvm-ar", "llvm-nm", "llvm-objdump")
FIXED_HOST_BUILD_PATH = "/usr/bin:/bin"
DEFAULT_OUTPUT = ROOT / ".work" / "x86_64" / "owned-static-sysroot"
CRT_OBJECTS = ("crt1.o", "Scrt1.o", "rcrt1.o", "crti.o", "crtn.o")
STATIC_DRIVER_SOURCE = ROOT / "compat" / "x86_64" / "crabc_cc_static.py"
STATIC_DRIVER_PATH = "bin/crabc-cc"
NATIVE_PROFILE_SOURCE = ROOT / "compat" / "x86_64" / "native_runtime_profile.py"
NATIVE_PROFILE_PATH = "share/crabc/native_runtime_profile.py"
PACKAGE_FORMAT = "crabc-x86-64-owned-static-sysroot-package/v1"
PACKAGE_ARCHIVE_ROOT = "crabc-x86_64-owned-static-sysroot"
LIBC_MEMBER = re.compile(r"^c\..+\.rcgu\.o$")
THIN_LTO_RUST_RUNTIME_MEMBER = re.compile(r"^c\.(core|alloc)-([0-9a-f]+)\..+\.rcgu\.o$")
RUST_ALLOC_SHIM_MEMBER = re.compile(r"^c\.[a-z0-9]+\.rcgu\.o$")
C_ALLOCATOR_MEMBER = "mimalloc-v3.5.0-static.o"
C_ALLOCATOR_MI_MALLOC_VERSION = 30500
# Released Linux ELFs may not contain GCC-built objects, and this member reaches
# every program that links libc.a.
C_ALLOCATOR_COMPILER = Path("/usr/bin/clang")


def _c_allocator_pin() -> dict[str, str]:
    pin = tomllib.loads((ROOT / "compat/upstreams.toml").read_text(encoding="utf-8"))["mimalloc"]
    return {"version": pin["version"], "tag": pin["tag"], "revision": pin["revision"],
            "archive_sha256": pin["sha256"]}


C_ALLOCATOR_PIN = _c_allocator_pin()

# The C backend's compiler constructor is disabled only when this matching
# Rust cfg selects the private same-image replacement entries.  Keeping the
# two spellings here makes the product builder, rather than an ambient Cargo
# invocation, the authority for this coupled lifecycle profile.
MIMALLOC_LIFECYCLE_C_FLAG = "-DMI_PRIM_HAS_PROCESS_ATTACH=1"
# Musl's allocator maps memory through its internal __mmap family
# (src/malloc/mallocng/glue.h `#define mmap __mmap` and likewise madvise and
# mremap; it never calls mprotect), so an application's own definition of
# those public names never sees libc-internal allocation. Compile the C
# backend the same way against the hidden bodies that
# libc/src/c_abi/x86_64/memory_mapping.rs and owned_vm_mechanisms.rs define.
# Musl's free still unmaps through the public munmap; so does this backend.
# Its mmap goes through libc/src/c_abi/x86_64/allocator_address_hint.rs, which
# moves upstream's address hints out of the checkers' shadow ranges.
MIMALLOC_INTERNAL_VM_C_FLAGS = ("-Dmmap=__crabc_allocator_mmap", "-Dmadvise=__madvise", "-Dmremap=__mremap", "-Dmprotect=__mprotect")
# Upstream does nothing at fork, so its locks (`mi_lock_t`, its only use of a
# pthread mutex) go through the wrappers in
# libc/src/c_abi/x86_64/allocator_fork_gate.rs, which let `fork` copy the
# process only while no thread is inside one.
MIMALLOC_FORK_GATE_C_FLAGS = (
    "-Dpthread_mutex_lock=__crabc_allocator_mutex_lock",
    "-Dpthread_mutex_trylock=__crabc_allocator_mutex_trylock",
    "-Dpthread_mutex_unlock=__crabc_allocator_mutex_unlock",
)
# Upstream commits each new arena up front on a system that allows overcommit
# (the default, MI_DEFAULT_ARENA_EAGER_COMMIT=2).  That maps the whole
# arena writable at the first allocation, and Linux charges a writable private
# mapping against RLIMIT_DATA when it is mapped, touched or not.  A process
# that sets RLIMIT_DATA after startup, as XSH's fuzz worker does, would then
# begin over its limit.  Zero reserves the arena PROT_NONE and makes slices
# writable as pages are allocated from them.  This is upstream's documented
# configuration macro; MIMALLOC_ARENA_EAGER_COMMIT still overrides it at run
# time.  See docs/design/allocator.md.
ALLOCATOR_ARENA_COMMIT_DEFINE = "-DMI_DEFAULT_ARENA_EAGER_COMMIT=0"
# The first allocation sets up bitmaps sized by the arena, and upstream's 64-bit
# default of 1 GiB makes a small program fault 27 more pages than 128 MiB does,
# upstream's 32-bit default. Upstream doubles the size after every 8 arenas, so
# large heaps still get large ones. The value is in KiB.
ALLOCATOR_ARENA_RESERVE_DEFINE = "-DMI_DEFAULT_ARENA_RESERVE=131072L"
MIMALLOC_LIFECYCLE_RUST_CFG = "crabc_owned_mimalloc_lifecycle"
MIMALLOC_LIFECYCLE_INIT_SYMBOL = "__crabc_x86_owned_mimalloc_process_initializer"
MIMALLOC_LIFECYCLE_FINI_SYMBOL = "__crabc_x86_owned_mimalloc_process_finalizer"
STOCK_COMPILER_BUILTINS_MEMBER = re.compile(r"^compiler_builtins-.+\.rcgu\.o$")
STOCK_RUST_CORE_MEMBER = re.compile(
    r"^core-[0-9a-f]+\.core\.[0-9a-f]+-cgu\.[0-9]+\.rcgu\.o$"
)
NATIVE_COMPILER_RT_MEMBER = re.compile(
    r"^[0-9a-f]+-(?:absv|addv|cmp|div|ffs|fp_mode|int_util|mul|neg|parity|popcount|subv|ucmp)"
    r"[a-z0-9_]*\.o$"
)
# Ordinary archive extraction needs libc providers in separate members: an
# application that defines one libc function must not collide with the rest
# of libc, as it does not with musl's one-object-per-source-file libc.a. The
# dist profile fuses libc into one object. ThinLTO keeps cross-crate
# optimization while emitting one member per codegen unit; a unit ceiling above libc's module count gives each
# Rust module its own member, and rustc never splits a module to reach it.
# ThinLTO also imports core and alloc code into `c.*` members. Their definitions
# shared with the pinned Rust rlibs must be weak so ordinary C links can use
# them and a Rust application can supply its own strong runtime definitions.
# Member names derive from crate and module names, so their order is stable.
STATIC_ARCHIVE_PROFILE = (
    "--config",
    'profile.release.lto="thin"',
    "--config",
    "profile.release.codegen-units=65536",
)
# Installed libc and its allocator dependencies use initial-exec TLS. Cargo
# target flags reach every dependency; a final-crate rustc flag alone leaves
# allocator accesses in the GD model, requiring module-base resolution even
# when that allocator is part of the initial runtime image. Retain the
# build-wide dead-code setting when selecting the target TLS model.
TARGET_TLS_CONFIG = (
    "--config",
    f'target.{TARGET}.rustflags=["-C","link-dead-code","-Ztls-model=initial-exec"]',
)
REQUIRED_LIBC_SYMBOLS = frozenset(
    {
        "__crabc_x86_static_tls_bootstrap",
        "__errno_location",
        "__libc_start_main",
        "__stack_chk_guard",
        "exit",
        "clone",
        "vfork",
        "daemon",
        "pthread_create",
        "pthread_join",
        "fdopen",
        "flockfile",
        "ftrylockfile",
        "funlockfile",
        "__stdio_exit",
        "fflush",
        "fprintf",
        "fscanf",
    }
)
SCOPE = "private-static-pthread-tls-consumer-slice-not-family-completion-not-public-support"
TARGET_RUNTIME_INPUTS = (
    "project regular-file headers",
    "Rust-produced x86 CRT objects",
    "crabc-libc c.*.rcgu.o members",
    "pinned upstream mimalloc v3.5.0 src/static.c compiled against project headers",
    "Rust-produced bounded x86 compiler helpers",
)
NOT_SELECTED = (
    "shared libc",
    "dynamic loader or PT_INTERP",
    "dynamic link modes",
    "complete libc archive closure",
    "complete compiler-helper closure",
    "sysroot.static-tls family completion",
    "sysroot.owned-artifact family completion",
    "x86-64 promotion or public support",
)


class BuildError(RuntimeError):
    """An owned-input, reproducibility, or installed-tree invariant failed."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(encoded)
        temporary = Path(stream.name)
    temporary.replace(path)
    path.chmod(0o644)


# The library crate alone takes half the build, so more jobs save at most a few
# seconds and give the same bytes. Two leave processors to the checks beside it.
PRODUCER_CARGO_JOBS = "2"


def deterministic_environment() -> dict[str, str]:
    """Return the complete producer environment, never a filtered caller copy.

    The owned-static artifact is meaningful only if its Rust and LLVM producer
    inputs are selected by the pinned evidence image.  In particular, neither
    a caller's ``PATH`` nor its ``CARGO_HOME``/``RUSTUP_HOME`` may redirect a
    toolchain proxy or target tool. The executable selection stays pinned,
    while Cargo's writable registry and producer scratch belong to the checkout.
    """

    work_root = ROOT.resolve() / ".work" / "x86_64"
    state_paths = {"CARGO_HOME": work_root / "cargo", "TMPDIR": work_root / "tmp"}
    # Validate both paths before creating either: a late escaping scratch
    # symlink must not leave behind a newly created Cargo directory.
    for path in state_paths.values():
        try:
            resolved = path.resolve()
        except (OSError, RuntimeError) as error:
            raise BuildError(f"unsafe producer build state: {path}") from error
        if not resolved.is_relative_to(work_root):
            raise BuildError(f"producer build state escapes checkout: {path}")
        if resolved.exists() and not resolved.is_dir():
            raise BuildError(f"producer build state is not a directory: {path}")
    for path in state_paths.values():
        path.mkdir(parents=True, exist_ok=True)

    return {
        **native_build_tools.environment(),
        **{name: str(path) for name, path in state_paths.items()},
        "RUSTUP_HOME": str(PINNED_RUSTUP_HOME),
        # Cargo runs a host build script while producing crabc-libc.  Its
        # compiler must remain available, but this is a fixed evidence-image
        # baseline rather than a caller-derived search path.  Rustup itself
        # remains first, and every target LLVM tool below is an absolute path
        # resolved from the selected nightly sysroot.
        "PATH": f"{PINNED_CARGO_HOME / 'bin'}:{FIXED_HOST_BUILD_PATH}",
        "CARGO_INCREMENTAL": "0",
        "LC_ALL": "C",
        "SOURCE_DATE_EPOCH": "1",
        "TZ": "UTC",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def required_executable(path: Path, description: str, *, within: Path | None = None) -> Path:
    """Resolve one fixed executable and optionally require its closed root."""

    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise BuildError(f"{description} is missing or unsafe: {path}") from error
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise BuildError(f"{description} is missing or not executable: {path}")
    if within is not None:
        try:
            resolved.relative_to(within.resolve(strict=True))
        except (OSError, RuntimeError, ValueError) as error:
            raise BuildError(f"{description} escapes its pinned toolchain root: {path}") from error
    return resolved


def executable_identity(path: Path, description: str, *, within: Path | None = None) -> dict[str, str]:
    """Record both a stable selection path and the digest of its resolved binary."""

    resolved = required_executable(path, description, within=within)
    return {
        "path": str(path),
        "resolved_path": str(resolved),
        "sha256": sha256_file(resolved),
    }


def pinned_rustup() -> Path:
    """Return the image-owned frontend without consulting ambient ``PATH``."""

    path = PINNED_CARGO_HOME / "bin" / "rustup"
    required_executable(path, "pinned rustup")
    return path


def pinned_rustc_sysroot(rustup: Path) -> Path:
    """Ask the fixed frontend for the one permitted pinned nightly sysroot."""

    completed = subprocess.run(
        [str(rustup), "run", PINNED_TOOLCHAIN, "rustc", "--print", "sysroot"],
        env=deterministic_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise BuildError(f"could not resolve pinned Rust toolchain: {completed.stderr}")
    reported = completed.stdout.strip()
    if not reported or "\n" in reported:
        raise BuildError("pinned Rust toolchain reported an unsafe sysroot")
    path = Path(reported)
    if not path.is_absolute():
        raise BuildError("pinned Rust toolchain reported a relative sysroot")
    try:
        resolved = path.resolve(strict=True)
        toolchains = (PINNED_RUSTUP_HOME / "toolchains").resolve(strict=True)
        resolved.relative_to(toolchains)
    except (OSError, RuntimeError, ValueError) as error:
        raise BuildError("pinned Rust toolchain sysroot escapes /opt/rustup/toolchains") from error
    if not (
        resolved.name == PINNED_TOOLCHAIN
        or resolved.name.startswith(f"{PINNED_TOOLCHAIN}-")
    ):
        raise BuildError(f"pinned Rust toolchain name drifted: {resolved.name}")
    return resolved


def pinned_rustc_version(rustup: Path) -> dict[str, str]:
    """Capture the immutable compiler identity selected by the fixed frontend."""

    completed = subprocess.run(
        [str(rustup), "run", PINNED_TOOLCHAIN, "rustc", "-Vv"],
        env=deterministic_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise BuildError(f"could not identify pinned Rust toolchain: {completed.stderr}")
    fields: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        name, separator, value = line.partition(": ")
        if separator:
            fields[name] = value
    required = ("release", "commit-hash", "commit-date", "host")
    missing = [name for name in required if not fields.get(name)]
    if missing:
        raise BuildError(f"pinned rustc -Vv lacks identity fields: {', '.join(missing)}")
    if "nightly" not in fields["release"]:
        raise BuildError("pinned rustc identity is not a nightly compiler")
    return {
        "release": fields["release"],
        "commit_hash": fields["commit-hash"],
        "commit_date": fields["commit-date"],
        "host": fields["host"],
    }


def pinned_target_tool(path_root: Path, name: str, target: str = TARGET) -> dict[str, str]:
    """Resolve a target LLVM binary only underneath the selected nightly sysroot."""

    if name not in PINNED_TARGET_TOOLS:
        raise BuildError(f"unrecognized pinned LLVM target tool: {name}")
    path = path_root / "lib" / "rustlib" / target / "bin" / name
    return executable_identity(path, f"pinned Rust target tool {name}", within=path_root)


def resolve_pinned_producer_tools(architecture: str = "x86_64") -> dict[str, object]:
    """Resolve and fingerprint every Rust/LLVM producer used by this builder."""

    rustup = pinned_rustup()
    sysroot = pinned_rustc_sysroot(rustup)
    arch = native_arch(architecture)
    target = arch["target_triple"]
    return {
        "schema": 1,
        "toolchain": PINNED_TOOLCHAIN,
        "target": target,
        "selection": {
            "cargo_home": f"$CRABC_SOURCE/.work/{architecture}/cargo",
            "rustup_home": str(PINNED_RUSTUP_HOME),
            "path": f"{PINNED_CARGO_HOME / 'bin'}:{FIXED_HOST_BUILD_PATH}",
            "rustup_bin": str(PINNED_CARGO_HOME / "bin"),
            "ambient_path_inherited": False,
            "ambient_cargo_home_inherited": False,
            "ambient_rustup_home_inherited": False,
        },
        "rustup": executable_identity(rustup, "pinned rustup"),
        "rustc_wrapper": executable_identity(native_build_tools.KACHE, "pinned kache"),
        "linker": executable_identity(native_build_tools.MOLD, "image mold"),
        "cargo_linker": executable_identity(native_build_tools.CARGO_LINKER, "image mold GCC driver"),
        "rustc": {
            **executable_identity(sysroot / "bin/rustc", "pinned physical rustc", within=sysroot),
            "sysroot": str(sysroot),
            "version": pinned_rustc_version(rustup),
        },
        "llvm_target_tools": {
            name: pinned_target_tool(sysroot, name, target) for name in PINNED_TARGET_TOOLS
        },
    }


def producer_tool_path(producer_tools: dict[str, object], name: str) -> str:
    """Extract an already-resolved producer tool path without a second lookup."""

    tools = producer_tools.get("llvm_target_tools")
    if not isinstance(tools, dict):
        raise BuildError("pinned producer record lacks LLVM target tools")
    identity = tools.get(name)
    if not isinstance(identity, dict):
        raise BuildError(f"pinned producer record lacks {name}")
    path = identity.get("path")
    if not isinstance(path, str) or not path:
        raise BuildError(f"pinned producer record has no {name} path")
    return path


def run(
    command: Sequence[str], *, cwd: Path = ROOT, environment: dict[str, str] | None = None
) -> bytes:
    completed = subprocess.run(
        list(command),
        cwd=cwd,
        env=deterministic_environment() if environment is None else environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if completed.returncode != 0:
        raise BuildError(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout:\n{completed.stdout.decode(errors='replace')}\n"
            f"stderr:\n{completed.stderr.decode(errors='replace')}"
        )
    return completed.stdout


def owned_mimalloc_lifecycle_profile(
    c_flags: Sequence[str], cargo_command: Sequence[str], allocator_object: Path,
    raw_libc: Path, *, llvm_nm: str, llvm_objdump: str,
) -> dict[str, object]:
    """Reject a one-sided C/Rust automatic-mimalloc lifecycle selection.

    Upstream mimalloc owns the normal compiler constructor. These native
    products suppress it only because the same Cargo invocation selects the
    private Rust entries below. Inspect the produced C object and raw Rust
    archive as well as the commands, so changing just a flag or just a cfg
    cannot silently create a missing or duplicate process callback.
    """

    if c_flags.count(MIMALLOC_LIFECYCLE_C_FLAG) != 1 or any(
        flag.startswith("-DMI_PRIM_HAS_PROCESS_ATTACH") and flag != MIMALLOC_LIFECYCLE_C_FLAG
        for flag in c_flags
    ):
        raise BuildError("owned mimalloc lifecycle C profile is missing or ambiguous")
    if sum(
        (cargo_command[index], cargo_command[index + 1]) == ("--cfg", MIMALLOC_LIFECYCLE_RUST_CFG)
        for index in range(len(cargo_command) - 1)
    ) != 1:
        raise BuildError("owned mimalloc lifecycle Rust cfg is missing or ambiguous")
    sections = run([llvm_objdump, "--section-headers", str(allocator_object)]).decode("utf-8", errors="replace")
    symbols = run([llvm_nm, str(allocator_object)]).decode("utf-8", errors="replace")
    if re.search(r"\.(?:init|fini)_array\b", sections) or re.search(
        r"(?m)^.*\bmi_process_(?:attach|detach)$", symbols
    ):
        raise BuildError("accepted allocator retains its implicit process attach/detach hooks")

    rust_symbols = run([llvm_nm, "--defined-only", str(raw_libc)]).decode("utf-8", errors="replace")
    for symbol in (MIMALLOC_LIFECYCLE_INIT_SYMBOL, MIMALLOC_LIFECYCLE_FINI_SYMBOL):
        entry_types = re.findall(
            rf"(?m)^[0-9A-Fa-f]+\s+([A-Za-z])\s+{re.escape(symbol)}$", rust_symbols,
        )
        if entry_types != ["d"]:
            raise BuildError(f"raw libc lacks exactly one local-data owned mimalloc lifecycle entry: {symbol}")
    if any(name.startswith(("mi_", "_mi_")) for name in archive_defined_symbols(llvm_nm, raw_libc)):
        raise BuildError("Cargo libc defines C mimalloc symbols")
    return {
        "c_define": MIMALLOC_LIFECYCLE_C_FLAG,
        "rust_cfg": MIMALLOC_LIFECYCLE_RUST_CFG,
        "backend_implicit_attach_detach": "absent",
        "same_image_entries": [MIMALLOC_LIFECYCLE_INIT_SYMBOL, MIMALLOC_LIFECYCLE_FINI_SYMBOL],
    }


def assert_native_target() -> None:
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "amd64"}:
        raise BuildError("private owned-sysroot evidence requires native Linux/x86-64")


def validate_output_path(path: Path) -> Path:
    # Preserve the requested spelling until it has been checked. Resolving
    # first would hide a symlink from remove_owned_output's replacement guard.
    output = path.expanduser().absolute()
    try:
        resolved = output.resolve()
    except (OSError, RuntimeError) as error:
        raise BuildError("--output has an unsafe filesystem path") from error
    if resolved != output:
        raise BuildError("--output must not cross a symlink or contain traversal")
    if output in {Path("/"), ROOT, ROOT.parent}:
        raise BuildError("--output must name a dedicated directory")
    if output.parent == output:
        raise BuildError("--output must have a parent directory")
    return output


def remove_owned_output(path: Path, *, format_name: str = FORMAT, target: str = TARGET) -> None:
    if not path.exists():
        if target != TARGET and path.is_symlink():
            raise BuildError(f"refusing to replace non-directory output: {path}")
        return
    if path.is_symlink() or not path.is_dir():
        raise BuildError(f"refusing to replace non-directory output: {path}")
    manifest = path / "share" / "crabc" / "manifest.json"
    try:
        record = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BuildError(f"refusing to replace unrecognized output: {path}") from error
    if record.get("format") != format_name or record.get("target") != target:
        raise BuildError(f"refusing to replace unrecognized output: {path}")
    shutil.rmtree(path)


def validate_relative_path(path: Path) -> None:
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise BuildError(f"unsafe installed relative path: {path}")


def copy_regular_tree(source: Path, destination: Path) -> dict[str, str]:
    """Copy one regular-file-only tree with normalized installed modes."""

    if not source.is_dir() or source.is_symlink():
        raise BuildError(f"source tree is not a regular directory: {source}")
    destination.mkdir(parents=True, exist_ok=False)
    destination.chmod(0o755)
    records: dict[str, str] = {}
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        validate_relative_path(relative)
        target = destination / relative
        if path.is_symlink():
            raise BuildError(f"source tree contains a symlink: {relative}")
        if path.is_dir():
            target.mkdir(exist_ok=False)
            target.chmod(0o755)
        elif path.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            target.chmod(0o644)
            records[relative.as_posix()] = sha256_file(target)
        else:
            raise BuildError(f"source tree contains a non-regular entry: {relative}")
    return records


def install_header_tree(destination: Path) -> dict[str, object]:
    """Install project headers and authenticated selected Linux kernel interfaces."""
    from compat.x86_64 import header_callable_inventory as inventory
    uapi = Path("/opt/linux-5.10-uapi/include")
    inventory.require_pinned_linux_uapi_include(uapi)
    manifest = uapi.parent / ".crabc-linux-uapi.headers.sha256"
    if manifest.is_symlink() or not manifest.is_file() or sha256_file(manifest) != inventory.LINUX_UAPI_HEADER_MANIFEST_SHA256:
        raise BuildError("pinned Linux UAPI hash manifest differs")
    expected = {}
    for line in manifest.read_text().splitlines():
        value, relative = line.split("  ", 1)
        validate_relative_path(Path(relative))
        relative = Path(relative).as_posix()
        if relative in expected:
            raise BuildError("pinned Linux UAPI manifest repeats a header")
        expected[relative] = value
    if len(expected) != int(inventory.LINUX_UAPI_MARKER["header_count"]):
        raise BuildError("pinned Linux UAPI header roster differs")
    observed = regular_file_hashes(uapi)
    if observed != expected:
        raise BuildError("pinned Linux UAPI header bytes differ from their authenticated roster")
    project = copy_regular_tree(ROOT / "include", destination)
    installed_uapi = copy_regular_tree(uapi, destination / "crabc-linux-uapi")
    if installed_uapi != expected:
        raise BuildError("installed Linux UAPI header bytes changed during copying")
    return {"schema": 1, "source": "include", "regular_file_count": len(project), "files": project,
            "linux_uapi": {"version": inventory.LINUX_UAPI_VERSION,
                           "source_sha256": inventory.LINUX_UAPI_SOURCE_SHA256,
                           "manifest_sha256": sha256_file(manifest), "include_path": "usr/include/crabc-linux-uapi",
                           "files": expected, "project_header_precedence": {
                               name: {"project_sha256": project[name], "uapi_sha256": expected[name]}
                               for name in sorted(project.keys() & expected.keys())}}}


def classify_libc_members(
    members: Sequence[str], *, architecture: str = "x86_64",
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if not members or len(set(members)) != len(members):
        raise BuildError("Cargo libc archive has an empty or duplicate member roster")
    unsafe = tuple(
        member
        for member in members
        if (
            not member
            or member in {".", ".."}
            or "/" in member
            or "\\" in member
            or "\x00" in member
        )
    )
    if unsafe:
        raise BuildError(
            "Cargo libc archive has an unsafe member path: " + ", ".join(unsafe)
        )
    if C_ALLOCATOR_MEMBER in members:
        raise BuildError("Cargo libc archive already contains the C allocator member name")
    selected = tuple(member for member in members if LIBC_MEMBER.fullmatch(member))
    excluded = tuple(member for member in members if member not in selected)
    if not any(LIBC_MEMBER.fullmatch(member) for member in selected):
        raise BuildError("Cargo libc archive has no crabc Rust object members")
    aarch64_compiler_rt = re.compile(r"^[0-9a-f]+-(?:lse_[a-z0-9_]+|aarch64)\.o$") if architecture == "aarch64" else re.compile(r"(?!)")
    unexpected = tuple(
        member
        for member in excluded
        if STOCK_COMPILER_BUILTINS_MEMBER.fullmatch(member) is None
        and STOCK_RUST_CORE_MEMBER.fullmatch(member) is None
        and NATIVE_COMPILER_RT_MEMBER.fullmatch(member) is None
        and aarch64_compiler_rt.fullmatch(member) is None
    )
    if unexpected:
        raise BuildError(
            "Cargo libc archive contains unclassified target-runtime members: "
            + ", ".join(unexpected)
        )
    required_exclusions = {
        "stock compiler_builtins": any(
            STOCK_COMPILER_BUILTINS_MEMBER.fullmatch(member) for member in excluded
        ),
        "native compiler-rt": any(
            NATIVE_COMPILER_RT_MEMBER.fullmatch(member) for member in excluded
        ),
    }
    missing_exclusions = [name for name, present in required_exclusions.items() if not present]
    if missing_exclusions:
        raise BuildError(
            "Cargo libc archive did not expose required exclusion classes: "
            + ", ".join(missing_exclusions)
        )
    return selected, excluded


def archive_defined_symbols(nm: str, archive: Path) -> set[str]:
    output = run([nm, "--defined-only", "--extern-only", str(archive)])
    result: set[str] = set()
    for line in output.decode("utf-8", errors="replace").splitlines():
        fields = line.split()
        if len(fields) >= 2 and not line.endswith(":"):
            result.add(fields[-1])
    return result


def global_definitions(nm: str, object_or_archive: Path) -> dict[str, str]:
    """Read ELF global bindings, ignoring archive member headings and metadata."""

    output = run([nm, "--format=posix", "--defined-only", "--extern-only", str(object_or_archive)])
    definitions: dict[str, str] = {}
    for line in output.decode("utf-8", errors="replace").splitlines():
        fields = line.split()
        if len(fields) < 2 or len(fields[1]) != 1 or not fields[1].isalpha():
            continue
        name, kind = fields[:2]
        if name in definitions and definitions[name] != kind:
            raise BuildError(f"global symbol has inconsistent bindings: {name}")
        definitions[name] = kind
    return definitions


def rebuild_libc_archive(
    source: Path, output: Path, *, llvm_ar: str, llvm_nm: str,
    allocator_object: Path | None = None,
    llvm_objcopy: str | None = None, stock_runtime_libdir: Path | None = None,
    architecture: str = "x86_64",
) -> dict[str, object]:
    """Rebuild from the already-attested target LLVM archive tools."""

    members = tuple(
        line
        for line in run([llvm_ar, "t", str(source)]).decode("utf-8", errors="replace").splitlines()
        if line
    )
    selected, excluded = classify_libc_members(members, architecture=architecture)
    output.parent.mkdir(parents=True, exist_ok=True)
    rebound_runtime: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory(prefix="x86-libc-members.", dir=output.parent) as temporary:
        member_root = Path(temporary)
        run([llvm_ar, "x", str(source), *selected], cwd=member_root)
        selected_paths = tuple(member_root / member for member in selected)
        if any(not path.is_file() for path in selected_paths):
            raise BuildError("llvm-ar did not extract every selected crabc-libc member")
        if allocator_object is not None:
            copy_artifact(allocator_object, member_root / C_ALLOCATOR_MEMBER)
            selected = (*selected, C_ALLOCATOR_MEMBER)
            selected_paths = (*selected_paths, member_root / C_ALLOCATOR_MEMBER)
        for path in selected_paths:
            imported = THIN_LTO_RUST_RUNTIME_MEMBER.fullmatch(path.name)
            shim = RUST_ALLOC_SHIM_MEMBER.fullmatch(path.name)
            if imported is None and shim is None:
                continue
            if llvm_objcopy is None or stock_runtime_libdir is None:
                raise BuildError("ThinLTO Rust runtime member lacks an owned rebinding tool or stock runtime")
            source_symbols = global_definitions(llvm_nm, path)
            if imported is not None:
                runtime, crate_hash = imported.groups()
                stock = stock_runtime_libdir / f"lib{runtime}-{crate_hash}.rlib"
            else:
                shim_names = {"___rust_alloc_error_handler", "___rust_no_alloc_shim_is_unstable_v2"}
                if len(source_symbols) != 2 or {
                    suffix for symbol in source_symbols for suffix in shim_names if symbol.endswith(suffix)
                } != shim_names:
                    raise BuildError("unclassified Rust allocator shim member")
                runtime = "std-alloc-shim"
                stock_candidates = list(stock_runtime_libdir.glob("libstd-*.rlib"))
                if len(stock_candidates) != 1:
                    raise BuildError("Rust allocator shim has no unique pinned std rlib")
                stock = stock_candidates[0]
            if not stock.is_file() or stock.is_symlink():
                raise BuildError(f"ThinLTO {runtime} member has no matching pinned Rust rlib")
            stock_symbols = global_definitions(llvm_nm, stock)
            duplicates = sorted(name for name, binding in source_symbols.items()
                                if binding.isupper() and binding not in {"W", "V"}
                                and stock_symbols.get(name, "").isupper()
                                and stock_symbols[name] not in {"W", "V"})
            if not duplicates:
                raise BuildError(f"ThinLTO {runtime} member has no duplicate strong stock runtime definitions")
            symbols_file = member_root / f"{path.name}.weaken-symbols"
            symbols_file.write_text("\n".join(duplicates) + "\n", encoding="ascii")
            original_hash = sha256_file(path)
            run([llvm_objcopy, f"--weaken-symbols={symbols_file}", str(path)])
            rebound = global_definitions(llvm_nm, path)
            if any(rebound.get(name) not in {"W", "V"} for name in duplicates):
                raise BuildError(f"ThinLTO {runtime} duplicate symbols did not become weak")
            if any(rebound.get(name) != binding for name, binding in source_symbols.items()
                   if name not in duplicates):
                raise BuildError(f"ThinLTO {runtime} changed a nonduplicate global binding")
            rebound_runtime.append({"member": path.name, "source_sha256": original_hash,
                                    "installed_sha256": sha256_file(path), "stock_rlib": stock.name,
                                    "stock_rlib_sha256": sha256_file(stock), "weakened_symbols": duplicates})
        run([llvm_ar, "rcsD", str(output), *(str(path) for path in selected_paths)])
        rebuilt = tuple(
            line
            for line in run([llvm_ar, "t", str(output)]).decode("utf-8", errors="replace").splitlines()
            if line
        )
        if rebuilt != selected:
            raise BuildError("deterministic libc archive member order drifted")
        member_hashes = {path.name: sha256_file(path) for path in selected_paths}
    defined = archive_defined_symbols(llvm_nm, output)
    missing = sorted(REQUIRED_LIBC_SYMBOLS.difference(defined))
    if missing:
        raise BuildError(f"reconstructed libc archive lacks selected runtime symbols: {missing}")
    result = {
        "archive": {"name": output.name, "sha256": sha256_file(output)},
        "selected_members": [
            {"name": member, "sha256": member_hashes[member]} for member in selected
        ],
        "excluded_members": {
            "stock_compiler_builtins": [
                member for member in excluded if STOCK_COMPILER_BUILTINS_MEMBER.fullmatch(member)
            ],
            "stock_rust_core": [
                member for member in excluded if STOCK_RUST_CORE_MEMBER.fullmatch(member)
            ],
            "native_compiler_rt": [
                member for member in excluded if NATIVE_COMPILER_RT_MEMBER.fullmatch(member)
                or (architecture == "aarch64" and re.fullmatch(r"[0-9a-f]+-(?:lse_[a-z0-9_]+|aarch64)\.o", member))
            ],
        },
        "required_defined_symbols": sorted(REQUIRED_LIBC_SYMBOLS),
        "rust_runtime_duplicate_bindings": rebound_runtime,
        "policy": "crabc objects and the explicitly attested allocator object only; duplicate ThinLTO core/alloc and Rust allocation-shim definitions are weak, while stock core/compiler_builtins and native compiler-rt members are excluded",
    }
    return result


def copy_artifact(source: Path, destination: Path) -> None:
    if not source.is_file() or source.is_symlink():
        raise BuildError(f"owned artifact is missing or unsafe: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o644)


def install_static_driver(destination: Path) -> None:
    """Install the audited static-only driver as an executable regular file."""

    copy_artifact(STATIC_DRIVER_SOURCE, destination)
    destination.chmod(0o755)
    copy_artifact(NATIVE_PROFILE_SOURCE, destination.parent.parent / NATIVE_PROFILE_PATH)


def regular_file_hashes(root: Path, *, exclude: frozenset[str] = frozenset()) -> dict[str, str]:
    result: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise BuildError(f"installed tree contains a symlink: {path.relative_to(root)}")
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            if relative not in exclude:
                result[relative] = sha256_file(path)
        elif not path.is_dir():
            raise BuildError(f"installed tree contains a non-regular entry: {path.relative_to(root)}")
    return result


class AllocatorBackend(str, Enum):
    ACCEPTED_C = "accepted-c"
    NATIVE_SHADOW = "native-shadow"
    PINNED_C_EVIDENCE = "pinned-c-evidence"
    NATIVE = "native"
    BITMAP = "bitmap"

    def __str__(self) -> str:
        return self.value


def parse_allocator_backend(value: str | AllocatorBackend) -> AllocatorBackend:
    try:
        return AllocatorBackend(value)
    except (ValueError, TypeError) as error:
        raise BuildError("unknown owned allocator backend") from error


def installed_manifest(
    payload_hashes: dict[str, str], producer_tools: dict[str, object],
    *, allocator_backend: str = "accepted-c", source_sha256: str | None = None,
    lifecycle_test_audit: bool = False,
    hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY,
) -> dict[str, object]:
    """Describe the bounded installed contract without promoting either family."""

    allocator_backend = parse_allocator_backend(allocator_backend)
    if not isinstance(hardening_profile, NativeRuntimeProfile):
        raise BuildError("unknown native runtime profile")
    if allocator_backend not in STATIC_ALLOCATOR_BACKENDS:
        raise BuildError("unknown owned allocator backend")
    if source_sha256 is None:
        source_sha256 = source_seal.product_source_digest(ROOT)
    if len(source_sha256) != 64 or any(character not in "0123456789abcdef" for character in source_sha256):
        raise BuildError("invalid owned static source digest")
    target_inputs = list(TARGET_RUNTIME_INPUTS)
    if allocator_backend in NATIVE_ALLOCATOR_BACKENDS:
        target_inputs[3] = "fixed-upstream Rust mimalloc in the selected crabc-libc Rust object"
    elif allocator_backend == AllocatorBackend.BITMAP:
        target_inputs[3] = "Crabc Rust bitmap allocator in the selected crabc-libc Rust object"
    return {
        "schema": 1,
        "format": FORMAT,
        "target": TARGET,
        "toolchain": PINNED_TOOLCHAIN,
        "source_sha256": source_sha256,
        "producer_tools": producer_tools,
        "scope": EVIDENCE_SCOPE if allocator_backend == EVIDENCE_ALLOCATOR_BACKEND else SCOPE,
        "allocator_backend": allocator_backend.value,
        "hardening_profile": hardening_profile.value,
        "allocator_lifecycle_test_audit": lifecycle_test_audit,
        "package": {
            "format": PACKAGE_FORMAT,
            "archive_root": PACKAGE_ARCHIVE_ROOT,
        },
        "installed": {
            "headers": "usr/include",
            "crt_objects": [f"usr/lib/{name}" for name in CRT_OBJECTS],
            "static_libc": "usr/lib/libc.a",
            "bounded_compiler_helpers": "usr/lib/libcrabc-builtins.a",
            "sealed_static_driver": STATIC_DRIVER_PATH,
            "files": payload_hashes,
        },
        "sealed_static_driver": {
            "format": "crabc-x86-64-sealed-static-driver-v1",
            "path": STATIC_DRIVER_PATH,
            "status": "planned-owned-static-product-seed-not-family-completion-not-public-support",
            "modes": hardening_profile.static_modes,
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
                "x86-64 promotion or public support",
            ],
        },
        "purity": {
            "target_runtime_inputs": target_inputs,
            "stock_compiler_builtins_members_installed": False,
            "ambient_target_crt_or_library_installed": False,
            "symlinks_installed": False,
        },
        "not_selected": list(NOT_SELECTED),
    }


ALLOCATOR_BACKENDS = (AllocatorBackend.ACCEPTED_C, AllocatorBackend.NATIVE_SHADOW,
                      AllocatorBackend.PINNED_C_EVIDENCE, AllocatorBackend.NATIVE)
STATIC_ALLOCATOR_BACKENDS = (*ALLOCATOR_BACKENDS, AllocatorBackend.BITMAP)
# The one compile-time default. Select the native allocator here only after
# its production checks pass; no other setting changes ordinary products.
DEFAULT_ALLOCATOR_BACKEND = "accepted-c"
# `native` is the production-shaped Rust allocator product: the same Rust
# selection as the evidence-only `native-shadow` build (so the identical
# libc Cargo features), but refused together with any test-audit feature and
# audited for the complete absence of C mimalloc.
NATIVE_ALLOCATOR_BACKEND = AllocatorBackend.NATIVE
NATIVE_ALLOCATOR_BACKENDS = (AllocatorBackend.NATIVE_SHADOW, NATIVE_ALLOCATOR_BACKEND)


def backend_selection(allocator_backend: str | AllocatorBackend, lifecycle_test_audit: bool) -> AllocatorBackend:
    """The compile-time build selection a recorded backend uses."""

    allocator_backend = parse_allocator_backend(allocator_backend)
    if allocator_backend == NATIVE_ALLOCATOR_BACKEND:
        if lifecycle_test_audit:
            raise BuildError("the production native backend admits no allocator test-audit feature")
        return AllocatorBackend.NATIVE_SHADOW
    if allocator_backend == AllocatorBackend.BITMAP and lifecycle_test_audit:
        raise BuildError("bitmap allocator admits no mimalloc lifecycle test audit")
    if allocator_backend == EVIDENCE_ALLOCATOR_BACKEND:
        return AllocatorBackend.ACCEPTED_C
    return allocator_backend
# `pinned-c-evidence` is never a production product: it is the accepted-C
# build recorded under an evidence-only backend name and scope. It exists only
# as the C reference of the allocator's integrated-product comparison
# (compat/allocator/perf_integrated_x86_64.py), so no production
# qualification, which selects `accepted-c`, can admit it.
EVIDENCE_ALLOCATOR_BACKEND = AllocatorBackend.PINNED_C_EVIDENCE
C_ALLOCATOR_BACKENDS = (AllocatorBackend.ACCEPTED_C, EVIDENCE_ALLOCATOR_BACKEND)
EVIDENCE_SCOPE = "evidence-only-pinned-c-allocator-reference-never-a-production-product"


def static_allocator_feature(allocator_backend: str, lifecycle_test_audit: bool) -> str:
    selected = backend_selection(allocator_backend, lifecycle_test_audit)
    if selected == AllocatorBackend.BITMAP:
        return "owned-bitmap-allocator"
    if selected == AllocatorBackend.ACCEPTED_C:
        return "x86-owned-static-runtime"
    if selected == AllocatorBackend.NATIVE_SHADOW:
        return "x86-owned-static-native-shadow"
    raise BuildError("unknown owned allocator backend")


def validate_bitmap_archive(llvm_nm: str, library: Path) -> None:
    symbols = archive_defined_symbols(llvm_nm, library)
    if any(name.startswith(("mi_", "_mi_")) for name in symbols):
        raise BuildError("bitmap static archive defines C mimalloc symbols")
    if any(name.startswith("_R") and "crabc_mimalloc" in name for name in symbols):
        raise BuildError("bitmap static archive defines Rust mimalloc symbols")
    if not any(rust_bitmap_symbol(name) for name in symbols):
        raise BuildError("bitmap allocator absent from static archive")


def allocator_dependency_graph(cargo: list[str], features: str, allocator_backend: str,
                               environment: dict[str, str], *, target: str = TARGET) -> dict[str, object]:
    """Attest Cargo's selected target normal/build edges, excluding test oracles."""
    allocator_backend = parse_allocator_backend(allocator_backend)
    if allocator_backend not in STATIC_ALLOCATOR_BACKENDS:
        raise BuildError("unknown owned allocator backend")
    command = [*cargo, "tree", "--locked", "--offline", "-p", "crabc-libc",
               "--target", target, "--no-default-features", "--features", features,
               "--edges", "normal,build", "--prefix", "none", "--format", "{p}"]
    packages = sorted(set(run(command, environment=environment).decode().splitlines()))
    if any(line.startswith("libmimalloc-sys ") for line in packages):
        raise BuildError("x86 dependency graph selects a Cargo-built C allocator")
    native_selected = any(line.startswith("crabc-mimalloc ") for line in packages)
    bitmap_selected = any(line.startswith("crabc-allocator ") for line in packages)
    if native_selected != (backend_selection(allocator_backend, False) == AllocatorBackend.NATIVE_SHADOW):
        raise BuildError("x86 dependency graph selects an unexpected allocator")
    if bitmap_selected != (backend_selection(allocator_backend, False) == AllocatorBackend.BITMAP):
        raise BuildError("dependency graph selects an unexpected bitmap allocator")
    return {"target": target, "edges": ["normal", "build"], "features": features.split(","),
            "packages": [line.replace(str(ROOT), "$SOURCE") for line in packages],
            "native_allocator_selected": native_selected, "bitmap_allocator_selected": bitmap_selected}


def _allocator_perf_helpers():
    """The allocator harness's authenticated pinned-archive helpers."""

    import importlib.util

    path = ROOT / "compat/allocator/perf_x86_64.py"
    spec = importlib.util.spec_from_file_location("crabc_owned_sysroot_pinned_mimalloc", path)
    if spec is None or spec.loader is None:
        raise BuildError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


C_ALLOCATOR_OPTIMIZATION = {"release": "-O3", "debug": "-O0"}


def c_allocator_compile_command(c_flags: Sequence[str], source_root: Path, output: Path,
                                dependencies: Path, *, profile: str, architecture: str = "x86_64") -> list[str]:
    """The one clang command that builds the accepted C allocator object.

    The build profile's optimization and section splitting, then the product's
    target flags, then upstream's include directories and release defines.
    """

    return [
        str(C_ALLOCATOR_COMPILER), C_ALLOCATOR_OPTIMIZATION[profile], "-ffunction-sections", "-fdata-sections",
        "-fPIC", *(["-m64"] if architecture == "x86_64" else ["-mno-outline-atomics"]), *c_flags,
        f"-ffile-prefix-map={source_root}=/mimalloc",
        "-I", str(source_root / "include"), "-I", str(source_root / "src"),
        "-Wno-error=date-time", "-ftls-model=initial-exec",
        "-DMI_DEBUG=0", "-DMI_BUILD_RELEASE", "-DNDEBUG", "-Denviron=(*__crabc_allocator_environ())",
        ALLOCATOR_ARENA_COMMIT_DEFINE, ALLOCATOR_ARENA_RESERVE_DEFINE,
        "-MD", "-MF", str(dependencies),
        "-o", str(output), "-c", str(source_root / "src" / "static.c"),
    ]


def default_visibility_definitions(object_path: Path) -> list[str]:
    """Defined GLOBAL/WEAK symbols with DEFAULT visibility, the ones libc.so would export."""

    output = run(["/usr/bin/readelf", "-sW", str(object_path)]).decode("utf-8", errors="replace")
    names = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[4] in {"GLOBAL", "WEAK"} and fields[5] == "DEFAULT" and fields[6] != "UND":
            names.add(fields[7])
    return sorted(names)


def compile_c_allocator(work: Path, c_flags: Sequence[str], *, profile: str, architecture: str = "x86_64") -> tuple[Path, dict[str, object]]:
    """Compile unedited pinned upstream mimalloc `src/static.c` into one object.

    The archive comes only through the allocator harness's SHA-256-verified
    route and must be the `[mimalloc]` pin. The compiler's dependency trace
    must name only that source tree and project headers.
    """

    if profile not in C_ALLOCATOR_OPTIMIZATION:
        raise BuildError("unknown C allocator build profile")
    helpers = _allocator_perf_helpers()
    try:
        pin = helpers.load_pin()
        archive = helpers.fetch_archive(pin, offline=False)
    except helpers.HarnessError as error:
        raise BuildError(f"pinned mimalloc archive is not authenticated: {error}") from error
    if {"version": pin["version"], "tag": pin["tag"], "revision": pin["revision"],
            "archive_sha256": pin["sha256"]} != C_ALLOCATOR_PIN:
        raise BuildError("authenticated mimalloc archive is not the accepted C allocator pin")
    if work.exists() or work.is_symlink():
        raise BuildError("C allocator build path is already occupied")
    work.mkdir(mode=0o700)
    try:
        source = helpers.safe_extract(archive, work / "source", pin["archive_root"]).resolve()
    except helpers.HarnessError as error:
        raise BuildError(f"pinned mimalloc archive is unsafe: {error}") from error
    version = re.search(r"(?m)^#define MI_MALLOC_VERSION (\d+)", (source / "include/mimalloc.h").read_text())
    if version is None or int(version.group(1)) != C_ALLOCATOR_MI_MALLOC_VERSION:
        raise BuildError(f"the pinned mimalloc archive does not declare MI_MALLOC_VERSION {C_ALLOCATOR_MI_MALLOC_VERSION}")
    output = work / C_ALLOCATOR_MEMBER
    dependencies = work / "static.d"
    command = c_allocator_compile_command(c_flags, source, output, dependencies, profile=profile, architecture=architecture)
    run(command)
    if b"GCC: (" in output.read_bytes():
        raise BuildError("the C allocator object was built by GCC")
    headers: dict[str, str] = {}
    for item in shlex.split(dependencies.read_text(encoding="utf-8").replace("\\\n", " ").partition(":")[2]):
        path = Path(item).resolve(strict=True)
        if path.is_relative_to(source):
            name = f"{pin['archive_root']}/{path.relative_to(source).as_posix()}"
        elif path.is_relative_to((ROOT / "include").resolve()):
            name = path.relative_to(ROOT.resolve()).as_posix()
        elif not any(flag == "-nostdinc" for flag in c_flags):
            continue
        else:
            raise BuildError(f"C allocator compile read a header outside the project and pinned source: {item}")
        headers[name] = sha256_file(path)
    if f"{pin['archive_root']}/src/static.c" not in headers:
        raise BuildError("C allocator dependency trace lacks its pinned translation unit")
    normalize = lambda value: str(value).replace(str(work), "$CRABC_C_ALLOCATOR").replace(str(ROOT), "$CRABC_SOURCE")
    return output, {
        "implementation": "accepted C backend; native Rust promotion remains separate",
        "upstream": dict(C_ALLOCATOR_PIN),
        "mi_malloc_version": int(version.group(1)),
        "member": C_ALLOCATOR_MEMBER,
        "member_sha256": sha256_file(output),
        "compiler": executable_identity(Path(command[0]), "pinned-image allocator C compiler"),
        "compile_command": [normalize(item) for item in command],
        "source_and_header_sha256": dict(sorted(headers.items())),
    }


AARCH64_MIMALLOC_EXTRA_HIDDEN = ("_mi_cpu_movsb_max", "_mi_cpu_stosb_max")


def require_reviewed_hidden_list(object_path: Path, *, architecture: str = "x86_64") -> list[str]:
    """The reviewed shared-libc local list is exactly the object's default-visibility definitions."""

    reviewed = (ROOT / "libc/src/c_abi/x86_64/owned_mimalloc_hidden.list").read_text(encoding="utf-8").split()
    if architecture == "aarch64":
        reviewed.extend(AARCH64_MIMALLOC_EXTRA_HIDDEN)
    elif architecture != "x86_64":
        raise BuildError("unknown allocator architecture")
    defined = default_visibility_definitions(object_path)
    if defined != sorted(reviewed):
        raise BuildError("the C allocator's default-visibility definitions differ from the reviewed hidden list")
    return defined


def c_allocator_target_flags() -> list[str]:
    """The product target flags for the accepted C allocator object."""

    return ["-nostdinc", "-isystem", str(ROOT / "include"), "-fPIC", "-ftls-model=initial-exec",
            "-fstack-protector-strong", MIMALLOC_LIFECYCLE_C_FLAG, *MIMALLOC_INTERNAL_VM_C_FLAGS,
            *MIMALLOC_FORK_GATE_C_FLAGS,
            f"-ffile-prefix-map={ROOT}=/crabc"]


def build_debug_runtime_inputs(stage: Path, *, allocator_backend: str = DEFAULT_ALLOCATOR_BACKEND,
                               lifecycle_test_audit: bool = False, dynamic: bool = False,
                               hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY) -> dict[str, object]:
    from compat.x86_64 import native_static_source_runtime_closure as closure
    recorded_backend = parse_allocator_backend(allocator_backend)
    allocator_backend = backend_selection(allocator_backend, lifecycle_test_audit)
    accepted_c = allocator_backend == AllocatorBackend.ACCEPTED_C
    linkage = "dynamic" if dynamic else "static"
    feature = f"x86-owned-{linkage}-runtime" if accepted_c else f"x86-owned-{linkage}-native-shadow"
    if lifecycle_test_audit:
        feature += ",x86-owned-allocator-lifecycle-test-audit"
    tools = resolve_pinned_producer_tools()
    ar = producer_tool_path(tools, "llvm-ar")
    nm = producer_tool_path(tools, "llvm-nm")
    objdump = producer_tool_path(tools, "llvm-objdump")
    graph = stage / "source-runtime"
    arguments = closure.parser().parse_args(["build", "--work", str(graph.relative_to(ROOT / ".work/x86_64")),
                                             "--features", feature, "--relocation-model", "pic"])
    arguments.rustc_arguments = ["--cfg", "crabc_owned_static_sysroot", "--cfg", MIMALLOC_LIFECYCLE_RUST_CFG,
                                "-Zmerge-functions=disabled", "--remap-path-prefix", f"{ROOT}=/crabc"]
    previous = os.environ.get("CARGO_PROFILE_DEV_OPT_LEVEL")
    os.environ["CARGO_PROFILE_DEV_OPT_LEVEL"] = "0"
    try:
        raw = closure.build(arguments, c_allocator_flags=c_allocator_target_flags() if accepted_c else None)
    finally:
        if previous is None:
            os.environ.pop("CARGO_PROFILE_DEV_OPT_LEVEL", None)
        else:
            os.environ["CARGO_PROFILE_DEV_OPT_LEVEL"] = previous
    return collect_debug_runtime_inputs(stage, graph, raw, allocator_backend=recorded_backend,
                                        lifecycle_test_audit=lifecycle_test_audit, dynamic=dynamic,
                                        hardening_profile=hardening_profile)


def collect_debug_runtime_inputs(stage: Path, graph: Path, raw: Path, *, allocator_backend: str,
                                 lifecycle_test_audit: bool = False, dynamic: bool = False,
                                 hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY) -> dict[str, object]:
    """Assemble installed inputs from the producer's recorded source-built graph."""
    from compat.x86_64 import native_static_source_runtime_closure as closure
    recorded_backend = parse_allocator_backend(allocator_backend)
    allocator_backend = backend_selection(allocator_backend, lifecycle_test_audit)
    accepted_c = allocator_backend == AllocatorBackend.ACCEPTED_C
    tools = resolve_pinned_producer_tools()
    ar = producer_tool_path(tools, "llvm-ar")
    nm = producer_tool_path(tools, "llvm-nm")
    objdump = producer_tool_path(tools, "llvm-objdump")
    receipt = json.loads((graph / "receipt.json").read_text())
    expected_features = f"x86-owned-{'dynamic' if dynamic else 'static'}-{'runtime' if accepted_c else 'native-shadow'}"
    if lifecycle_test_audit:
        expected_features += ",x86-owned-allocator-lifecycle-test-audit"
    if (receipt["cargo_profile"] != "dev" or receipt["target"] != TARGET or receipt["toolchain"] != PINNED_TOOLCHAIN
            or receipt["features"] != closure.normalized_features(expected_features)):
        raise BuildError("debug runtime graph has a different profile, target or backend")
    recorded_archive = receipt["staticlib_closure"]["archive"]
    if recorded_archive["path"] != str(raw) or recorded_archive["sha256"] != sha256_file(raw):
        raise BuildError("debug runtime archive differs from its source-built graph")
    c_allocator = receipt["c_allocator"]
    if accepted_c != (c_allocator is not None) or (
            accepted_c and c_allocator["target_flags"] != c_allocator_target_flags()):
        raise BuildError("debug runtime graph does not carry the product C allocator")
    cargo_root = graph / "cargo-target"
    core = Path(receipt["source_runtime_artifacts"]["core"]["path"])
    compiler = Path(receipt["source_runtime_artifacts"]["compiler_builtins"]["path"])
    environment = deterministic_environment()
    runtime_arguments = ["--profile", "debug", "--runtime-core", str(core.with_suffix(".rmeta")),
                         "--runtime-compiler-builtins", str(compiler.with_suffix(".rmeta"))]
    crt = stage / "crt"
    run([sys.executable, str(ROOT / "crt/build_x86_64.py"), "--out-dir", str(crt), "--llvm-objdump", objdump,
         "--hardening-profile", hardening_profile.value, *runtime_arguments,
         *(["--owned-dynamic-sysroot"] if dynamic else [])], environment=environment)
    builtins = stage / "builtins/libcrabc-builtins.a"
    builtins.parent.mkdir()
    builtins_provenance = builtins.parent / "provenance.json"
    run([sys.executable, str(ROOT / "builtins/build_x86_64.py"), "--output", str(builtins),
         "--provenance", str(builtins_provenance), *runtime_arguments, "--runtime-libc", str(raw)], environment=environment)
    members = tuple(run([ar, "t", str(raw)]).decode().splitlines())
    emitted = closure.emitted_artifacts(closure.cargo_records(graph / "cargo.stdout.jsonl"), cargo_root)
    permitted = set()
    compiler_members = set(run([ar, "t", str(compiler)]).decode().splitlines())
    for artifact in emitted:
        if artifact.suffix == ".rlib":
            permitted.update(run([ar, "t", str(artifact)]).decode().splitlines())
    if c_allocator is not None:
        if hashlib.sha256(run([ar, "p", str(raw), C_ALLOCATOR_MEMBER])).hexdigest() != c_allocator["member_sha256"]:
            raise BuildError("debug libc C allocator member differs from its compiled object")
        permitted.add(C_ALLOCATOR_MEMBER)
    selected = tuple(name for name in members if name not in compiler_members)
    if any(not LIBC_MEMBER.fullmatch(name) and name not in permitted for name in selected):
        raise BuildError("debug libc contains a member outside its audited source-built Cargo graph")
    objects = stage / "debug-objects"
    objects.mkdir()
    run([ar, "x", str(raw), *selected], cwd=objects)
    objcopy = str(Path(nm).with_name("llvm-objcopy"))
    private_runtime = []
    undefined = {line.split()[-1] for line in run([nm, "--undefined-only", str(raw)]).decode().splitlines()
                 if len(line.split()) >= 2 and not line.endswith(":")}
    for name in selected:
        path = objects / name
        original_sha256 = sha256_file(path)
        bindings = global_definitions(nm, path)
        panic = [symbol for symbol in bindings if symbol.endswith("17rust_begin_unwind") and "___rustc" in symbol]
        allocation = [symbol for symbol in bindings if "___rustc" in symbol and
                      symbol.endswith(("12___rust_alloc", "14___rust_dealloc", "14___rust_realloc", "19___rust_alloc_zeroed"))]
        if set(panic) & undefined:
            raise BuildError("debug runtime panic owner has unresolved callers outside its object")
        if panic or allocation:
            run([objcopy, *(f"--localize-symbol={symbol}" for symbol in panic),
                 *(f"--weaken-symbol={symbol}" for symbol in allocation), str(path)])
            after = global_definitions(nm, path)
            if any(symbol in after for symbol in panic) or any(after.get(symbol) not in {"W", "V"} for symbol in allocation):
                raise BuildError("debug private Rust runtime ownership rebinding failed")
            if any(after.get(symbol) != binding for symbol, binding in bindings.items() if symbol not in panic + allocation):
                raise BuildError("debug runtime changed an unrelated global binding")
            private_runtime.append({"member": name, "private_panic": panic, "weak_allocator_shims": allocation,
                                    "original_sha256": original_sha256, "packaged_sha256": sha256_file(path)})
    libc = stage / "runtime/libc.a"
    libc.parent.mkdir()
    run([ar, "rcsD", str(libc), *(str(objects / name) for name in selected)])
    required_symbols = REQUIRED_LIBC_SYMBOLS
    if dynamic:
        required_symbols = required_symbols - {"__crabc_x86_static_tls_bootstrap", "__stdio_exit"}
    missing = required_symbols - archive_defined_symbols(nm, libc)
    if missing:
        raise BuildError(f"debug libc lacks selected runtime symbols: {sorted(missing)}")
    provenance = {"archive": {"name": libc.name, "sha256": sha256_file(libc)}, "build_profile": "debug",
                  "source_runtime": receipt, "allocator_backend": recorded_backend.value,
                  "allocator_lifecycle_test_audit": lifecycle_test_audit,
                  "accepted_allocator": c_allocator,
                  "selected_members": [{"name": name, "sha256": sha256_file(objects / name)} for name in selected],
                  "excluded_members": [name for name in members if name in compiler_members]}
    provenance["rust_private_runtime_bindings"] = private_runtime
    return {"build_profile": "debug", "allocator_backend": recorded_backend.value, "hardening_profile": hardening_profile,
            "cargo_command": receipt["cargo_command"],
            "crt_root": crt, "builtins": builtins, "builtins_provenance": builtins_provenance,
            "libc": libc, "libc_provenance": provenance, "producer_tools": tools,
            "source_core": core, "source_compiler_builtins": compiler, "source_objects": objects, "source_libc": raw}


def build_runtime_inputs(stage: Path, *, allocator_backend: str = DEFAULT_ALLOCATOR_BACKEND,
                         lifecycle_test_audit: bool = False, profile: str = "release",
                         hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY) -> dict[str, object]:
    allocator_backend = parse_allocator_backend(allocator_backend)
    if profile == "debug":
        if allocator_backend == AllocatorBackend.BITMAP:
            raise BuildError("bitmap allocator supports release builds only")
        return build_debug_runtime_inputs(stage, allocator_backend=allocator_backend, lifecycle_test_audit=lifecycle_test_audit,
                                          hardening_profile=hardening_profile)
    if profile != "release":
        raise BuildError("unknown owned runtime build profile")
    recorded_backend = allocator_backend
    allocator_backend = backend_selection(allocator_backend, lifecycle_test_audit)
    producer_tools = resolve_pinned_producer_tools()
    rustup_record = producer_tools["rustup"]
    if not isinstance(rustup_record, dict):
        raise BuildError("pinned producer record lacks rustup")
    rustup = rustup_record.get("path")
    if not isinstance(rustup, str) or not rustup:
        raise BuildError("pinned producer record has no rustup path")
    llvm_ar = producer_tool_path(producer_tools, "llvm-ar")
    llvm_nm = producer_tool_path(producer_tools, "llvm-nm")
    llvm_objdump = producer_tool_path(producer_tools, "llvm-objdump")
    rustc_record = producer_tools["rustc"]
    if not isinstance(rustc_record, dict) or not isinstance(rustc_record.get("sysroot"), str):
        raise BuildError("pinned producer record lacks Rust sysroot")
    rust_sysroot = Path(rustc_record["sysroot"])
    runtime_libdir = rust_sysroot / "lib" / "rustlib" / TARGET / "lib"
    objcopy = executable_identity(rust_sysroot / "lib" / "rustlib" / TARGET / "bin" / "llvm-objcopy",
                                  "pinned Rust target llvm-objcopy", within=rust_sysroot)
    python = sys.executable
    cargo_root = stage / "cargo"
    if allocator_backend not in STATIC_ALLOCATOR_BACKENDS:
        raise BuildError("unknown owned allocator backend")
    accepted_c = allocator_backend == AllocatorBackend.ACCEPTED_C
    c_flags = c_allocator_target_flags()
    environment = deterministic_environment()
    environment["CARGO_BUILD_JOBS"] = PRODUCER_CARGO_JOBS
    selected_feature = static_allocator_feature(recorded_backend, lifecycle_test_audit)
    # The explicit scalar lifecycle audit mirrors the dynamic producer's
    # development flag. It selects no allocator and exposes no pointer.
    if lifecycle_test_audit:
        selected_feature += ",x86-owned-allocator-lifecycle-test-audit"
    dependency_graph = allocator_dependency_graph([rustup, "run", PINNED_TOOLCHAIN, "cargo"],
                                                 selected_feature, allocator_backend, environment)
    cargo_command = [
        rustup,
        "run",
        PINNED_TOOLCHAIN,
        "cargo",
        "rustc",
        "--locked",
        "-p",
        "crabc-libc",
        "--lib",
        "--release",
        "--no-default-features",
        "--features",
        selected_feature,
        "--target",
        TARGET,
        "--target-dir",
        str(cargo_root),
        *STATIC_ARCHIVE_PROFILE,
        *TARGET_TLS_CONFIG,
        "--",
        "--cfg",
        "crabc_owned_static_sysroot",
        *([] if allocator_backend == AllocatorBackend.BITMAP else ["--cfg", MIMALLOC_LIFECYCLE_RUST_CFG]),
        "-C",
        "relocation-model=pic",
        "-C",
        "code-model=small",
        "-C",
        "panic=abort",
        "-Ztls-model=initial-exec",
        # C requires distinct functions to have distinct addresses; rustc's
        # identical-function merging would alias exports musl keeps apart.
        "-Zmerge-functions=disabled",
        "--remap-path-prefix",
        f"{ROOT}=/crabc",
    ]
    run(cargo_command, environment=environment)
    raw_libc = cargo_root / TARGET / "release" / "libc.a"
    if not raw_libc.is_file():
        raise BuildError("Cargo did not produce the x86 crabc-libc static archive")
    allocator_object, allocator_record = (compile_c_allocator(stage / "c-allocator", c_flags, profile="release")
                                          if accepted_c else (None, None))
    if allocator_object is not None:
        require_reviewed_hidden_list(allocator_object)
    allocator_lifecycle = (owned_mimalloc_lifecycle_profile(
        c_flags, cargo_command, allocator_object, raw_libc, llvm_nm=llvm_nm, llvm_objdump=llvm_objdump,
    ) if allocator_object is not None else {"initialization": "owned-static-startup-before-constructors",
                          "process_done": "same-image-fini-array-before-stdio-flush",
                          "post_done_backing": "source-default-release-retained"})

    crt_root = stage / "crt"
    run(
        [
            python,
            str(ROOT / "crt" / "build_x86_64.py"),
            "--out-dir",
            str(crt_root),
            "--llvm-objdump",
            llvm_objdump,
            "--hardening-profile",
            hardening_profile.value,
        ]
    )
    builtins_root = stage / "builtins"
    builtins_root.mkdir()
    builtins = builtins_root / "libcrabc-builtins.a"
    builtins_provenance = builtins_root / "provenance.json"
    run(
        [
            python,
            str(ROOT / "builtins" / "build_x86_64.py"),
            "--output",
            str(builtins),
            "--provenance",
            str(builtins_provenance),
            "--verify-reproducible",
        ]
    )
    libc = stage / "runtime" / "libc.a"
    libc_provenance = rebuild_libc_archive(
        raw_libc,
        libc,
        llvm_ar=llvm_ar,
        llvm_nm=llvm_nm,
        allocator_object=allocator_object,
        llvm_objcopy=str(objcopy["path"]),
        stock_runtime_libdir=runtime_libdir,
    )
    libc_provenance["rust_runtime_duplicate_binding_tool"] = objcopy
    if allocator_record is None:
        symbols = archive_defined_symbols(llvm_nm, libc)
        if any(name.startswith(("mi_", "_mi_")) for name in symbols):
            raise BuildError("native static archive defines C mimalloc symbols")
        if allocator_backend == AllocatorBackend.BITMAP:
            validate_bitmap_archive(llvm_nm, libc)
            libc_provenance["allocator_backend"] = {
                "implementation": "Crabc Rust bitmap allocator",
                "upstream_sha256": sha256_file(ROOT / "crabc-allocator/PROVENANCE.md"),
                "target_flags": [],
            }
            allocator_lifecycle = {"initialization": "owned-static-startup-before-constructors",
                                   "thread_exit": "after-thread-destructors"}
        else:
            libc_provenance["allocator_backend"] = {
                "implementation": ("native Rust; production-shaped selection" if recorded_backend == NATIVE_ALLOCATOR_BACKEND
                                   else "native Rust shadow; promotion remains separate"),
                "upstream_sha256": sha256_file(ROOT / "crabc-mimalloc/UPSTREAM.md"),
                "target_flags": [],
            }
    else:
        libc_provenance["allocator_backend"] = {
            **allocator_record,
            "target_flags": [flag.replace(str(ROOT), "$CRABC_SOURCE") for flag in c_flags],
        }
        if recorded_backend == EVIDENCE_ALLOCATOR_BACKEND:
            libc_provenance["allocator_backend"]["pinned_c_evidence"] = allocator_record
    libc_provenance["dependency_graph"] = dependency_graph
    libc_provenance["allocator_lifecycle_test_audit"] = lifecycle_test_audit
    libc_provenance["allocator_backend"]["lifecycle_profile"] = allocator_lifecycle
    return {
        "cargo_command": [
            "$CRABC_PINNED_CARGO_HOME/bin/rustup",
            "run",
            PINNED_TOOLCHAIN,
            "cargo",
            "rustc",
            "--locked",
            "-p",
            "crabc-libc",
            "--lib",
            "--release",
            "--no-default-features",
            "--features",
            selected_feature,
            "--target",
            TARGET,
            "--target-dir",
            "$CRABC_X86_BUILD/cargo",
            *STATIC_ARCHIVE_PROFILE,
            *TARGET_TLS_CONFIG,
            "--",
            "--cfg",
            "crabc_owned_static_sysroot",
            *([] if allocator_backend == AllocatorBackend.BITMAP else ["--cfg", MIMALLOC_LIFECYCLE_RUST_CFG]),
            "-C",
            "relocation-model=pic",
            "-C",
            "code-model=small",
            "-C",
            "panic=abort",
            "-Ztls-model=initial-exec",
            "-Zmerge-functions=disabled",
            "--remap-path-prefix",
            "$CRABC_SOURCE=/crabc",
        ],
        "allocator_backend": recorded_backend.value,
        "hardening_profile": hardening_profile,
        "allocator_lifecycle_test_audit": lifecycle_test_audit,
        "crt_root": crt_root,
        "builtins": builtins,
        "builtins_provenance": builtins_provenance,
        "libc": libc,
        "libc_provenance": libc_provenance,
        "producer_tools": producer_tools,
    }


def build_commands_record(
    cargo_command: list[str], producer_tools: dict[str, object], *, profile: str = "release",
    hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY,
    source_core: Path | None = None, source_compiler_builtins: Path | None = None,
    source_libc: Path | None = None,
) -> dict[str, object]:
    """Make the installed build record carry the exact producer identity."""

    record = {
        "schema": 1,
        "target": TARGET,
        "producer_tools": producer_tools,
        "commands": {
            "libc": cargo_command,
            "crt": [
                "python3",
                "crt/build_x86_64.py",
                "--out-dir",
                "$CRABC_X86_BUILD/crt",
                "--hardening-profile",
                hardening_profile.value,
            ],
            "builtins": [
                "python3",
                "builtins/build_x86_64.py",
                "--output",
                "$CRABC_X86_BUILD/builtins/libcrabc-builtins.a",
                "--verify-reproducible",
            ],
        },
    }
    record["build_profile"] = profile
    if profile == "debug":
        if source_core is None or source_compiler_builtins is None or source_libc is None:
            raise BuildError("debug build record lacks its source-runtime metadata")
        arguments = ["--profile", "debug", "--runtime-core", str(source_core.with_suffix(".rmeta")),
                     "--runtime-compiler-builtins", str(source_compiler_builtins.with_suffix(".rmeta"))]
        record["commands"]["crt"].extend(arguments)
        record["commands"]["builtins"].remove("--verify-reproducible")
        record["commands"]["builtins"].extend(arguments)
        record["commands"]["builtins"].extend(["--runtime-libc", str(source_libc)])
    return record


def validate_crt_profile(crt_root: Path, profile: NativeRuntimeProfile) -> None:
    try:
        receipt = json.loads((crt_root / "objects.json").read_text(encoding="utf-8"))
        if (not isinstance(profile, NativeRuntimeProfile)
                or receipt["hardening_profile"] != profile.value
                or receipt["objects"]["rcrt1.o"]["sha256"] != sha256_file(crt_root / "rcrt1.o")):
            raise BuildError("CRT profile or static PIE object does not match product")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise BuildError("invalid CRT profile receipt") from error


def assemble(output: Path, inputs: dict[str, object], source_sha256: str) -> dict[str, object]:
    crt_root = inputs["crt_root"]
    assert isinstance(crt_root, Path)
    validate_crt_profile(crt_root, inputs["hardening_profile"])
    remove_owned_output(output)
    output.mkdir(parents=True)
    output.chmod(0o755)
    include_manifest = install_header_tree(output / "usr" / "include")
    install_static_driver(output / STATIC_DRIVER_PATH)
    library_root = output / "usr" / "lib"
    library_root.mkdir(parents=True)
    library_root.chmod(0o755)
    for name in CRT_OBJECTS:
        copy_artifact(crt_root / name, library_root / name)
    libc = inputs["libc"]
    builtins = inputs["builtins"]
    assert isinstance(libc, Path) and isinstance(builtins, Path)
    copy_artifact(libc, library_root / "libc.a")
    copy_artifact(builtins, library_root / "libcrabc-builtins.a")

    metadata_root = output / "share" / "crabc"
    copy_artifact(crt_root / "objects.json", metadata_root / "crt.provenance.json")
    copy_artifact(crt_root / "commands.json", metadata_root / "crt.commands.json")
    builtins_provenance = inputs["builtins_provenance"]
    assert isinstance(builtins_provenance, Path)
    copy_artifact(
        builtins_provenance,
        metadata_root / "libcrabc-builtins.provenance.json",
    )
    libc_provenance = inputs["libc_provenance"]
    assert isinstance(libc_provenance, dict)
    write_json(metadata_root / "libc-static.provenance.json", libc_provenance)
    write_json(
        metadata_root / "headers.provenance.json",
        include_manifest,
    )
    cargo_command = inputs["cargo_command"]
    producer_tools = inputs["producer_tools"]
    assert isinstance(cargo_command, list) and isinstance(producer_tools, dict)
    write_json(
        metadata_root / "build.commands.json",
        build_commands_record(cargo_command, producer_tools, profile=inputs.get("build_profile", "release"),
                              hardening_profile=inputs["hardening_profile"],
                              source_core=inputs.get("source_core"), source_compiler_builtins=inputs.get("source_compiler_builtins"),
                              source_libc=inputs.get("source_libc")),
    )

    manifest_path = metadata_root / "manifest.json"
    payload_hashes = regular_file_hashes(
        output,
        exclude=frozenset({manifest_path.relative_to(output).as_posix()}),
    )
    manifest = installed_manifest(payload_hashes, producer_tools,
                                  allocator_backend=inputs.get("allocator_backend", DEFAULT_ALLOCATOR_BACKEND),
                                  hardening_profile=inputs["hardening_profile"],
                                  source_sha256=source_sha256,
                                  lifecycle_test_audit=inputs["libc_provenance"].get("allocator_lifecycle_test_audit", False))
    manifest["build_profile"] = inputs.get("build_profile", "release")
    write_json(manifest_path, manifest)
    installed_hashes = regular_file_hashes(output)
    expected = set(payload_hashes) | {manifest_path.relative_to(output).as_posix()}
    if set(installed_hashes) != expected:
        raise BuildError("installed tree changed while writing its manifest")
    return manifest


def build(output: Path, *, allocator_backend: str = DEFAULT_ALLOCATOR_BACKEND,
          lifecycle_test_audit: bool = False, profile: str = "release",
          hardening_profile: NativeRuntimeProfile = NativeRuntimeProfile.COMPATIBILITY) -> dict[str, object]:
    allocator_backend = parse_allocator_backend(allocator_backend)
    assert_native_target()
    source_before_build = source_seal.product_source_digest(ROOT)
    output = validate_output_path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    if profile == "debug":
        stage = output.parent / (output.name + ".build")
        stage.mkdir(mode=0o700)
        stage_context = contextlib.nullcontext(str(stage))
    else:
        stage_context = tempfile.TemporaryDirectory(prefix="crabc-x86-owned-sysroot.", dir=output.parent)
    with stage_context as temporary:
        temporary_root = Path(temporary)
        inputs = build_runtime_inputs(temporary_root, allocator_backend=allocator_backend,
                                      lifecycle_test_audit=lifecycle_test_audit, profile=profile,
                                      hardening_profile=hardening_profile)
        staged_output = temporary_root / "installed"
        manifest = assemble(staged_output, inputs, source_before_build)
        if source_seal.product_source_digest(ROOT) != source_before_build:
            raise BuildError("owned static source changed during build")
        try:
            public_surface.check_product(staged_output, nm=producer_tool_path(inputs["producer_tools"], "llvm-nm"))
        except public_surface.PublicSurfaceError as error:
            raise BuildError(f"owned static product breaks its public surface: {error}") from error
        remove_owned_output(output)
        staged_output.replace(output)
        return manifest


def build_aarch64(output: Path, *, allocator_backend: str, lifecycle_test_audit: bool,
                  profile: str, hardening_profile: NativeRuntimeProfile) -> dict[str, object]:
    allocator_backend = parse_allocator_backend(allocator_backend)
    if platform.system() != "Linux" or platform.machine() not in {"aarch64", "arm64"}:
        raise BuildError("aarch64 static sysroot requires native Linux/aarch64")
    if allocator_backend not in (DEFAULT_ALLOCATOR_BACKEND, AllocatorBackend.BITMAP) or lifecycle_test_audit or profile != "release":
        raise BuildError("aarch64 supports accepted C or bitmap release builds without lifecycle audit")
    output = validate_output_path(output)
    arch = native_arch("aarch64")
    work = ROOT / ".work" / arch["work_name"]
    if not output.is_relative_to(work):
        raise BuildError("aarch64 output must be under .work/aarch64")
    output.parent.mkdir(parents=True, exist_ok=True)
    target = arch["target_triple"]
    source_before_build = source_seal.product_source_digest(ROOT)
    rustup = str(pinned_rustup())
    rust_sysroot = pinned_rustc_sysroot(Path(rustup))
    tools = rust_sysroot / "lib/rustlib" / target / "bin"
    environment = deterministic_environment()
    environment.update({"CARGO_HOME": str(work / "cargo"), "TMPDIR": str(work / "tmp"),
                        arch["linker_variable"]: arch["linker"]})
    with tempfile.TemporaryDirectory(prefix="owned-static-build-", dir=work) as temporary:
        stage = Path(temporary)
        cargo_dir = stage / "cargo"
        selected_feature = static_allocator_feature(allocator_backend, lifecycle_test_audit)
        cargo = [rustup, "run", PINNED_TOOLCHAIN, "cargo", "rustc", "--locked", "-p", "crabc-libc", "--lib", "--release", "--no-default-features", "--features", selected_feature, "--target", target, "--target-dir", str(cargo_dir), *STATIC_ARCHIVE_PROFILE,
                 "--config", f'target.{target}.rustflags=["-Ztls-model=initial-exec", "-Ctarget-feature=-outline-atomics"]', "--", "--cfg", "crabc_owned_static_sysroot", *([] if allocator_backend == AllocatorBackend.BITMAP else ["--cfg", MIMALLOC_LIFECYCLE_RUST_CFG]), "-C", "relocation-model=pic", "-C", "panic=abort", "-Ztls-model=initial-exec", "-Zmerge-functions=disabled"]
        run(cargo, environment=environment)
        crt = stage / "crt"
        run([sys.executable, str(ROOT / "crt/build_x86_64.py"), "--architecture", "aarch64", "--hardening-profile", hardening_profile.value, "--out-dir", str(crt)], environment=environment)
        builtins = stage / "builtins/libcrabc-builtins.a"
        builtins.parent.mkdir()
        run([sys.executable, str(ROOT / "builtins/build.py"), "--output", str(builtins), "--llvm-ar", str(tools / "llvm-ar"), "--llvm-nm", str(tools / "llvm-nm"), "--llvm-readelf", "/usr/bin/readelf", "--ld-lld", "/usr/bin/mold", "--verify-reproducible"], environment=environment)
        allocator, allocator_record = (compile_c_allocator(stage / "c-allocator", c_allocator_target_flags(), profile="release", architecture="aarch64")
                                       if allocator_backend == AllocatorBackend.ACCEPTED_C else (None, None))
        if allocator is not None:
            require_reviewed_hidden_list(allocator, architecture="aarch64")
        validate_crt_profile(crt, hardening_profile)
        raw = cargo_dir / target / "release/libc.a"
        ar = str(tools / "llvm-ar")
        lifecycle = (owned_mimalloc_lifecycle_profile(c_allocator_target_flags(), cargo, allocator, raw,
                     llvm_nm=str(tools / "llvm-nm"), llvm_objdump=str(tools / "llvm-objdump"))
                     if allocator is not None else {"initialization": "owned-static-startup-before-constructors",
                                                    "thread_exit": "after-thread-destructors"})
        installed = stage / "installed"
        library = installed / "usr/lib"
        library.mkdir(parents=True)
        objcopy = executable_identity(tools / "llvm-objcopy", "pinned Rust target llvm-objcopy", within=rust_sysroot)
        libc_provenance = rebuild_libc_archive(
            raw, library / "libc.a", llvm_ar=ar, llvm_nm=str(tools / "llvm-nm"),
            allocator_object=allocator, llvm_objcopy=str(objcopy["path"]),
            stock_runtime_libdir=rust_sysroot / "lib/rustlib" / target / "lib", architecture="aarch64")
        libc_provenance["rust_runtime_duplicate_binding_tool"] = objcopy
        if allocator_record is None:
            validate_bitmap_archive(str(tools / "llvm-nm"), library / "libc.a")
            libc_provenance["allocator_backend"] = {"implementation": "Crabc Rust bitmap allocator",
                "upstream_sha256": sha256_file(ROOT / "crabc-allocator/PROVENANCE.md"), "target_flags": [],
                "lifecycle_profile": lifecycle}
        else:
            libc_provenance["allocator_backend"] = {**allocator_record,
                "target_flags": [flag.replace(str(ROOT), "$CRABC_SOURCE") for flag in c_allocator_target_flags()],
                "lifecycle_profile": lifecycle}
        libc_provenance["allocator_lifecycle_test_audit"] = lifecycle_test_audit
        libc_provenance["dependency_graph"] = allocator_dependency_graph(
            cargo[:4], selected_feature, allocator_backend, environment, target=target)
        for name in ("crt1.o", "rcrt1.o", "Scrt1.o", "crti.o", "crtn.o"):
            copy_artifact(crt / name, library / name)
        copy_artifact(builtins, library / builtins.name)
        header_provenance = install_header_tree(installed / "usr/include")
        write_json(installed / "share/crabc/headers.provenance.json", header_provenance)
        install_static_driver(installed / "bin/crabc-cc")
        copy_artifact(crt / "objects.json", installed / "share/crabc/crt.provenance.json")
        copy_artifact(crt / "commands.json", installed / "share/crabc/crt.commands.json")
        metadata = installed / "share/crabc"
        copy_artifact(builtins.with_suffix(".a.provenance.json"), metadata / "libcrabc-builtins.provenance.json")
        write_json(metadata / "libc-static.provenance.json", libc_provenance)
        producer_tools = resolve_pinned_producer_tools("aarch64")
        normalized_cargo = [arg.replace(str(stage), "$CRABC_AARCH64_BUILD").replace(str(ROOT), "$CRABC_SOURCE") for arg in cargo]
        commands = build_commands_record(normalized_cargo, producer_tools, hardening_profile=hardening_profile)
        commands["target"] = target
        commands["commands"]["crt"] = ["python3", "crt/build_x86_64.py", "--architecture", "aarch64",
                                        "--hardening-profile", hardening_profile.value, "--out-dir", "$CRABC_AARCH64_BUILD/crt"]
        commands["commands"]["builtins"] = ["python3", "builtins/build.py", "--output", "$CRABC_AARCH64_BUILD/builtins/libcrabc-builtins.a",
            "--llvm-ar", str(tools / "llvm-ar"), "--llvm-nm", str(tools / "llvm-nm"),
            "--llvm-readelf", "/usr/bin/readelf", "--ld-lld", "/usr/bin/mold", "--verify-reproducible"]
        write_json(metadata / "build.commands.json", commands)
        manifest_path = metadata / "manifest.json"
        files = regular_file_hashes(installed)
        if source_seal.product_source_digest(ROOT) != source_before_build:
            raise BuildError("aarch64 static product source changed during build")
        manifest = installed_manifest(files, producer_tools, allocator_backend=allocator_backend,
                                      source_sha256=source_before_build, lifecycle_test_audit=lifecycle_test_audit,
                                      hardening_profile=hardening_profile)
        manifest["format"] = "crabc-aarch64-owned-static-sysroot-v1"
        manifest["target"] = target
        manifest["build_profile"] = profile
        manifest["package"]["format"] = "crabc-aarch64-owned-static-sysroot-package/v1"
        manifest["package"]["archive_root"] = "crabc-aarch64-owned-static-sysroot"
        manifest["sealed_static_driver"]["not_proven_by_this_seed"][-1] = "aarch64 promotion or public support"
        manifest["sealed_static_driver"]["format"] = "crabc-aarch64-sealed-static-driver-v1"
        write_json(manifest_path, manifest)
        from compat.x86_64 import crabc_cc_static as static_driver
        try:
            expected = static_driver.static_product_payload_files(manifest, architecture="aarch64")
            observed, links, other = static_driver.installed_tree(installed)
            observed.pop("share/crabc/manifest.json", None)
            if observed != expected or links or other:
                raise static_driver.DriverError("installed static product roster differs")
            static_driver.validate_crt_provenance(installed, "share/crabc/crt.provenance.json", hardening_profile)
        except static_driver.DriverError as error:
            raise BuildError(str(error)) from error
        remove_owned_output(output, format_name=manifest["format"], target=target)
        installed.replace(output)
        return manifest


def parse_args(arguments: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--allocator-backend", choices=[backend.value for backend in STATIC_ALLOCATOR_BACKENDS], default=DEFAULT_ALLOCATOR_BACKEND)
    parser.add_argument("--allocator-lifecycle-test-audit", action="store_true")
    parser.add_argument("--profile", choices=("release", "debug"), default="release")
    parser.add_argument("--hardening-profile", type=NativeRuntimeProfile, choices=tuple(NativeRuntimeProfile),
                        default=NativeRuntimeProfile.COMPATIBILITY)
    parsed = parser.parse_args(arguments)
    parsed.allocator_backend = AllocatorBackend(parsed.allocator_backend)
    return parsed


def main(arguments: Sequence[str] | None = None) -> int:
    try:
        parsed = parse_args(arguments)
        if parsed.architecture == "aarch64":
            manifest = build_aarch64(parsed.output, allocator_backend=parsed.allocator_backend, lifecycle_test_audit=parsed.allocator_lifecycle_test_audit, profile=parsed.profile, hardening_profile=parsed.hardening_profile)
        else:
            manifest = build(parsed.output, allocator_backend=parsed.allocator_backend,
                         lifecycle_test_audit=parsed.allocator_lifecycle_test_audit, profile=parsed.profile,
                         hardening_profile=parsed.hardening_profile)
    except BuildError as error:
        print(f"x86 owned static sysroot failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
