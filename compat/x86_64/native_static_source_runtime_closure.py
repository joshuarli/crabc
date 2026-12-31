#!/usr/bin/env python3
"""Produce and audit the private source-built runtime for native C fixtures.

The stock prebuilt target `core` unwinds and references `rust_eh_personality`,
which the C runtime deliberately leaves to Rust std. Every private runner that
links `crabc-libc` into a freestanding C program therefore builds it here, with
source-built `core`/`alloc`/`compiler_builtins` in immediate-abort mode;
`source_runtime_libc.sh` is the shell entry point. It is not an installed
sysroot builder: the output never leaves the runner's private `.work`
directory and each C link remains the closure authority.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Sequence
from typing import Any, NamedTuple


ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.rust_toolchain import pinned_toolchain
from scripts import native_build_tools
from compat.x86_64.native_arch import native_arch
ARCH = native_arch()
TARGET = ARCH["target_triple"]
TOOLCHAIN = pinned_toolchain(ROOT)
PINNED_CARGO_BIN = pathlib.Path("/opt/cargo/bin")
PINNED_RUSTUP_FRONTEND = PINNED_CARGO_BIN / "rustup"
# Alpine packages the installed rustup executable under this bootstrap name.
# The command must retain the `/opt/cargo/bin/rustup` argv[0], however: that
# selects manager mode while invoking the resolved bootstrap name re-enters
# installer mode and rejects `rustup run`.
PINNED_RUSTUP_TARGET = pathlib.Path("/usr/bin/rustup-init")
PINNED_RUSTUP_HOME = pathlib.Path("/opt/rustup")
FIXED_HOST_PATH = "/usr/bin:/bin"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CARGO_CACHE_TAG = (
    b"Signature: 8a477f597d28d172789f06886806bc55\n"
    b"# This file is a cache directory tag created by cargo.\n"
    b"# For information about cache directory tags see https://bford.info/cachedir/\n"
)
SQLITE_HEADER = b"SQLite format 3\x00"
RUNTIME_SOURCES = {
    "core": pathlib.PurePosixPath("core/src/lib.rs"),
    "alloc": pathlib.PurePosixPath("alloc/src/lib.rs"),
    "compiler_builtins": pathlib.PurePosixPath("compiler-builtins/compiler-builtins/src/lib.rs"),
}
RELOCATION_MODELS = ("static", "pic")
# Target-wide options every crate in the graph must share. Libc-only rustc
# arguments may not restate or override them.
RUNTIME_OWNED_CODEGEN_OPTIONS = frozenset({
    "panic", "force-unwind-tables", "relocation-model", "code-model", "tls-model",
})


def runtime_flags(relocation_model: str) -> tuple[str, ...]:
    """Return the encoded Rust flags shared by the source runtime and libc."""

    if relocation_model not in RELOCATION_MODELS:
        fail(f"unsupported relocation model for the source runtime: {relocation_model!r}")
    return (
        "-Ztls-model=initial-exec",
        "-Zunstable-options",
        "-Cpanic=immediate-abort",
        "-Cforce-unwind-tables=no",
        f"-Crelocation-model={relocation_model}",
        "-Ccode-model=small",
    )


RUNTIME_FLAGS = runtime_flags("static")
FEATURE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")
FORBIDDEN_RUNTIME_NAMES = re.compile(r"(?:^|[-_])(std|panic_abort|panic_unwind|unwind|libunwind)(?:[-_.]|$)")
FORBIDDEN_FINAL_SYMBOL = re.compile(r"(?:rust_eh_personality|_Unwind_|panic_(?:abort|unwind))")
# `cargo -vv` prints its process display as an indented `Running `...`` record.
# That display is not a shell-escaped transport: a package description can retain
# literal backticks and newlines inside a shell-quoted environment assignment.
# The outer closing backtick is therefore the one at the end of a physical line
# immediately followed by Cargo's next uncoloured progress/diagnostic record.
# Accept only that current renderer shape, then let shlex parse the command itself.
CARGO_RUNNING = re.compile(r"(?m)^ {5}Running `")
CARGO_NEXT_RECORD = re.compile(r"(?: {5}Running `| {3}Compiling |warning: | {4}Finished |error(?:\[|:)|\[kache\] )")
# These are the only source-runtime --extern spellings retained by the
# authenticated Cargo stream. The matrix is deliberately per audited rustc
# edge: accepting a modifier grammar without binding the modifier to its
# logical crate would permit an unrecorded compiler-selection change.
EXTERN_MODIFIER_MATRIX: dict[str, dict[str, tuple[str, ...]]] = {
    "core": {},
    "compiler_builtins": {"core": ()},
    "alloc": {"compiler_builtins": ("priv",), "core": ()},
    "crabc-mimalloc": {
        "alloc": ("noprelude", "nounused"),
        "chacha20": (),
        "compiler_builtins": ("noprelude", "nounused"),
        "core": ("noprelude", "nounused"),
        "crabc_core": (),
        "rand_xoshiro": (),
        "zeroize": (),
    },
    "crabc-libc": {
        "alloc": ("noprelude", "nounused"),
        "compiler_builtins": ("noprelude", "nounused"),
        "core": ("noprelude", "nounused"),
        "crabc_core": (),
        "crabc_mimalloc": (),
        "rand_pcg": (),
        "sha_crypt": (),
    },
}
SELECTED_STATIC_LIBC_EXTERNS = {
    "alloc": ("noprelude", "nounused"),
    "compiler_builtins": ("noprelude", "nounused"),
    "core": ("noprelude", "nounused"),
}
SOURCE_RUNTIME_PROFILES: dict[str, dict[str, object]] = {
    "": {
        "name": "selected-static-c-abi",
        "builds_crabc_mimalloc": False,
        "staticlib_runtime_names": ("core", "compiler_builtins"),
        "libc_externs": SELECTED_STATIC_LIBC_EXTERNS,
    },
    "x86-owned-static-native-shadow,native-mimalloc-shadow-test-audit": {
        "name": "native-mimalloc-shadow",
        "builds_crabc_mimalloc": True,
        "staticlib_runtime_names": ("core", "compiler_builtins"),
        "libc_externs": EXTERN_MODIFIER_MATRIX["crabc-libc"],
    },
    "x86-owned-static-native-shadow,native-mimalloc-shadow-process-done-exit-test-audit": {
        "name": "native-mimalloc-shadow-process-done-exit-audit",
        "builds_crabc_mimalloc": True,
        "staticlib_runtime_names": ("core", "compiler_builtins"),
        "libc_externs": EXTERN_MODIFIER_MATRIX["crabc-libc"],
    },
    "x86-owned-static-runtime-core": {
        "name": "owned-static-c-allocator-core",
        "builds_crabc_mimalloc": False,
        "staticlib_runtime_names": ("core", "compiler_builtins"),
        "libc_externs": {
            "alloc": ("noprelude", "nounused"),
            "compiler_builtins": ("noprelude", "nounused"),
            "core": ("noprelude", "nounused"),
            "crabc_core": (),
            "rand_pcg": (),
            "sha_crypt": (),
        },
    },
}
# Feature sets without a named profile derive their closure from the Cargo
# stream: source-runtime externs keep Cargo's build-std modifiers, every other
# extern is a plain dependency emitted in the private target, crabc-mimalloc is
# audited whenever Cargo builds it, and `alloc` is wholly present in the
# staticlib or wholly absent.
DERIVED_PROFILE: dict[str, object] = {
    "name": "derived-static-c-abi",
    "builds_crabc_mimalloc": None,
    "staticlib_runtime_names": None,
    "libc_externs": None,
}
SUPPORTED_EXTERN_MODIFIERS = {(), ("priv",), ("noprelude", "nounused")}
# Unmerged codegen-unit ceiling for the dev profile; see build().
DEV_CODEGEN_UNITS = 65536
# The checks that use this archive read its machine code and its symbols, so it is
# optimized unless a caller's environment asks for another level.
DEV_OPT_LEVEL = "2"


class ClosureError(RuntimeError):
    """The source-runtime closure did not meet its narrow evidence contract."""


class CargoExtern(NamedTuple):
    """One Cargo-rendered rustc extern with its exact compiler modifiers."""

    logical_name: str
    modifiers: tuple[str, ...]
    path: pathlib.Path
    metadata_path: pathlib.Path | None = None


class RetainedCargoGraph(NamedTuple):
    receipt: dict[str, Any]
    archive: pathlib.Path
    rust_source: pathlib.Path
    rlibs: dict[str, pathlib.Path]


class RetainedStaticlibEvidence(NamedTuple):
    source_runtime_members: frozenset[str]
    archive_members: frozenset[str]


def fail(message: str) -> None:
    raise ClosureError(message)


def normalized_features(features: str) -> str:
    """Spell a Cargo comma/space-separated crabc-libc feature list with commas."""

    names = [name for name in re.split(r"[\s,]+", features) if name]
    if any(not FEATURE_NAME.fullmatch(name) for name in names):
        fail(f"malformed source-runtime feature list: {features!r}")
    return ",".join(names)


def source_runtime_profile(features: str) -> dict[str, object]:
    """Select a named source-runtime closure profile, else the derived one."""

    return SOURCE_RUNTIME_PROFILES.get(normalized_features(features), DERIVED_PROFILE)


def retained_package_features(features: str) -> frozenset[str]:
    normalized = normalized_features(features)
    requested = normalized.split(",") if normalized else []
    if requested not in ([], ["x86-signal-legacy-aliases"]):
        fail("retained graph does not support this requested feature profile")
    try:
        manifest = tomllib.loads(physical(ROOT / "libc" / "Cargo.toml", "crabc-libc Cargo manifest")
                                 .read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ClosureError("crabc-libc Cargo manifest is invalid") from error
    definitions = manifest.get("features")
    if not isinstance(definitions, dict):
        fail("crabc-libc Cargo manifest has no feature definitions")
    selected = ["default", *requested]
    for name in selected:
        if definitions.get(name) != []:
            fail(f"retained Cargo feature has an unreviewed dependency edge: {name}")
    return frozenset(selected)


def libc_rustc_arguments(arguments: Sequence[str]) -> list[str]:
    """Accept libc-only rustc arguments that leave the shared runtime profile intact."""

    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in ("-C", "-Z"):
            if index + 1 >= len(arguments):
                fail(f"libc rustc argument {argument} lacks its value")
            option = arguments[index + 1]
            index += 2
        elif argument.startswith(("-C", "-Z")):
            option = argument[2:]
            index += 1
        else:
            index += 1
            continue
        if option.partition("=")[0] in RUNTIME_OWNED_CODEGEN_OPTIONS:
            fail(f"libc rustc argument overrides the shared source-runtime profile: {option!r}")
    return list(arguments)


def digest(path: pathlib.Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def physical(path: pathlib.Path, description: str, *, directory: bool = False) -> pathlib.Path:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ClosureError(f"{description} is missing or unsafe: {path}") from error
    if directory:
        if not resolved.is_dir():
            fail(f"{description} is not a directory: {path}")
    elif not resolved.is_file():
        fail(f"{description} is not a regular file: {path}")
    return resolved


def physical_child(root: pathlib.Path, relative: pathlib.Path, description: str,
                   *, directory: bool = False) -> pathlib.Path:
    path = root / relative
    resolved = physical(path, description, directory=directory)
    if resolved != path:
        fail(f"{description} is not a physical child of its owner: {path}")
    return resolved


def work_child(root: pathlib.Path, path: pathlib.Path, description: str, *, existing: bool = False,
               directory: bool = False) -> pathlib.Path:
    root = physical(root, "private source-runtime work root", directory=True)
    lexical = path if path.is_absolute() else root / path
    try:
        candidate = lexical.resolve(strict=existing)
        candidate.relative_to(root)
    except (OSError, RuntimeError, ValueError) as error:
        raise ClosureError(f"{description} escapes private source-runtime work root: {path}") from error
    if existing:
        return physical(candidate, description, directory=directory)
    if candidate.exists() or candidate.is_symlink():
        fail(f"{description} already exists: {candidate}")
    return candidate


def file_record(path: pathlib.Path, description: str) -> dict[str, object]:
    path = physical(path, description)
    return {"path": str(path), "sha256": digest(path), "size": path.stat().st_size}


def checked_relative(value: str, description: str) -> pathlib.PurePosixPath:
    candidate = pathlib.PurePosixPath(value)
    if candidate.is_absolute() or not candidate.parts or any(part in ("", ".", "..") for part in candidate.parts):
        fail(f"{description} has an unsafe path: {value!r}")
    return candidate


def walk_regular_tree(root: pathlib.Path, description: str) -> Iterable[pathlib.Path]:
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            fail(f"{description} contains a symlink: {path}")
        if path.is_dir():
            continue
        if not path.is_file():
            fail(f"{description} contains a non-regular file: {path}")
        yield path


def vendor_package_record(directory: pathlib.Path, name: str, version: str, package_checksum: str,
                          description: str) -> dict[str, object]:
    directory = physical(directory, description, directory=True)
    checksum_path = physical(directory / ".cargo-checksum.json", f"{description} checksum")
    try:
        checksum_data = json.loads(checksum_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ClosureError(f"{description} checksum is invalid") from error
    if not isinstance(checksum_data, dict) or checksum_data.get("package") != package_checksum:
        fail(f"{description} package checksum differs from its lock record")
    files = checksum_data.get("files")
    if not isinstance(files, dict) or not files or not all(
        isinstance(path, str) and isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
        for path, value in files.items()
    ):
        fail(f"{description} checksum file manifest is invalid")
    expected = {checked_relative(path, f"{description} checksum file") for path in files}
    actual = {path.relative_to(directory) for path in walk_regular_tree(directory, description)}
    actual.discard(pathlib.Path(".cargo-checksum.json"))
    if {pathlib.PurePosixPath(path.as_posix()) for path in actual} != expected:
        fail(f"{description} file set differs from its checksum manifest")
    for relative, expected_digest in files.items():
        path = physical(directory / checked_relative(relative, f"{description} checksum file"),
                        f"{description} checked file")
        if digest(path) != expected_digest:
            fail(f"{description} file digest differs from its checksum manifest: {relative}")
    tree = hashlib.sha256()
    for relative in sorted(expected):
        tree.update(relative.as_posix().encode("utf-8"))
        tree.update(b"\0")
        tree.update(files[relative.as_posix()].encode("ascii"))
        tree.update(b"\n")
    return {
        "name": name,
        "version": version,
        "package_checksum": package_checksum,
        "directory": str(directory),
        "file_tree_sha256": tree.hexdigest(),
        "file_count": len(expected),
    }


def lock_registry_packages(lock: pathlib.Path, description: str) -> dict[str, tuple[str, str, str]]:
    lock = physical(lock, description)
    try:
        data = tomllib.loads(lock.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ClosureError(f"{description} is invalid") from error
    packages = data.get("package")
    if not isinstance(packages, list):
        fail(f"{description} has no package list")
    result: dict[str, tuple[str, str, str]] = {}
    for record in packages:
        if not isinstance(record, dict) or record.get("source") != REGISTRY:
            continue
        name, version, checksum = record.get("name"), record.get("version"), record.get("checksum")
        if not isinstance(name, str) or not isinstance(version, str) or not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            fail(f"{description} has a malformed registry package")
        key = f"{name}-{version}"
        expected = (name, version, checksum)
        if key in result and result[key] != expected:
            fail(f"{description} repeats package {key} with conflicting identity")
        result[key] = expected
    if not result:
        fail(f"{description} has no registry package closure")
    return result


def find_project_vendor_package(project_vendor: pathlib.Path, name: str, version: str,
                                description: str) -> pathlib.Path:
    """Return one lock-named package from the authenticated project vendor tree."""

    project_vendor = physical(project_vendor, "authenticated project Cargo vendor", directory=True)
    key = checked_relative(f"{name}-{version}", f"{description} lock identity")
    package = physical(project_vendor / key, description, directory=True)
    try:
        package.relative_to(project_vendor)
    except ValueError as error:
        raise ClosureError(f"{description} escapes authenticated project Cargo vendor: {package}") from error
    return package


def copy_vendor_tree(source: pathlib.Path, destination: pathlib.Path, description: str) -> None:
    if destination.exists() or destination.is_symlink():
        fail(f"{description} destination already exists: {destination}")
    # Validate before copying; copy2 then preserves the audited regular files.
    list(walk_regular_tree(source, description))
    shutil.copytree(source, destination, copy_function=shutil.copy2)


def private_vendor(work: pathlib.Path, rust_source: pathlib.Path, project_vendor: pathlib.Path) -> dict[str, object]:
    rust_config = physical(rust_source / ".cargo" / "config.toml", "pinned rust-src vendor config")
    try:
        config = tomllib.loads(rust_config.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ClosureError("pinned rust-src vendor config is invalid") from error
    expected_config = {
        "source": {
            "crates-io": {"replace-with": "vendored-sources"},
            "vendored-sources": {"directory": "vendor"},
        },
    }
    if config != expected_config:
        fail("pinned rust-src vendor config differs from the declared source replacement")
    rust_lock = physical(rust_source / "Cargo.lock", "pinned rust-src lock")
    project_lock = physical(ROOT / "Cargo.lock", "workspace lock")
    rust_packages = lock_registry_packages(rust_lock, "pinned rust-src lock")
    project_packages = lock_registry_packages(project_lock, "workspace lock")
    vendor = work_child(work, pathlib.Path("cargo-vendor"), "private composite vendor")
    source_vendor = physical(rust_source / "vendor", "pinned rust-src vendor", directory=True)
    copy_vendor_tree(source_vendor, vendor, "pinned rust-src vendor")
    records: dict[str, dict[str, object]] = {}
    for key, (name, version, checksum) in sorted(rust_packages.items()):
        records[key] = vendor_package_record(vendor / key, name, version, checksum, f"pinned rust-src vendor package {key}")
    for key, (name, version, checksum) in sorted(project_packages.items()):
        existing = records.get(key)
        if existing is not None:
            if existing["package_checksum"] != checksum:
                fail(f"workspace and pinned rust-src disagree about registry package {key}")
            continue
        source = find_project_vendor_package(
            project_vendor, name, version, f"workspace registry package {key}"
        )
        validated = vendor_package_record(source, name, version, checksum, f"workspace registry package {key}")
        copy_vendor_tree(source, vendor / key, f"workspace registry package {key}")
        copied = vendor_package_record(vendor / key, name, version, checksum, f"private vendor package {key}")
        if copied["file_tree_sha256"] != validated["file_tree_sha256"]:
            fail(f"private vendor copy differs from workspace registry package {key}")
        records[key] = copied
    cargo_home = work_child(work, pathlib.Path("cargo-home"), "private Cargo home")
    cargo_home.mkdir(mode=0o755)
    config_path = cargo_home / "config.toml"
    config_path.write_text(
        "[source.crates-io]\nreplace-with = \"crabc-native-source-runtime\"\n\n"
        "[source.crabc-native-source-runtime]\n"
        f"directory = {json.dumps(str(vendor))}\n\n[net]\noffline = true\n",
        encoding="utf-8",
    )
    config_path.chmod(0o644)
    return {
        "rust_source_lock": file_record(rust_lock, "pinned rust-src lock"),
        "workspace_lock": file_record(project_lock, "workspace lock"),
        "rust_source_vendor_config": file_record(rust_config, "pinned rust-src vendor config"),
        "project_vendor_root": str(physical(project_vendor, "authenticated project Cargo vendor", directory=True)),
        "private_vendor_root": str(physical(vendor, "private composite vendor", directory=True)),
        "packages": [records[key] for key in sorted(records)],
        "cargo_config": file_record(config_path, "private Cargo source config"),
    }


def replay_private_vendor(work: pathlib.Path, rust_source: pathlib.Path) -> dict[str, object]:
    rust_config = physical(rust_source / ".cargo" / "config.toml", "pinned rust-src vendor config")
    try:
        config = tomllib.loads(rust_config.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ClosureError("pinned rust-src vendor config is invalid") from error
    expected_config = {
        "source": {
            "crates-io": {"replace-with": "vendored-sources"},
            "vendored-sources": {"directory": "vendor"},
        },
    }
    if config != expected_config:
        fail("pinned rust-src vendor config differs from the declared source replacement")
    rust_lock = physical(rust_source / "Cargo.lock", "pinned rust-src lock")
    project_lock = physical(ROOT / "Cargo.lock", "workspace lock")
    rust_packages = lock_registry_packages(rust_lock, "pinned rust-src lock")
    project_packages = lock_registry_packages(project_lock, "workspace lock")
    source_vendor = physical(rust_source / "vendor", "pinned rust-src vendor", directory=True)
    project_vendor = physical(
        ROOT / ".work" / ARCH["work_name"] / "cargo" / "native-static-source-runtime-vendor",
        "authenticated project Cargo vendor",
        directory=True,
    )
    vendor = physical_child(work, pathlib.Path("cargo-vendor"), "private composite vendor", directory=True)
    source_directories = {path.name for path in source_vendor.iterdir() if path.is_dir()}
    if any(path.is_symlink() or not path.is_dir() for path in source_vendor.iterdir()):
        fail("pinned rust-src vendor root contains a non-package entry")
    project_only: dict[str, pathlib.Path] = {}
    for key, (name, version, checksum) in sorted(project_packages.items()):
        if key not in source_directories:
            project_only[key] = find_project_vendor_package(
                project_vendor, name, version, f"workspace registry package {key}"
            )
    if any(path.is_symlink() or not path.is_dir() for path in vendor.iterdir()):
        fail("private composite vendor root contains a non-package entry")
    actual_directories = {path.name for path in vendor.iterdir()}
    if actual_directories != source_directories | set(project_only):
        fail("private composite vendor package directories differ from locked sources")

    records: dict[str, dict[str, object]] = {}
    for key, (name, version, checksum) in sorted(rust_packages.items()):
        source_record = vendor_package_record(
            source_vendor / key, name, version, checksum, f"pinned rust-src vendor package {key} source"
        )
        private_record = vendor_package_record(
            vendor / key, name, version, checksum, f"pinned rust-src vendor package {key}"
        )
        if source_record["file_tree_sha256"] != private_record["file_tree_sha256"]:
            fail(f"private vendor package differs from pinned rust-src package {key}")
        records[key] = private_record
    for key, (name, version, checksum) in sorted(project_packages.items()):
        existing = records.get(key)
        if existing is not None:
            if existing["package_checksum"] != checksum:
                fail(f"workspace and pinned rust-src disagree about registry package {key}")
            continue
        source_record = vendor_package_record(
            project_only[key], name, version, checksum, f"workspace registry package {key} source"
        )
        private_record = vendor_package_record(
            vendor / key, name, version, checksum, f"workspace registry package {key}"
        )
        if source_record["file_tree_sha256"] != private_record["file_tree_sha256"]:
            fail(f"private vendor package differs from workspace package {key}")
        records[key] = private_record
    cargo_home = physical_child(work, pathlib.Path("cargo-home"), "private Cargo home", directory=True)
    cargo_home_entries = {path.name for path in cargo_home.iterdir()}
    if "config.toml" not in cargo_home_entries:
        fail("private Cargo home is missing its source config")
    if not cargo_home_entries <= {
        "config.toml", ".global-cache", ".package-cache", ".package-cache-mutate", "registry",
    }:
        fail("private Cargo home contains an unrecorded input")
    if ".global-cache" in cargo_home_entries:
        global_cache = physical_child(cargo_home, pathlib.Path(".global-cache"), "private Cargo global cache")
        with global_cache.open("rb") as stream:
            if stream.read(len(SQLITE_HEADER)) != SQLITE_HEADER:
                fail("private Cargo global cache is not a SQLite database")
    for name in (".package-cache", ".package-cache-mutate"):
        if name in cargo_home_entries:
            lock = physical_child(cargo_home, pathlib.Path(name), f"private Cargo {name} lock")
            if lock.stat().st_size != 0:
                fail(f"private Cargo {name} lock is not empty")
    if "registry" in cargo_home_entries:
        registry_cache = physical_child(
            cargo_home, pathlib.Path("registry"), "private Cargo registry cache", directory=True,
        )
        if {path.name for path in registry_cache.iterdir()} != {"CACHEDIR.TAG"}:
            fail("private Cargo registry cache contains an unrecorded input")
        cache_tag = physical_child(registry_cache, pathlib.Path("CACHEDIR.TAG"), "private Cargo registry cache tag")
        if cache_tag.read_bytes() != CARGO_CACHE_TAG:
            fail("private Cargo registry cache tag differs")
    config_path = physical_child(cargo_home, pathlib.Path("config.toml"), "private Cargo source config")
    expected_text = (
        "[source.crates-io]\nreplace-with = \"crabc-native-source-runtime\"\n\n"
        "[source.crabc-native-source-runtime]\n"
        f"directory = {json.dumps(str(vendor))}\n\n[net]\noffline = true\n"
    )
    if config_path.read_text(encoding="utf-8") != expected_text:
        fail("private Cargo config differs from the offline composite vendor")
    return {
        "rust_source_lock": file_record(rust_lock, "pinned rust-src lock"),
        "workspace_lock": file_record(project_lock, "workspace lock"),
        "rust_source_vendor_config": file_record(rust_config, "pinned rust-src vendor config"),
        "project_vendor_root": str(project_vendor),
        "private_vendor_root": str(vendor),
        "packages": [records[key] for key in sorted(records)],
        "cargo_config": file_record(config_path, "private Cargo source config"),
    }


def run(command: Sequence[str], environment: dict[str, str], stdout_path: pathlib.Path,
        stderr_path: pathlib.Path, description: str) -> None:
    completed = subprocess.run(command, cwd=ROOT, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    stdout_path.write_text(completed.stdout, encoding="utf-8")
    stderr_path.write_text(completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        fail(f"{description} failed with exit {completed.returncode}; see {stderr_path}")


def cargo_records(stdout_path: pathlib.Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for number, line in enumerate(stdout_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise ClosureError(f"Cargo JSON stream has malformed record at line {number}") from error
        if not isinstance(record, dict):
            fail(f"Cargo JSON stream has non-object record at line {number}")
        records.append(record)
    if not records:
        fail("Cargo JSON stream has no records")
    return records


def artifact_path(record: dict[str, Any], target: pathlib.Path, description: str, suffix: str) -> pathlib.Path:
    filenames = record.get("filenames")
    if not isinstance(filenames, list):
        fail(f"{description} has no Cargo artifact filenames")
    candidates: list[pathlib.Path] = []
    for raw in filenames:
        if not isinstance(raw, str) or not raw.endswith(suffix):
            continue
        path = physical(pathlib.Path(raw), description)
        try:
            path.relative_to(target)
        except ValueError as error:
            raise ClosureError(f"{description} escapes private target root: {path}") from error
        candidates.append(path)
    if len(candidates) != 1:
        fail(f"{description} has ambiguous {suffix} artifacts: {candidates!r}")
    return candidates[0]


def artifact_record_for_source(records: Sequence[dict[str, Any]], source: pathlib.Path,
                               name: str) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    for record in records:
        if record.get("reason") != "compiler-artifact":
            continue
        target_record = record.get("target")
        if not isinstance(target_record, dict) or target_record.get("name") != name:
            continue
        src_path = target_record.get("src_path")
        if not isinstance(src_path, str):
            continue
        try:
            if physical(pathlib.Path(src_path), f"Cargo {name} source") == source:
                matches.append(record)
        except ClosureError:
            continue
    if len(matches) != 1:
        fail(f"Cargo did not retain exactly one {name} compiler artifact for {source}: {len(matches)}")
    return matches[0]


def artifact_for_source(records: Sequence[dict[str, Any]], source: pathlib.Path, name: str,
                        target: pathlib.Path, suffix: str) -> pathlib.Path:
    return artifact_path(
        artifact_record_for_source(records, source, name), target, f"Cargo {name} artifact", suffix,
    )


def validate_retained_artifact_command(record: dict[str, Any], command: Sequence[str],
                                           description: str) -> None:
    target = record.get("target")
    if not isinstance(target, dict):
        fail(f"Cargo {description} artifact has no target metadata")
    crate_names = option_values(command, "--crate-name")
    if len(crate_names) != 1 or target.get("name") != crate_names[0]:
        fail(f"Cargo {description} target name differs from its rustc command")
    editions = option_values(command, "--edition")
    if len(editions) != 1 or target.get("edition") != editions[0]:
        fail(f"Cargo {description} target edition differs from its rustc command")
    crate_types = option_values(command, "--crate-type")
    kinds, target_crate_types = target.get("kind"), target.get("crate_types")
    if (not crate_types or not isinstance(kinds, list) or not isinstance(target_crate_types, list)
            or kinds != crate_types or target_crate_types != crate_types):
        fail(f"Cargo {description} target crate types differ from its rustc command")

    target_test = target.get("test")
    command_test = "--test" in command
    if type(target_test) is not bool or target_test != command_test:
        fail(f"Cargo {description} target test mode differs from its rustc command")

    recorded_features = record.get("features")
    if (not isinstance(recorded_features, list)
            or any(not isinstance(feature, str) for feature in recorded_features)
            or len(set(recorded_features)) != len(recorded_features)):
        fail(f"Cargo {description} artifact has malformed features")
    rustc_features: list[str] = []
    for raw in option_values(command, "--cfg"):
        if not raw.startswith("feature="):
            continue
        try:
            feature = json.loads(raw.partition("=")[2])
        except json.JSONDecodeError as error:
            raise ClosureError(f"Cargo {description} rustc has malformed feature cfg") from error
        if not isinstance(feature, str) or not FEATURE_NAME.fullmatch(feature):
            fail(f"Cargo {description} rustc has malformed feature cfg")
        rustc_features.append(feature)
    if len(set(rustc_features)) != len(rustc_features) or set(rustc_features) != set(recorded_features):
        fail(f"Cargo {description} artifact features differ from its rustc cfg features")

    profile = record.get("profile")
    profile_fields = {"opt_level", "debuginfo", "debug_assertions", "overflow_checks", "test"}
    if (not isinstance(profile, dict) or set(profile) != profile_fields
            or not isinstance(profile.get("opt_level"), str)
            or type(profile.get("debuginfo")) is not int
            or type(profile.get("debug_assertions")) is not bool
            or type(profile.get("overflow_checks")) is not bool
            or type(profile.get("test")) is not bool):
        fail(f"Cargo {description} artifact has malformed profile metadata")
    if profile["test"] != command_test:
        fail(f"Cargo {description} profile test mode differs from its rustc command")

    effective: dict[str, str | None] = {}
    for value in option_values(command, "-C"):
        name, separator, setting = value.partition("=")
        if name in {"opt-level", "debuginfo", "strip", "debug-assertions", "overflow-checks", "codegen-units"}:
            effective[name] = setting if separator else None
    expected_values = {
        "opt-level": profile["opt_level"],
        "debug-assertions": "on" if profile["debug_assertions"] else "off",
        "overflow-checks": "on" if profile["overflow_checks"] else "off",
    }
    for name, expected in expected_values.items():
        if effective.get(name) != expected:
            fail(f"Cargo {description} profile {name} differs from its rustc command")
    if effective.get("codegen-units") != str(DEV_CODEGEN_UNITS):
        fail(f"Cargo {description} profile codegen-units differs from its rustc command")
    if profile["debuginfo"] != 0 or effective.get("strip") != "debuginfo" or "debuginfo" in effective:
        fail(f"Cargo {description} profile debuginfo differs from its rustc command")


def emitted_artifacts(records: Sequence[dict[str, Any]], target: pathlib.Path) -> dict[pathlib.Path, dict[str, object]]:
    """Index Cargo-declared target artifacts before any rustc extern is trusted."""

    emitted: dict[pathlib.Path, dict[str, object]] = {}
    for record in records:
        if record.get("reason") != "compiler-artifact":
            continue
        target_record = record.get("target")
        package_id = record.get("package_id")
        if not isinstance(target_record, dict) or not isinstance(package_id, str):
            fail("Cargo compiler artifact lacks target identity")
        name = target_record.get("name")
        source = target_record.get("src_path")
        filenames = record.get("filenames")
        if not isinstance(name, str) or not isinstance(source, str) or not isinstance(filenames, list):
            fail("Cargo compiler artifact has malformed identity")
        source_path = physical(pathlib.Path(source), f"Cargo {name} artifact source")
        for raw in filenames:
            if not isinstance(raw, str):
                fail(f"Cargo {name} artifact has a non-path filename")
            artifact = physical(pathlib.Path(raw), f"Cargo {name} emitted artifact")
            try:
                artifact.relative_to(target)
            except ValueError as error:
                raise ClosureError(f"Cargo {name} emitted artifact escapes private target root: {artifact}") from error
            identity = {"target_name": name, "package_id": package_id, "source": str(source_path)}
            existing = emitted.get(artifact)
            if existing is not None and existing != identity:
                fail(f"Cargo emits one artifact path with conflicting identities: {artifact}")
            emitted[artifact] = identity
    if not emitted:
        fail("Cargo JSON stream declares no target artifacts")
    return emitted


def cargo_commands(stderr_path: pathlib.Path) -> list[list[str]]:
    """Parse each current Cargo `-vv` process rendering without splitting on data backticks."""

    text = stderr_path.read_text(encoding="utf-8")
    starts = list(CARGO_RUNNING.finditer(text))
    commands: list[list[str]] = []
    for index, start in enumerate(starts):
        # The next `Running` start bounds this one, but its immediately preceding
        # newline can be the current record's terminator, so inspect the suffix in
        # the complete stream when checking the next Cargo record.
        boundary = starts[index + 1].start() if index + 1 < len(starts) else len(text)
        rendered = text[start.end():boundary]
        candidates: list[list[str]] = []
        cursor = 0
        while True:
            end = rendered.find("`\n", cursor)
            if end < 0:
                break
            next_record = text[start.end() + end + 2:]
            if CARGO_NEXT_RECORD.match(next_record):
                try:
                    candidates.append(shlex.split(rendered[:end]))
                except ValueError:
                    # A literal backtick inside Cargo's shell-quoted metadata is
                    # not the outer process-display terminator.
                    pass
            cursor = end + 1
        if len(candidates) != 1:
            fail("Cargo verbose log lacks one unambiguous rendered command")
        command = candidates[0]
        if "--crate-name" in command:
            commands.append(command)
    if not commands:
        fail("Cargo verbose diagnostics retain no rustc commands")
    return commands


def validate_wrapped_commands(commands: Sequence[Sequence[str]], compiler: pathlib.Path) -> None:
    expected = native_build_tools.environment()
    pinned_compiler = physical(compiler, "pinned rustc executable")
    pinned_wrapper = physical(native_build_tools.KACHE, "pinned kache executable")
    for command in commands:
        index = 0
        while index < len(command) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=[\s\S]*", command[index]):
            name, _, value = command[index].partition("=")
            if name.startswith("KACHE_") or name in {"RUSTC_WRAPPER", ARCH["linker_variable"]}:
                if name not in expected or value != expected[name]:
                    fail(f"Cargo command overrides fixed native build environment: {name}")
            if name == "RUSTC_WORKSPACE_WRAPPER" and value:
                fail("Cargo command introduces a workspace compiler wrapper")
            if name == "RUSTC" and value != str(compiler):
                fail("Cargo command overrides the pinned Rust compiler")
            index += 1
        if list(command[index:index + 2]) != [str(native_build_tools.KACHE), str(compiler)]:
            fail("Cargo command must invoke the exact pinned kache and physical rustc")
        if physical(pathlib.Path(command[index]), "Cargo kache executable") != pinned_wrapper \
                or physical(pathlib.Path(command[index + 1]), "Cargo rustc executable") != pinned_compiler:
            fail("Cargo command compiler tools differ from pinned executables")
        if index + 2 >= len(command) or command[index + 2] != "--crate-name":
            fail("Cargo command inserts a token between the pinned compiler and crate arguments")


def compiler_tools(sysroot: pathlib.Path) -> dict[str, object]:
    return {
        "wrapper": file_record(native_build_tools.KACHE, "pinned kache executable"),
        "rustc": file_record(sysroot / "bin/rustc", "pinned physical rustc"),
        "linker": file_record(native_build_tools.MOLD, "image mold"),
        "cargo_linker": file_record(native_build_tools.CARGO_LINKER, "image mold GCC driver"),
    }


def option_values(command: Sequence[str], option: str) -> list[str]:
    values: list[str] = []
    index = 0
    while index < len(command):
        item = command[index]
        if item == option:
            if index + 1 >= len(command):
                fail(f"Cargo rustc command has malformed {option}")
            values.append(command[index + 1])
            index += 2
            continue
        prefix = option + "="
        if item.startswith(prefix):
            values.append(item[len(prefix):])
        elif option in ("-C", "-Z") and item.startswith(option) and len(item) > len(option):
            values.append(item[len(option):])
        index += 1
    return values


def invocation_for(commands: Sequence[list[str]], crate: str) -> list[str]:
    matches = [command for command in commands if option_values(command, "--crate-name") == [crate]
               and option_values(command, "--target") == [TARGET]]
    if len(matches) != 1:
        fail(f"Cargo did not retain exactly one target rustc invocation for {crate}: {len(matches)}")
    return matches[0]


def externs(command: Sequence[str], description: str) -> dict[str, CargoExtern]:
    """Parse only the modifier spellings retained by the audited Cargo graph."""

    result: dict[str, CargoExtern] = {}
    for value in option_values(command, "--extern"):
        spelling, delimiter, raw_path = value.partition("=")
        modifier_spelling, colon, name = spelling.partition(":")
        if not colon:
            name = spelling
            modifiers = ()
        else:
            modifiers = tuple(modifier_spelling.split(","))
        if not delimiter or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            fail(f"{description} has malformed --extern {value!r}")
        if modifiers not in SUPPORTED_EXTERN_MODIFIERS:
            fail(f"{description} has unsupported --extern modifier sequence: {spelling!r}")
        path = physical(pathlib.Path(raw_path), f"{description} {name} extern")
        previous = result.get(name)
        if previous is None:
            result[name] = CargoExtern(logical_name=name, modifiers=modifiers, path=path)
            continue
        paths = (previous.path, path)
        if (previous.metadata_path is not None or previous.modifiers != modifiers
                or {item.suffix for item in paths} != {".rlib", ".rmeta"}
                or paths[0].with_suffix("") != paths[1].with_suffix("")):
            fail(f"{description} repeats --extern {name}")
        library = next(item for item in paths if item.suffix == ".rlib")
        metadata = next(item for item in paths if item.suffix == ".rmeta")
        result[name] = CargoExtern(logical_name=name, modifiers=modifiers,
                                   path=library, metadata_path=metadata)
    return result


def require_extern_modifier_matrix(crate: str, crate_externs: dict[str, CargoExtern],
                                   expected: dict[str, tuple[str, ...]] | None = None) -> None:
    """Require the retained compiler modifier on every audited logical extern edge."""

    matrix = EXTERN_MODIFIER_MATRIX.get(crate) if expected is None else expected
    if matrix is None:
        fail(f"Cargo {crate} rustc has no source-runtime extern modifier contract")
    if set(crate_externs) != set(matrix):
        missing = sorted(set(matrix) - set(crate_externs))
        unexpected = sorted(set(crate_externs) - set(matrix))
        fail(f"Cargo {crate} rustc extern logical-name matrix differs: missing={missing!r} unexpected={unexpected!r}")
    for name, modifiers in matrix.items():
        actual = crate_externs[name]
        if actual.modifiers != modifiers:
            fail(f"Cargo {crate} rustc {name} extern modifier sequence differs: "
                 f"expected={list(modifiers)!r} actual={list(actual.modifiers)!r}")


def derived_libc_externs(command: Sequence[str], description: str) -> dict[str, tuple[str, ...]]:
    """Expect build-std modifiers on runtime externs and plain dependency externs otherwise."""

    return {
        name: SELECTED_STATIC_LIBC_EXTERNS.get(name, ())
        for name in sorted({*externs(command, description), *SELECTED_STATIC_LIBC_EXTERNS})
    }


def command_record(command: Sequence[str], target: pathlib.Path, expected_runtime_sources: dict[str, pathlib.Path],
                   emitted: dict[pathlib.Path, dict[str, object]], crate: str, source: pathlib.Path,
                   *, extern_matrix: dict[str, tuple[str, ...]] | None = None,
                   flags: Sequence[str] | None = None) -> dict[str, object]:
    """Bind one target rustc command to source and Cargo-declared artifacts."""

    source_identity = command_source_identity(command, source, f"Cargo {crate} rustc")
    values = [*option_values(command, "-C"), *option_values(command, "-Z")]
    required_flags = RUNTIME_FLAGS if flags is None else flags
    missing = [flag for flag in required_flags if flag.removeprefix("-C").removeprefix("-Z") not in values]
    if missing:
        fail(f"Cargo {crate} rustc invocation omits source-runtime flags: {missing!r}")
    effective: dict[str, str | None] = {}
    for value in values:
        name, separator, setting = value.partition("=")
        if name in RUNTIME_OWNED_CODEGEN_OPTIONS:
            effective[name] = setting if separator else None
    for flag in required_flags:
        option = flag.removeprefix("-C").removeprefix("-Z")
        name, separator, setting = option.partition("=")
        if separator and name in RUNTIME_OWNED_CODEGEN_OPTIONS and effective.get(name) != setting:
            fail(f"Cargo {crate} rustc invocation overrides the source-runtime flag: {name}={effective.get(name)!r}")
    crate_externs = externs(command, f"Cargo {crate} rustc")
    require_extern_modifier_matrix(crate, crate_externs, extern_matrix)
    selected: dict[str, dict[str, object]] = {}
    for name, expected_source in expected_runtime_sources.items():
        actual = crate_externs.get(name)
        if actual is None:
            fail(f"Cargo {crate} rustc invocation omits --extern {name}")
        identity = emitted.get(actual.path)
        if identity is None:
            fail(f"Cargo {crate} rustc {name} extern does not bind an emitted Cargo artifact")
        if identity.get("target_name") != name or identity.get("source") != str(physical(
                expected_source, f"Cargo {crate} {name} source-runtime source")):
            fail(f"Cargo {crate} rustc {name} extern differs from the source-built compiler artifact")
        selected[name] = {
            "logical_name": actual.logical_name,
            "modifiers": list(actual.modifiers),
            **file_record(actual.path, f"Cargo {crate} {name} extern"),
            "artifact": identity,
        }
    all_externs: dict[str, dict[str, object]] = {}
    for name, external in crate_externs.items():
        artifact = external.path
        try:
            artifact.relative_to(target)
        except ValueError as error:
            raise ClosureError(f"Cargo {crate} rustc admits external Rust artifact {name}: {artifact}") from error
        identity = emitted.get(artifact)
        if identity is None:
            fail(f"Cargo {crate} rustc {name} extern does not bind an emitted Cargo artifact")
        metadata_record = None
        if external.metadata_path is not None:
            try:
                external.metadata_path.relative_to(target)
            except ValueError as error:
                raise ClosureError(f"Cargo {crate} rustc admits external Rust metadata {name}: {external.metadata_path}") from error
            metadata_identity = emitted.get(external.metadata_path)
            if metadata_identity != identity:
                fail(f"Cargo {crate} rustc {name} metadata does not bind the same emitted Cargo artifact")
            metadata_record = file_record(external.metadata_path, f"Cargo {crate} {name} metadata")
        target_name = identity["target_name"]
        if not isinstance(target_name, str):
            fail(f"Cargo {crate} rustc {name} extern has malformed emitted target identity")
        if FORBIDDEN_RUNTIME_NAMES.search(name) or FORBIDDEN_RUNTIME_NAMES.search(target_name):
            fail(f"Cargo {crate} rustc admits forbidden runtime extern {name} from {target_name}")
        all_externs[name] = {
            "logical_name": external.logical_name,
            "modifiers": list(external.modifiers),
            **file_record(artifact, f"Cargo {crate} {name} extern"),
            "artifact": identity,
        }
        if metadata_record is not None:
            all_externs[name]["metadata"] = metadata_record
    return {
        "arguments": list(command),
        "source": source_identity,
        "runtime_externs": selected,
        "all_externs": all_externs,
    }


def retained_cargo_command(features: str) -> list[str]:
    return source_runtime_cargo_command(str(PINNED_RUSTUP_FRONTEND), features)


def source_runtime_cargo_command(rustup_argv0: str, features: str, *, release: bool = False,
                                 libc_rustc_arguments: Sequence[str] = ()) -> list[str]:
    command = [
        rustup_argv0, "run", TOOLCHAIN, "cargo", "-Zbuild-std=core,alloc,compiler_builtins", "rustc",
        "--locked", "--offline", "-vv", "--message-format=json-render-diagnostics", "-p", "crabc-libc",
        "--lib", "--target", TARGET,
    ]
    if release:
        command.append("--release")
    if features:
        command.extend(("--features", features))
    if libc_rustc_arguments:
        command.extend(("--", *libc_rustc_arguments))
    return command


def replay_cargo_graph(graph: pathlib.Path, features: str) -> RetainedCargoGraph:
    requested_graph = graph
    graph = physical(graph, "retained source-runtime graph", directory=True)
    if graph != requested_graph:
        fail("retained source-runtime graph path is not physical")
    normalized = normalized_features(features)
    if normalized != features:
        fail("retained source-runtime feature list is not canonical")
    try:
        receipt = json.loads((graph / "receipt.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ClosureError("retained source-runtime receipt is invalid") from error
    if not isinstance(receipt, dict):
        fail("retained source-runtime receipt is not an object")
    if receipt.get("cargo_command") != retained_cargo_command(features):
        fail("retained source-runtime Cargo argv differs from its fixed feature build")
    profile = source_runtime_profile(features)
    if receipt.get("profile") != profile["name"] or receipt.get("features") != features:
        fail("retained source-runtime profile or feature set differs")
    if receipt.get("cargo_profile") != "dev" or receipt.get("cargo_profile_dev_debug") != 0 \
            or receipt.get("cargo_profile_dev_codegen_units") != DEV_CODEGEN_UNITS:
        fail("retained source-runtime Cargo profile differs")
    c_allocator = receipt.get("c_allocator")
    if receipt.get("libc_rustc_arguments") != [] or not (
            c_allocator is None or (isinstance(c_allocator, dict) and c_allocator.get("target_flags") == [])):
        fail("retained source-runtime build admits extra compiler arguments or C allocator flags")
    if receipt.get("runtime_flags") != list(RUNTIME_FLAGS):
        fail("retained source-runtime flags differ")

    target = physical_child(graph, pathlib.Path("cargo-target"), "retained source-runtime Cargo target", directory=True)
    stdout = physical_child(graph, pathlib.Path("cargo.stdout.jsonl"), "retained source-runtime Cargo JSON stream")
    stderr = physical_child(graph, pathlib.Path("cargo.stderr.log"), "retained source-runtime Cargo diagnostics")
    if receipt.get("cargo_stdout") != file_record(stdout, "retained source-runtime Cargo JSON stream") \
            or receipt.get("cargo_stderr") != file_record(stderr, "retained source-runtime Cargo diagnostics"):
        fail("retained source-runtime Cargo stream identities differ")
    records = cargo_records(stdout)
    emitted = emitted_artifacts(records, target)
    toolchain_root = physical(
        PINNED_RUSTUP_HOME / "toolchains" / f"{TOOLCHAIN}-{TARGET}",
        "pinned Rust toolchain root",
        directory=True,
    )
    rust_source = physical(
        toolchain_root / "lib" / "rustlib" / "src" / "rust" / "library",
        "pinned rust-src library",
        directory=True,
    )
    if receipt.get("rust_source") != str(rust_source):
        fail("retained source-runtime source tree differs from the pinned rust-src")
    runtime_sources = {
        name: physical(rust_source / relative, f"pinned {name} source")
        for name, relative in RUNTIME_SOURCES.items()
    }
    rlibs = {
        name: artifact_for_source(records, source, name, target, ".rlib")
        for name, source in runtime_sources.items()
    }
    libc_source = physical(ROOT / "libc" / "src" / "lib.rs", "crabc-libc source")
    archive = artifact_for_source(records, libc_source, "c", target, ".a")
    expected_archive = graph / "cargo-target" / TARGET / "debug" / "libc.a"
    if archive != expected_archive:
        fail("retained source-runtime archive is not the fixed debug staticlib artifact")

    commands = cargo_commands(stderr)
    pinned_rustc = physical(toolchain_root / "bin" / "rustc", "pinned rustc executable")
    validate_wrapped_commands(commands, pinned_rustc)
    if receipt.get("compiler_tools") != compiler_tools(toolchain_root):
        fail("retained Cargo graph compiler tool identities differ")
    if receipt.get("native_build_environment") != native_build_tools.environment():
        fail("retained Cargo graph native build environment differs")
    source_runtime_rustc = {}
    for name, source in runtime_sources.items():
        command = invocation_for(commands, name)
        validate_retained_artifact_command(
            artifact_record_for_source(records, source, name), command, name,
        )
        source_runtime_rustc[name] = command_record(
            command, target, {}, emitted, name, source, flags=RUNTIME_FLAGS,
        )
    libc_command = invocation_for(commands, "c")
    libc_artifact = artifact_record_for_source(records, libc_source, "c")
    validate_retained_artifact_command(libc_artifact, libc_command, "crabc-libc")
    if set(libc_artifact["features"]) != retained_package_features(features):
        fail("Cargo crabc-libc feature closure differs from the requested retained profile")
    libc_externs = profile["libc_externs"]
    if libc_externs is None:
        libc_externs = derived_libc_externs(libc_command, "retained Cargo crabc-libc rustc")
    primary = command_record(
        libc_command, target, runtime_sources, emitted, "crabc-libc", libc_source,
        extern_matrix=libc_externs, flags=RUNTIME_FLAGS,
    )
    emits_crabc_mimalloc = any(identity.get("target_name") == "crabc_mimalloc" for identity in emitted.values())
    builds_crabc_mimalloc = profile["builds_crabc_mimalloc"]
    if builds_crabc_mimalloc is None:
        builds_crabc_mimalloc = emits_crabc_mimalloc
    allocator = None
    if builds_crabc_mimalloc:
        allocator_source = physical(ROOT / "crabc-mimalloc" / "src" / "lib.rs", "crabc-mimalloc source")
        allocator_command = invocation_for(commands, "crabc_mimalloc")
        allocator_name = option_values(allocator_command, "--crate-name")
        if len(allocator_name) != 1:
            fail("Cargo crabc-mimalloc rustc has ambiguous crate identity")
        validate_retained_artifact_command(
            artifact_record_for_source(records, allocator_source, allocator_name[0]),
            allocator_command, "crabc-mimalloc",
        )
        allocator = command_record(
            allocator_command, target, runtime_sources, emitted,
            "crabc-mimalloc", allocator_source, flags=RUNTIME_FLAGS,
        )
    elif emits_crabc_mimalloc:
        fail("retained source-runtime graph unexpectedly emits crabc-mimalloc")
    reconstructed = {
        "source_runtime_artifacts": {
            name: file_record(path, f"retained source-built {name} rlib") for name, path in rlibs.items()
        },
        "source_runtime_rustc": source_runtime_rustc,
        "primary_rustc": primary,
        "allocator_rustc": allocator,
    }
    for field, value in reconstructed.items():
        if receipt.get(field) != value:
            fail(f"retained source-runtime {field} differs from Cargo's physical graph")
    return RetainedCargoGraph(receipt=receipt, archive=archive, rust_source=rust_source, rlibs=rlibs)


def required_tool(sysroot: pathlib.Path, name: str) -> pathlib.Path:
    return physical(sysroot / "lib" / "rustlib" / TARGET / "bin" / name, f"pinned Rust {name}")


def pinned_rustup_frontend(frontend: pathlib.Path, expected_target: pathlib.Path) -> dict[str, str]:
    """Bind Alpine's installed rustup target without losing the manager argv[0]."""

    if frontend.name != "rustup":
        fail(f"pinned Rust command must use its lexical rustup frontend: {frontend}")
    if not frontend.is_file() or not os.access(frontend, os.X_OK):
        fail(f"pinned Rust lexical frontend is missing or not executable: {frontend}")
    resolved = physical(frontend, "pinned Rust lexical frontend")
    target = physical(expected_target, "pinned Rust installed target")
    if resolved != target:
        fail(f"pinned Rust lexical frontend resolves to an unexpected target: {resolved}")
    return {
        "argv0": str(frontend),
        "frontend": str(frontend),
        "resolved_target": str(target),
        "resolved_target_sha256": digest(target),
    }


def pinned_environment() -> tuple[dict[str, str], dict[str, str]]:
    """Select the image-owned frontend without inheriting host Cargo state."""

    rustup = pinned_rustup_frontend(PINNED_RUSTUP_FRONTEND, PINNED_RUSTUP_TARGET)
    rustup_root = physical(PINNED_RUSTUP_HOME, "pinned rustup home", directory=True)
    environment = {
        **native_build_tools.environment(),
        "LC_ALL": "C",
        "PATH": f"{PINNED_CARGO_BIN}:{FIXED_HOST_PATH}",
        "RUSTUP_HOME": str(rustup_root),
        "CARGO_HOME": str(PINNED_CARGO_BIN.parent),
        "SOURCE_DATE_EPOCH": "1",
        "TZ": "UTC",
    }
    for setting in ("CARGO_PROFILE_DEV_OPT_LEVEL", "CARGO_PROFILE_TEST_OPT_LEVEL"):
        if setting in os.environ:
            environment[setting] = os.environ[setting]
    return rustup, environment


def command_source_identity(command: Sequence[str], source: pathlib.Path, description: str) -> dict[str, str]:
    """Bind Cargo's physical or frozen-root-relative source spelling to one file."""

    source = physical(source, f"{description} checked source")
    accepted = {str(source)}
    root = physical(ROOT, "frozen source root", directory=True)
    try:
        relative = source.relative_to(root)
    except ValueError:
        pass
    else:
        lexical = pathlib.PurePosixPath(relative.as_posix())
        if lexical.is_absolute() or not lexical.parts or any(part in ("", ".", "..") for part in lexical.parts):
            fail(f"{description} checked source has no canonical frozen-root spelling")
        if physical(root / lexical, f"{description} frozen-root source") != source:
            fail(f"{description} frozen-root source differs from its physical identity")
        accepted.add(lexical.as_posix())
    matches = [argument for argument in command if argument in accepted]
    if len(matches) != 1:
        fail(f"{description} does not compile its exact checked-in source")
    return {"lexical_path": matches[0], "physical_path": str(source)}


def archive_members(ar: pathlib.Path, archive: pathlib.Path, destination: pathlib.Path,
                    description: str) -> dict[str, pathlib.Path]:
    listing = subprocess.run([str(ar), "t", str(archive)], stdin=subprocess.DEVNULL, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if listing.returncode != 0:
        fail(f"{description} member listing failed: {listing.stderr}")
    names = [line for line in listing.stdout.splitlines() if line]
    if not names or len(names) != len(set(names)):
        fail(f"{description} member list is empty or repeats names")
    for name in names:
        if pathlib.PurePosixPath(name).name != name or name in (".", ".."):
            fail(f"{description} has unsafe member name {name!r}")
    destination.mkdir(mode=0o755)
    extract = subprocess.run([str(ar), "x", str(archive)], cwd=destination, stdin=subprocess.DEVNULL,
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if extract.returncode != 0:
        fail(f"{description} member extraction failed: {extract.stderr}")
    extracted = {name: physical(destination / name, f"{description} member") for name in names}
    if set(extracted) != {path.name for path in destination.iterdir()}:
        fail(f"{description} extraction produced unexpected files")
    return extracted


def runtime_members(ar: pathlib.Path, rlibs: dict[str, pathlib.Path], work: pathlib.Path) -> dict[str, dict[str, str]]:
    expected: dict[str, dict[str, str]] = {}
    for name, rlib in rlibs.items():
        members = archive_members(ar, rlib, work_child(work, pathlib.Path(f"{name}-rlib-members"), f"{name} rlib members"),
                                  f"source-built {name} rlib")
        objects = {member: digest(path) for member, path in members.items() if member.endswith(".o")}
        if not objects:
            fail(f"source-built {name} rlib has no object members")
        for member in objects:
            if member in expected:
                fail(f"source-built runtime repeats object member name {member}")
        expected.update({member: {"runtime": name, "sha256": value} for member, value in objects.items()})
    return expected


def undefined_symbols(nm: pathlib.Path, archive: pathlib.Path, output: pathlib.Path) -> list[str]:
    completed = subprocess.run([str(nm), "-A", "--undefined-only", str(archive)], stdin=subprocess.DEVNULL,
                               text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    output.write_text(completed.stdout, encoding="utf-8")
    if completed.returncode != 0:
        fail(f"selected staticlib undefined-symbol audit failed: {completed.stderr}")
    return [line for line in completed.stdout.splitlines() if FORBIDDEN_FINAL_SYMBOL.search(line)]


def staticlib_closure(ar: pathlib.Path, nm: pathlib.Path, archive: pathlib.Path,
                      source_rlibs: dict[str, pathlib.Path], work: pathlib.Path,
                      required_runtime_names: Sequence[str] | None) -> dict[str, object]:
    all_runtime_members = runtime_members(ar, source_rlibs, work)
    known_runtime_names = {entry["runtime"] for entry in all_runtime_members.values()}
    members = archive_members(ar, archive, work_child(work, pathlib.Path("staticlib-members"), "selected staticlib members"),
                              "selected source-runtime staticlib")
    if required_runtime_names is None:
        # A derived profile always carries core and compiler_builtins; alloc
        # is selected exactly when some graph member uses it.
        present = {all_runtime_members[name]["runtime"] for name in members if name in all_runtime_members}
        required_runtime_names = ("core", "compiler_builtins", *sorted(present & {"alloc"}))
    required = set(required_runtime_names)
    if not required or len(required) != len(required_runtime_names) or required - known_runtime_names:
        fail(f"source-runtime profile has invalid required member set: {required_runtime_names!r}")
    expected = {
        name: entry for name, entry in all_runtime_members.items() if entry["runtime"] in required
    }
    selected: list[dict[str, object]] = []
    for name, path in sorted(members.items()):
        if FORBIDDEN_RUNTIME_NAMES.search(name):
            fail(f"selected source-runtime staticlib admits forbidden runtime member {name}")
        entry = expected.get(name)
        if entry is None:
            excluded = all_runtime_members.get(name)
            if excluded is not None:
                fail(f"selected staticlib includes excluded source runtime {excluded['runtime']} member: {name}")
            continue
        actual = digest(path)
        if actual != entry["sha256"]:
            fail(f"selected staticlib member differs from source-built {entry['runtime']} member: {name}")
        selected.append({"member": name, **entry})
    if len(selected) != len(expected):
        missing = sorted(set(expected) - {entry["member"] for entry in selected})
        fail(f"selected staticlib omits source-built runtime members: {missing!r}")
    forbidden = undefined_symbols(nm, archive, work / "staticlib-undefined-symbols.txt")
    if forbidden:
        fail(f"selected source-runtime staticlib retains personality/unwind candidates: {forbidden!r}")
    return {
        "archive": file_record(archive, "selected source-runtime staticlib"),
        "source_runtime_members": selected,
        "undefined_symbols": file_record(work / "staticlib-undefined-symbols.txt", "staticlib undefined-symbol inventory"),
    }


def replay_retained_graph(graph: pathlib.Path, features: str, scratch: pathlib.Path) -> RetainedStaticlibEvidence:
    requested_graph = graph
    graph = physical(graph, "retained source-runtime graph", directory=True)
    if graph != requested_graph:
        fail("retained source-runtime graph path is not physical")
    try:
        graph.relative_to(ROOT / ".work")
    except ValueError as error:
        raise ClosureError("retained source-runtime graph escapes checkout .work") from error
    requested_scratch = scratch
    scratch = physical(scratch, "source-runtime replay scratch", directory=True)
    if scratch != requested_scratch:
        fail("source-runtime replay scratch path is not physical")
    try:
        scratch.relative_to(ROOT / ".work" / "tmp")
    except ValueError as error:
        raise ClosureError("source-runtime replay scratch escapes .work/tmp") from error
    if scratch == graph or graph.is_relative_to(scratch) or scratch.is_relative_to(graph):
        fail("source-runtime replay scratch overlaps its retained graph")
    if any(scratch.iterdir()):
        fail("source-runtime replay scratch is not empty")
    cargo = replay_cargo_graph(graph, features)
    receipt = cargo.receipt
    required_fields = {
        "schema", "profile", "features", "cargo_profile", "libc_rustc_arguments", "scope",
        "target", "toolchain", "pinned_rustup", "compiler_tools", "native_build_environment",
        "cargo_command", "cargo_profile_dev_debug",
        "cargo_profile_dev_codegen_units", "c_allocator", "runtime_flags", "cargo_stdout",
        "cargo_stderr", "rust_source", "vendor", "source_runtime_artifacts",
        "source_runtime_rustc", "primary_rustc", "allocator_rustc", "staticlib_closure",
        "immediate_abort_semantics",
    }
    if set(receipt) != required_fields or receipt.get("schema") != 1:
        fail("retained source-runtime receipt fields differ")
    if receipt.get("scope") != "private-native-static-source-runtime-closure-not-product-or-dynamic-qualification":
        fail("retained source-runtime scope differs")
    if receipt.get("target") != TARGET or receipt.get("toolchain") != TOOLCHAIN:
        fail("retained source-runtime target or toolchain differs")
    if receipt.get("immediate_abort_semantics") != (
        "development-only Rust panics abort immediately instead of using static_c_abi.rs's nonreturning spin panic handler"
    ):
        fail("retained source-runtime abort semantics differ")
    expected_rustup = pinned_rustup_frontend(PINNED_RUSTUP_FRONTEND, PINNED_RUSTUP_TARGET)
    if receipt.get("pinned_rustup") != expected_rustup:
        fail("retained source-runtime rustup identity differs from the pinned frontend")
    if receipt.get("vendor") != replay_private_vendor(graph, cargo.rust_source):
        fail("retained source-runtime vendor differs from pinned and workspace sources")

    sysroot = physical(
        PINNED_RUSTUP_HOME / "toolchains" / f"{TOOLCHAIN}-{TARGET}",
        "pinned Rust sysroot",
        directory=True,
    )
    profile = source_runtime_profile(features)
    closure = staticlib_closure(
        required_tool(sysroot, "llvm-ar"), required_tool(sysroot, "llvm-nm"),
        cargo.archive, cargo.rlibs, scratch, profile["staticlib_runtime_names"],
    )
    retained_undefined = physical_child(
        graph, pathlib.Path("staticlib-undefined-symbols.txt"), "retained staticlib undefined-symbol inventory",
    )
    replayed_undefined = physical_child(
        scratch, pathlib.Path("staticlib-undefined-symbols.txt"), "replayed staticlib undefined-symbol inventory",
    )
    if retained_undefined.read_bytes() != replayed_undefined.read_bytes():
        fail("retained staticlib undefined-symbol inventory differs from the archive")
    closure["undefined_symbols"] = file_record(
        retained_undefined, "retained staticlib undefined-symbol inventory"
    )
    if receipt.get("staticlib_closure") != closure:
        fail("retained source-runtime staticlib member closure differs from archive and source rlibs")
    members_directory = physical(scratch / "staticlib-members", "replayed staticlib members", directory=True)
    member_names = frozenset(path.name for path in members_directory.iterdir())
    runtime_names = frozenset(item["member"] for item in closure["source_runtime_members"])
    if not member_names or not runtime_names <= member_names:
        fail("replayed staticlib member inventory is incomplete")
    return RetainedStaticlibEvidence(source_runtime_members=runtime_names, archive_members=member_names)


def append_c_allocator(ar: pathlib.Path, archive: pathlib.Path, work: pathlib.Path, libc_command: Sequence[str],
                       c_allocator_flags: Sequence[str] | None, *, release: bool) -> dict[str, object] | None:
    """Link pinned C mimalloc into the staticlib exactly when libc selects its wrapper."""

    if 'feature="x86-allocator-runtime"' not in option_values(libc_command, "--cfg"):
        if c_allocator_flags is not None:
            fail("source-runtime C allocator flags were supplied without the C allocator wrapper")
        return None
    from scripts import build_x86_64_owned_sysroot as products
    flags = list(c_allocator_flags or ())
    try:
        allocator, record = products.compile_c_allocator(
            work_child(work, pathlib.Path("c-allocator"), "source-runtime C allocator"), flags,
            profile="release" if release else "debug")
    except products.BuildError as error:
        raise ClosureError(str(error)) from error
    members = subprocess.run([str(ar), "t", str(archive)], stdin=subprocess.DEVNULL, capture_output=True,
                             text=True, check=False)
    if members.returncode != 0 or allocator.name in members.stdout.splitlines():
        fail("source-runtime staticlib cannot take the C allocator member")
    appended = subprocess.run([str(ar), "rsD", str(archive), str(allocator)], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, check=False)
    if appended.returncode != 0:
        fail(f"source-runtime staticlib C allocator append failed: {appended.stderr}")
    return {**record, "target_flags": flags}


def build(arguments: argparse.Namespace, *, c_allocator_flags: Sequence[str] | None = None) -> pathlib.Path:
    arguments.features = normalized_features(arguments.features)
    profile = source_runtime_profile(arguments.features)
    flags = runtime_flags(arguments.relocation_model)
    libc_arguments = libc_rustc_arguments(arguments.rustc_arguments)
    work_root = ROOT / ".work" / ARCH["work_name"]
    work = work_child(work_root, pathlib.Path(arguments.work), "source-runtime closure work")
    work.mkdir(mode=0o755)
    rustup, base_environment = pinned_environment()
    sysroot_result = subprocess.run([rustup["argv0"], "run", TOOLCHAIN, "rustc", "--print", "sysroot"], cwd=ROOT,
                                    env=base_environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, check=False)
    if sysroot_result.returncode != 0:
        fail(f"pinned rustc sysroot discovery failed: {sysroot_result.stderr}")
    sysroot = physical(pathlib.Path(sysroot_result.stdout.strip()), "pinned Rust sysroot", directory=True)
    try:
        sysroot.relative_to(physical(PINNED_RUSTUP_HOME / "toolchains", "pinned Rust toolchain root", directory=True))
    except ValueError as error:
        raise ClosureError(f"pinned Rust sysroot escapes the image toolchain root: {sysroot}") from error
    if not sysroot.name.startswith(TOOLCHAIN):
        fail(f"pinned Rust sysroot drifted: {sysroot}")
    rust_source = physical(sysroot / "lib" / "rustlib" / "src" / "rust" / "library", "pinned rust-src library", directory=True)
    project_vendor = physical(
        ROOT / ".work" / ARCH["work_name"] / "cargo" / "native-static-source-runtime-vendor",
        "authenticated project Cargo vendor",
        directory=True,
    )
    vendor = private_vendor(work, rust_source, project_vendor)
    target = work_child(work, pathlib.Path("cargo-target"), "private source-runtime target")
    temporary = work_child(work, pathlib.Path("tmp"), "private source-runtime temporary directory")
    target.mkdir(mode=0o755)
    temporary.mkdir(mode=0o755)
    environment = {
        **base_environment,
        "CARGO_HOME": str(work / "cargo-home"),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_INCREMENTAL": "0",
        # Runner assertions treat each libc module's archive member as its
        # owner. Cargo's 256-unit default is below libc's module count, so
        # rustc would merge modules into shared members in an order that any
        # codegen change reshuffles. A count above the module count keeps one
        # member per module; rustc never splits a module to reach it.
        "CARGO_PROFILE_DEV_CODEGEN_UNITS": str(DEV_CODEGEN_UNITS),
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_DEV_OPT_LEVEL": base_environment.get("CARGO_PROFILE_DEV_OPT_LEVEL", DEV_OPT_LEVEL),
        # Cargo gives the whole graph the release profile's thin LTO, which makes
        # `core` LLVM bitcode. When libc then turns LTO off, the archive keeps
        # that bitcode, and mold cannot link it.
        **({"CARGO_PROFILE_RELEASE_LTO": "off"} if "lto=off" in libc_arguments else {}),
        "CARGO_TARGET_DIR": str(target),
        "CARGO_TERM_COLOR": "never",
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags),
        "TMPDIR": str(temporary),
    }
    cargo_command = source_runtime_cargo_command(
        rustup["argv0"], arguments.features, release=arguments.release,
        libc_rustc_arguments=libc_arguments,
    )
    stdout_path, stderr_path = work / "cargo.stdout.jsonl", work / "cargo.stderr.log"
    run(cargo_command, environment, stdout_path, stderr_path, "source-built native static runtime Cargo graph")
    records = cargo_records(stdout_path)
    emitted = emitted_artifacts(records, target)
    runtime_sources = {
        name: physical(rust_source / source, f"pinned {name} source")
        for name, source in RUNTIME_SOURCES.items()
    }
    rlibs = {
        name: artifact_for_source(records, source, name, target, ".rlib")
        for name, source in runtime_sources.items()
    }
    libc_source = physical(ROOT / "libc" / "src" / "lib.rs", "crabc-libc source")
    archive = artifact_for_source(records, libc_source, "c", target, ".a")
    commands = cargo_commands(stderr_path)
    validate_wrapped_commands(commands, sysroot / "bin/rustc")
    expected_runtime_sources = dict(runtime_sources)
    source_runtime_rustc = {}
    for name, source in runtime_sources.items():
        rustc_command = invocation_for(commands, name)
        source_runtime_rustc[name] = command_record(
            rustc_command, target, {}, emitted, name, source, flags=flags,
        )
    libc_command = invocation_for(commands, "c")
    libc_externs = profile["libc_externs"]
    if libc_externs is None:
        libc_externs = derived_libc_externs(libc_command, "Cargo crabc-libc rustc")
    primary = command_record(
        libc_command, target, expected_runtime_sources, emitted, "crabc-libc", libc_source,
        extern_matrix=libc_externs, flags=flags,
    )
    emits_crabc_mimalloc = any(identity.get("target_name") == "crabc_mimalloc" for identity in emitted.values())
    builds_crabc_mimalloc = profile["builds_crabc_mimalloc"]
    if builds_crabc_mimalloc is None:
        builds_crabc_mimalloc = emits_crabc_mimalloc
    allocator = None
    if builds_crabc_mimalloc:
        allocator = command_record(
            invocation_for(commands, "crabc_mimalloc"), target, expected_runtime_sources, emitted,
            "crabc-mimalloc", physical(ROOT / "crabc-mimalloc" / "src" / "lib.rs", "crabc-mimalloc source"),
            flags=flags,
        )
    elif emits_crabc_mimalloc:
        fail("C allocator source-runtime profile unexpectedly emitted crabc-mimalloc")
    ar, nm = required_tool(sysroot, "llvm-ar"), required_tool(sysroot, "llvm-nm")
    c_allocator = append_c_allocator(ar, archive, work, libc_command, c_allocator_flags,
                                     release=arguments.release)
    closure = staticlib_closure(
        ar, nm, archive, rlibs, work, profile["staticlib_runtime_names"],
    )
    receipt = {
        "schema": 1,
        "profile": profile["name"],
        "features": arguments.features,
        "cargo_profile": "release" if arguments.release else "dev",
        "libc_rustc_arguments": libc_arguments,
        "scope": "private-native-static-source-runtime-closure-not-product-or-dynamic-qualification",
        "target": TARGET,
        "toolchain": TOOLCHAIN,
        "pinned_rustup": rustup,
        "compiler_tools": compiler_tools(sysroot),
        "native_build_environment": native_build_tools.environment(),
        "immediate_abort_semantics": "development-only Rust panics abort immediately instead of using static_c_abi.rs's nonreturning spin panic handler",
        "cargo_command": cargo_command,
        "cargo_profile_dev_debug": 0,
        "cargo_profile_dev_codegen_units": DEV_CODEGEN_UNITS,
        "c_allocator": c_allocator,
        "runtime_flags": list(flags),
        "cargo_stdout": file_record(stdout_path, "source-runtime Cargo JSON stream"),
        "cargo_stderr": file_record(stderr_path, "source-runtime Cargo diagnostics"),
        "rust_source": str(rust_source),
        "vendor": vendor,
        "source_runtime_artifacts": {name: file_record(path, f"source-built {name} rlib") for name, path in rlibs.items()},
        "source_runtime_rustc": source_runtime_rustc,
        "primary_rustc": primary,
        "allocator_rustc": allocator,
        "staticlib_closure": closure,
    }
    receipt_path = work / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    receipt_path.chmod(0o644)
    return archive


def audit_final_link(arguments: argparse.Namespace) -> None:
    receipt_path = physical(pathlib.Path(arguments.receipt), "source-runtime receipt")
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ClosureError("source-runtime receipt is invalid") from error
    if not isinstance(receipt, dict) or receipt.get("schema") != 1:
        fail("source-runtime receipt schema differs")
    archive_value = receipt.get("staticlib_closure", {}).get("archive", {}) if isinstance(receipt.get("staticlib_closure"), dict) else {}
    if not isinstance(archive_value, dict) or not isinstance(archive_value.get("path"), str):
        fail("source-runtime receipt lacks staticlib identity")
    archive = physical(pathlib.Path(archive_value["path"]), "receipt staticlib")
    if archive_value.get("sha256") != digest(archive):
        fail("receipt staticlib digest changed before final link audit")
    candidate = physical(pathlib.Path(arguments.candidate), "source-runtime candidate")
    link_map = physical(pathlib.Path(arguments.link_map), "source-runtime link map")
    trace = physical(pathlib.Path(arguments.trace), "source-runtime link trace")
    map_text = link_map.read_text(encoding="utf-8", errors="replace")
    trace_text = trace.read_text(encoding="utf-8", errors="replace")
    selected = sorted(set(re.findall(re.escape(str(archive)) + r"\(([^()]+)\)", map_text)))
    if not selected:
        fail("final link map does not identify selected source-runtime archive members")
    if FORBIDDEN_FINAL_SYMBOL.search(trace_text):
        fail("final link trace retains a Rust personality, panic runtime, or unwinder symbol")
    nm = subprocess.run(["nm", "-A", str(candidate)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, text=True, check=False)
    if nm.returncode != 0:
        fail(f"final candidate symbol audit failed: {nm.stderr}")
    if FORBIDDEN_FINAL_SYMBOL.search(nm.stdout):
        fail("final candidate retains a Rust personality, panic runtime, or unwinder symbol")
    links = receipt.setdefault("final_links", [])
    if not isinstance(links, list):
        fail("source-runtime receipt final link records are malformed")
    links.append({
        "label": arguments.label,
        "candidate": file_record(candidate, "source-runtime candidate"),
        "map": file_record(link_map, "source-runtime link map"),
        "trace": file_record(trace, "source-runtime link trace"),
        "selected_staticlib_members": selected,
    })
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    build_command = commands.add_parser("build", help="build and audit a source-runtime staticlib")
    build_command.add_argument("--work", required=True, help="new child of .work/x86_64")
    build_command.add_argument("--features", default="")
    build_command.add_argument("--release", action="store_true", help="build Cargo's release profile")
    build_command.add_argument("--relocation-model", choices=RELOCATION_MODELS, default="static")
    build_command.add_argument("--print-archive", action="store_true")
    build_command.epilog = "Arguments after `--` are passed to the crabc-libc rustc invocation only."
    final_link = commands.add_parser("audit-final-link", help="bind one C link to a source-runtime receipt")
    final_link.add_argument("--receipt", required=True)
    final_link.add_argument("--candidate", required=True)
    final_link.add_argument("--link-map", required=True)
    final_link.add_argument("--trace", required=True)
    final_link.add_argument("--label", required=True)
    return result


def main() -> int:
    argv = sys.argv[1:]
    rustc_arguments: list[str] = []
    if "--" in argv:
        separator = argv.index("--")
        argv, rustc_arguments = argv[:separator], argv[separator + 1:]
    arguments = parser().parse_args(argv)
    arguments.rustc_arguments = rustc_arguments
    if rustc_arguments and arguments.command != "build":
        print("ERROR: native static source runtime closure: only build accepts libc rustc arguments", file=sys.stderr)
        return 2
    try:
        if arguments.command == "build":
            archive = build(arguments)
            if arguments.print_archive:
                print(archive)
        else:
            audit_final_link(arguments)
    except ClosureError as error:
        print(f"ERROR: native static source runtime closure: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
