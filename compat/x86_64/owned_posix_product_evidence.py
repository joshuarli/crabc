#!/usr/bin/env python3
"""Validate one sealed link against its current owned x86 product.

The static and dynamic drivers deliberately write different receipt schemas.
This module is the narrow common consumer for POSIX evidence: it binds one
already-compiled workload object, or one explicitly ordered dynamic object
tuple, one output, and one receipt to the current physical product tree. It
does not build, run, or qualify a runtime.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
from typing import Any, Mapping, cast

import owned_dynamic_receipt as receipt_contract

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "compat/x86_64") not in sys.path:
    sys.path.insert(0, str(ROOT / "compat/x86_64"))
from scripts import native_build_tools
from scripts.check_symbols import rust_bitmap_symbol
from scripts.rust_toolchain import pinned_toolchain
import native_rustc
from native_runtime_profile import NativeRuntimeProfile
from native_arch import native_arch


ARCH = native_arch()["arch"]
TARGET = f"{ARCH}-unknown-linux-musl"
ARCH_LABEL = "x86-64" if ARCH == "x86_64" else ARCH
STATIC_FORMAT = f"crabc-{ARCH_LABEL}-sealed-static-driver-v1"
STATIC_PRODUCT_FORMAT = f"crabc-{ARCH_LABEL}-owned-static-sysroot-v1"
DYNAMIC_PRODUCT_FORMAT = f"crabc-{ARCH_LABEL}-owned-dynamic-sysroot-v1"
# A combined four-mode sysroot (scripts/build_x86_64_owned_combined_sysroot.py)
# embeds each product manifest at share/crabc/<product>/manifest.json. Product
# metadata may move only within share/crabc/; the static product's unlinked
# Scrt1.o yields to the dynamic PIE entry. The installed drivers apply the same
# rules before they run.
COMBINED_SYSROOT_FORMAT = f"crabc-{ARCH_LABEL}-owned-sysroot-v1"
PRODUCT_MANIFEST = "share/crabc/manifest.json"
PRODUCT_METADATA_PREFIX = "share/crabc/"
SOURCE_NATIVE_IMAGE_MANIFEST = ROOT / ("compat/x86_64/owned_resolver_alias_image_inputs_aarch64.json" if ARCH == "aarch64" else "compat/x86_64/owned_resolver_alias_image_inputs.json")
COMBINED_UNINSTALLED_PAYLOAD = {"static": frozenset({"usr/lib/Scrt1.o"}), "dynamic": frozenset()}
INTERPRETER = f"/lib/ld-crabc-{ARCH}.so.1"
NATIVE_ELF_MACHINE = 183 if ARCH == "aarch64" else 62
STATIC_DRIVER_STATUS = "planned-owned-static-product-seed-not-family-completion-not-public-support"
STATIC_CRT_OBJECTS = ("crt1.o", "Scrt1.o", "rcrt1.o", "crti.o", "crtn.o")
STATIC_REQUIRED = (
    "bin/crabc-cc",
    "share/crabc/native_runtime_profile.py",
    "usr/lib/crt1.o",
    "usr/lib/Scrt1.o",
    "usr/lib/rcrt1.o",
    "usr/lib/crti.o",
    "usr/lib/crtn.o",
    "usr/lib/libc.a",
    "usr/lib/libcrabc-builtins.a",
)
DYNAMIC_REQUIRED = (
    "bin/crabc-cc-dynamic",
    "share/crabc/crabc_cc_static.py",
    "share/crabc/native_runtime_profile.py",
    "share/crabc/crt.provenance.json",
    "share/crabc/loader.provenance.json",
    "share/crabc/owned_dynamic_receipt.py",
    "share/crabc/owned_dynamic_elf.py",
    "share/crabc/producer-tools.json",
    INTERPRETER.lstrip("/"),
    "usr/lib/crt1.o",
    "usr/lib/Scrt1.o",
    "usr/lib/crti.o",
    "usr/lib/crtn.o",
    "usr/lib/crabc-dynamic-attach.o",
    "usr/lib/libc.so",
    "usr/lib/libcrabc-builtins.a",
)
# These are the only installed files consumed by the finite syscall link
# receipts.  The static producer's ``copy_artifact`` normalization materializes
# every listed role as a non-executable regular file.  The dynamic producer
# uses that same normalization for objects and archives, then deliberately
# marks its final shared libc output executable.  Keep this source policy
# separate from both payload hashes and current/retained identity comparison:
# those detect mutation, while these exact values establish the allowed modes.
STATIC_LINK_INPUT_MODES = {
    "usr/lib/crt1.o": 0o644,
    "usr/lib/rcrt1.o": 0o644,
    "usr/lib/crti.o": 0o644,
    "usr/lib/crtn.o": 0o644,
    "usr/lib/libc.a": 0o644,
    "usr/lib/libcrabc-builtins.a": 0o644,
}
DYNAMIC_LINK_INPUT_MODES = {
    "usr/lib/crt1.o": 0o644,
    "usr/lib/Scrt1.o": 0o644,
    "usr/lib/crti.o": 0o644,
    "usr/lib/crtn.o": 0o644,
    "usr/lib/libc.so": 0o755,
    "usr/lib/libcrabc-builtins.a": 0o644,
    "usr/lib/crabc-dynamic-attach.o": 0o644,
}
LINKAGES = {
    "static": {"receipt_mode": "static-et-exec", "elf_type": "ET_EXEC", "readelf_type": "EXEC", "crt": "crt1.o"},
    "static-pie": {"receipt_mode": "static-pie", "elf_type": "ET_DYN", "readelf_type": "DYN", "crt": "rcrt1.o"},
    "pie": {"receipt_mode": "pie", "readelf_type": "DYN", "crt": "Scrt1.o"},
    "non-pie": {"receipt_mode": "exec", "readelf_type": "EXEC", "crt": "crt1.o"},
}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class ProductEvidenceError(RuntimeError):
    """A product, receipt, or inspected ELF cannot prove this one link."""


def _fail(message: str) -> None:
    raise ProductEvidenceError(message)


def _reject_symlink_components(path: Path, description: str) -> Path:
    """Return an absolute existing path only after checking lexical ancestry."""

    return Path(_symlink_free_spelling(path, description))


def _symlink_free_spelling(path: str | Path, description: str) -> str:
    if ".." in os.fspath(path).split("/"):
        _fail(f"{description} has lexical parent traversal: {path}")
    absolute = os.path.abspath(path)
    try:
        end = 0
        while end >= 0:
            end = absolute.find("/", end + 1)
            if stat.S_ISLNK(os.lstat(absolute if end < 0 else absolute[:end]).st_mode):
                _fail(f"{description} traverses a symlink: {path}")
    except OSError as error:
        raise ProductEvidenceError(f"{description} is unreadable: {path}") from error
    return absolute


def _physical_directory(path: Path, description: str) -> Path:
    absolute = _reject_symlink_components(path, description)
    try:
        if not stat.S_ISDIR(absolute.lstat().st_mode):
            _fail(f"{description} is not a physical directory: {path}")
    except OSError as error:
        raise ProductEvidenceError(f"{description} is unreadable: {path}") from error
    return absolute


def _physical_regular(path: Path, description: str) -> Path:
    absolute = _reject_symlink_components(path, description)
    try:
        if not stat.S_ISREG(absolute.lstat().st_mode):
            _fail(f"{description} is not a physical regular file: {path}")
    except OSError as error:
        raise ProductEvidenceError(f"{description} is unreadable: {path}") from error
    return absolute


def _physical_executable(path: Path, description: str) -> Path:
    """Require a physical regular executable, never merely named link input."""

    absolute = _physical_regular(path, description)
    try:
        if not absolute.lstat().st_mode & 0o111:
            _fail(f"{description} is not executable: {path}")
    except OSError as error:
        raise ProductEvidenceError(f"{description} is unreadable: {path}") from error
    return absolute


def _sha256(path: str | Path) -> str:
    spelling = _symlink_free_spelling(path, "hashed artifact")
    try:
        descriptor = os.open(spelling, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as error:
        raise ProductEvidenceError(f"cannot hash artifact: {path}") from error
    return _hash_open_regular(descriptor, str(path))


def semantic_link_trace(lines: list[str]) -> list[str]:
    if not all(isinstance(line, str) for line in lines):
        _fail("link trace is malformed")
    return [line.removeprefix("trace: ") for line in lines]


def native_compiler_tool_records() -> dict[str, dict[str, str]]:
    compiler = native_rustc.compiler_path()
    paths = {
        "rustc_wrapper": native_build_tools.KACHE,
        "linker": native_build_tools.MOLD,
        "cargo_linker": native_build_tools.CARGO_LINKER,
        "rustc": compiler,
    }
    records: dict[str, dict[str, str]] = {}
    for name, path in paths.items():
        physical = _physical_executable(path, f"native {name}")
        if physical != path:
            _fail(f"native {name} path is not physical")
        records[name] = {"path": str(path), "sha256": _sha256(path)}
    records["rustc"]["sysroot"] = str(compiler.parent.parent)
    _validate_compiler_records_against_source(records)
    return records


def native_compiler_tool_paths() -> dict[str, dict[str, str]]:
    compiler = Path("/opt/rustup/toolchains") / f"{pinned_toolchain(ROOT)}-{TARGET}/bin/rustc"
    return {
        "rustc_wrapper": {"path": str(native_build_tools.KACHE)},
        "linker": {"path": str(native_build_tools.MOLD)},
        "cargo_linker": {"path": str(native_build_tools.CARGO_LINKER)},
        "rustc": {"path": str(compiler), "sysroot": str(compiler.parent.parent)},
    }


def source_native_compiler_tool_records() -> dict[str, dict[str, str]]:
    paths = native_compiler_tool_paths()
    try:
        manifest = json.loads(SOURCE_NATIVE_IMAGE_MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProductEvidenceError("source-native image tool manifest is unreadable") from error
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, dict):
        _fail("source-native image tool manifest is malformed")
    records: dict[str, dict[str, str]] = {}
    for name, identity in paths.items():
        image_record = files.get(identity["path"])
        if (not isinstance(image_record, dict) or image_record.get("path") != identity["path"] or
                not isinstance(image_record.get("sha256"), str) or
                not SHA256.fullmatch(image_record["sha256"])):
            _fail(f"source-native image manifest omits {name}")
        records[name] = {"path": identity["path"], "sha256": image_record["sha256"]}
        if name == "rustc":
            records[name]["sysroot"] = identity["sysroot"]
    return records


def source_native_image_tool_record(path: str) -> dict[str, str]:
    if not isinstance(path, str) or not Path(path).is_absolute() or ".." in Path(path).parts:
        _fail("source-native image tool path is malformed")
    try:
        manifest = json.loads(SOURCE_NATIVE_IMAGE_MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ProductEvidenceError("source-native image tool manifest is unreadable") from error
    files = manifest.get("files") if isinstance(manifest, dict) else None
    value = files.get(path) if isinstance(files, dict) else None
    if (not isinstance(value, dict) or value.get("path") != path or
            not isinstance(value.get("sha256"), str) or not SHA256.fullmatch(value["sha256"])):
        _fail("source-native image manifest omits tool")
    return {"path": path, "sha256": value["sha256"]}


def _validate_compiler_records_against_source(records: dict[str, dict[str, str]]) -> None:
    expected = source_native_compiler_tool_records()
    for name, identity in expected.items():
        if records[name] != identity:
            _fail(f"native producer {name} identity differs from source image manifest")


def validate_native_compiler_tool_records(value: object) -> dict[str, dict[str, str]]:
    if not isinstance(value, dict):
        _fail("native producer tools are malformed")
    expected = source_native_compiler_tool_records()
    expected = {name: expected[name] for name in ("rustc_wrapper", "linker", "cargo_linker", "rustc")}
    for name, path_identity in expected.items():
        received = value.get(name)
        keys = ("path", "sha256", "sysroot") if name == "rustc" else ("path", "sha256")
        if (not isinstance(received, dict) or
                {key: received.get(key) for key in keys} != {key: path_identity[key] for key in keys}):
            _fail(f"native producer tools omit {name}")
    return {name: dict(value[name]) for name in expected}


def validate_current_native_compiler_tool_records(value: object) -> dict[str, dict[str, str]]:
    received = validate_native_compiler_tool_records(value)
    expected = native_compiler_tool_records()
    for name, identity in expected.items():
        keys = ("path", "sha256", "sysroot") if name == "rustc" else ("path", "sha256")
        if {key: received[name][key] for key in keys} != identity:
            _fail(f"native producer {name} identity differs")
    return expected


def validate_native_rustc_command(argv: object, producer_tools: object | None = None) -> list[str]:
    expected = (native_compiler_tool_records() if producer_tools is None else
                validate_native_compiler_tool_records(producer_tools))
    if not isinstance(argv, list) or not all(isinstance(argument, str) for argument in argv):
        _fail("native rustc argv is malformed")
    prefix = [expected["rustc_wrapper"]["path"], expected["rustc"]["path"]]
    if argv[:2] != prefix:
        _fail("native rustc argv does not use the sealed kache/rustc pair")
    linker_values: list[str] = []
    index = 2
    while index < len(argv):
        argument = argv[index]
        if argument == "-C":
            if index + 1 >= len(argv):
                _fail("native rustc argv has a dangling codegen option")
            value = argv[index + 1]
            index += 2
        elif argument.startswith("-C") and len(argument) > 2:
            value = argument[2:]
            index += 1
        else:
            index += 1
            continue
        name, separator, setting = value.partition("=")
        if name == "linker":
            if not separator:
                _fail("native rustc linker option has no path")
            linker_values.append(setting)
    if linker_values and linker_values != [expected["cargo_linker"]["path"]]:
        _fail("native rustc argv does not select the sealed mold GCC linker")
    return list(argv)


def retained_elf_facts(path: Path, *, machine_id: int = NATIVE_ELF_MACHINE) -> dict[str, object]:
    """Read the bounded ELF facts needed by command-free host replay.

    Native collection keeps its established ``readelf`` checks. A host cannot
    re-authorize a receipt by executing an ambient inspector, so retained-link
    replay parses the rehashed physical ELF bytes directly instead.
    """
    path = _physical_regular(path, "retained ELF artifact")
    try:
        data = path.read_bytes()
    except OSError as error:
        raise ProductEvidenceError(f"retained ELF artifact is unreadable: {path}") from error

    def part(offset: int, size: int) -> bytes:
        if type(offset) is not int or type(size) is not int or not (0 <= offset <= len(data) and 0 <= size <= len(data) - offset):
            _fail("retained ELF table escapes physical bytes")
        return data[offset:offset + size]

    def unpack(shape: str, offset: int) -> tuple[object, ...]:
        return struct.unpack(shape, part(offset, struct.calcsize(shape)))

    if part(0, 7) != b"\x7fELF\x02\x01\x01":
        _fail("retained ELF is not ELF64 little-endian")
    kind, machine, version, _entry, phoff, _shoff, _flags, ehsize, phsize, phnum, _shsize, _shnum, _shstrndx = unpack(
        "<HHIQQQIHHHHHH", 16
    )
    if machine != machine_id or version != 1 or ehsize != 64 or (phnum and phsize != 56):
        _fail("retained ELF architecture or header contract differs")
    if kind not in (2, 3) or phnum >= 65536:
        _fail("retained ELF type or table count differs")

    def cstring(blob: bytes, offset: int) -> str:
        if not 0 <= offset < len(blob) or b"\0" not in blob[offset:]:
            _fail("retained ELF string lacks a terminator")
        try:
            return blob[offset:blob.index(b"\0", offset)].decode("ascii")
        except UnicodeDecodeError as error:
            raise ProductEvidenceError("retained ELF string is not ASCII") from error

    interpreters: list[str] = []
    load_segments: list[tuple[int, int, int]] = []
    dynamic_segments: list[tuple[int, int, int]] = []
    for index in range(phnum):
        program = unpack("<IIQQQQQQ", phoff + index * phsize)
        ptype, _program_flags, offset, address, _paddr, size, memory_size, _align = program
        if ptype == 3:
            value = part(offset, size)
            if not value.endswith(b"\0") or value.count(b"\0") != 1:
                _fail("retained ELF interpreter is malformed")
            try:
                interpreters.append(value[:-1].decode("ascii"))
            except UnicodeDecodeError as error:
                raise ProductEvidenceError("retained ELF interpreter is not ASCII") from error
        elif ptype == 1:
            if memory_size < size:
                _fail("retained ELF load segment memory range differs")
            part(offset, size)
            load_segments.append((address, offset, size))
        elif ptype == 2:
            if memory_size < size or size == 0 or size % 16:
                _fail("retained ELF PT_DYNAMIC segment differs")
            part(offset, size)
            dynamic_segments.append((offset, address, size))

    if len(dynamic_segments) > 1:
        _fail("retained ELF has multiple PT_DYNAMIC segments")
    needed: list[str] = []
    runpaths: list[str] = []
    rpaths: list[str] = []
    sonames: list[str] = []
    textrel = False
    has_dynamic = len(dynamic_segments) == 1
    if has_dynamic:
        dynamic_offset, dynamic_address, dynamic_size = dynamic_segments[0]
        if dynamic_address + dynamic_size > (1 << 64):
            _fail("retained ELF PT_DYNAMIC virtual range escapes address space")
        dynamic_mappings: list[int] = []
        for load_address, load_offset, load_size in load_segments:
            if dynamic_address < load_address or dynamic_address - load_address > load_size:
                continue
            within_load = dynamic_address - load_address
            if dynamic_size > load_size - within_load:
                continue
            translated_offset = load_offset + within_load
            part(translated_offset, dynamic_size)
            dynamic_mappings.append(translated_offset)
        if len(dynamic_mappings) != 1 or dynamic_mappings[0] != dynamic_offset:
            _fail("retained ELF PT_DYNAMIC virtual mapping differs from its file offset")
        entries: list[tuple[int, int]] = []
        terminated = False
        for position in range(dynamic_offset, dynamic_offset + dynamic_size, 16):
            tag, value = unpack("<qQ", position)
            if terminated:
                if tag != 0 or value != 0:
                    _fail("retained ELF dynamic table has entries after its terminator")
                continue
            if tag == 0:
                if value != 0:
                    _fail("retained ELF dynamic table terminator differs")
                terminated = True
                continue
            entries.append((tag, value))
        if not terminated:
            _fail("retained ELF dynamic table has no terminator")

        string_addresses = [value for tag, value in entries if tag == 5]  # DT_STRTAB
        string_sizes = [value for tag, value in entries if tag == 10]  # DT_STRSZ
        if len(string_addresses) != 1 or len(string_sizes) != 1 or string_sizes[0] == 0:
            _fail("retained ELF dynamic string table differs")
        string_address, string_size = string_addresses[0], string_sizes[0]
        if string_address + string_size > (1 << 64):
            _fail("retained ELF dynamic string table escapes virtual bytes")
        string_mappings: list[bytes] = []
        for load_address, load_offset, load_size in load_segments:
            if string_address < load_address or string_address - load_address > load_size:
                continue
            within_load = string_address - load_address
            if string_size > load_size - within_load:
                continue
            string_mappings.append(part(load_offset + within_load, string_size))
        if len(string_mappings) != 1:
            _fail("retained ELF dynamic string table does not have one load mapping")
        strings = string_mappings[0]
        for tag, value in entries:
            if tag == 22 or (tag == 30 and value & 0x4):  # DT_TEXTREL or DT_FLAGS/DF_TEXTREL
                textrel = True
            elif tag in (1, 14, 15, 29):
                name = cstring(strings, value)
                {1: needed, 14: sonames, 15: rpaths, 29: runpaths}[tag].append(name)
    return {
        "type": kind,
        "machine": machine,
        "interpreters": interpreters,
        "dynamic": has_dynamic,
        "needed": needed,
        "runpaths": runpaths,
        "rpaths": rpaths,
        "sonames": sonames,
        "textrel": textrel,
    }


def _no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _json_object(path: Path, description: str) -> dict[str, Any]:
    path = _physical_regular(path, description)
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_object)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as error:
        raise ProductEvidenceError(f"{description} is not valid JSON: {path}") from error
    if not isinstance(value, dict):
        _fail(f"{description} must be a JSON object")
    # Python considers True == 1. JSON schema versions admit integers only;
    # a boolean must not pass the sealed product/receipt identity checks.
    if type(value.get("schema")) is not int:
        _fail(f"{description} schema must be an integer version")
    return value


def _require_keys(value: object, expected: set[str], description: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        _fail(f"{description} fields drifted")
    return value


def _require_digest(value: object, actual: str, description: str) -> None:
    if not isinstance(value, str) or SHA256.fullmatch(value) is None:
        _fail(f"{description} has an invalid SHA-256")
    if value != actual:
        _fail(f"{description} hash differs from the physical artifact")


def _relative_payload_path(value: object, description: str) -> str:
    if not isinstance(value, str):
        _fail(f"{description} has a non-string path")
    parts = [part for part in value.split("/") if part not in {"", "."}]
    if value.startswith("/") or not parts or ".." in parts:
        _fail(f"{description} has an unsafe payload path: {value}")
    return value


def _payload_files(value: object, description: str) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        _fail(f"{description} has no payload hashes")
    result: dict[str, str] = {}
    for relative, digest in value.items():
        relative = _relative_payload_path(relative, description)
        if not isinstance(digest, str) or SHA256.fullmatch(digest) is None:
            _fail(f"{description} has an invalid payload hash: {relative}")
        result[relative] = digest
    return result


def _hash_open_regular(descriptor: int, label: str) -> str:
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            _fail(f"hashed artifact is not a physical regular file: {label}")
        digest = hashlib.sha256()
        while block := os.read(descriptor, 1 << 16):
            digest.update(block)
    except OSError as error:
        raise ProductEvidenceError(f"cannot hash artifact: {label}") from error
    finally:
        os.close(descriptor)
    return digest.hexdigest()


def _validate_payload_tree(root: Path, files: Mapping[str, str], *, aliases: Mapping[str, str]) -> None:
    """Walk the tree through no-follow directory descriptors and bind its exact payload.

    Each child is opened relative to its already opened parent, so no entry
    is reached through a symlink and no path is resolved twice.
    """

    observed_files: dict[str, str] = {}
    observed_aliases: dict[str, str] = {}
    spelling = _symlink_free_spelling(root, "product payload root")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        pending = [("", os.open(spelling, flags | os.O_DIRECTORY))]
    except OSError as error:
        raise ProductEvidenceError(f"cannot enumerate product payload: {root}") from error
    try:
        while pending:
            directory, parent = pending.pop()
            try:
                with os.scandir(parent) as children:
                    entries = [(f"{directory}/{child.name}" if directory else child.name, child.name,
                                child.stat(follow_symlinks=False).st_mode) for child in children]
            except OSError as error:
                raise ProductEvidenceError(f"cannot enumerate product payload: {root}/{directory}") from error
            try:
                for relative, name, mode in entries:
                    if stat.S_ISLNK(mode):
                        try:
                            observed_aliases[relative] = os.readlink(name, dir_fd=parent)
                        except OSError as error:
                            raise ProductEvidenceError(f"cannot read product alias: {relative}") from error
                    elif stat.S_ISDIR(mode):
                        try:
                            pending.append((relative, os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)))
                        except OSError as error:
                            raise ProductEvidenceError(f"cannot enumerate product payload: {relative}") from error
                    elif stat.S_ISREG(mode):
                        if relative != "share/crabc/manifest.json":
                            try:
                                descriptor = os.open(name, flags | os.O_NONBLOCK, dir_fd=parent)
                            except OSError as error:
                                raise ProductEvidenceError(f"cannot hash artifact: {relative}") from error
                            observed_files[relative] = _hash_open_regular(descriptor, relative)
                    else:
                        _fail(f"product payload has a non-regular entry: {relative}")
            finally:
                os.close(parent)
    finally:
        for _, descriptor in pending:
            os.close(descriptor)
    if set(observed_files) != set(files):
        _fail("product payload roster differs from its manifest")
    if observed_aliases != dict(aliases):
        _fail("product alias roster differs from its manifest")
    for relative, expected in files.items():
        _require_digest(expected, observed_files[relative], f"product payload {relative}")


def _validate_link_input_modes(root: Path, expected: Mapping[str, int], label: str) -> None:
    """Require the finite link-input mode policy from this owner source.

    Product manifests bind payload bytes but intentionally do not define an
    executable permission policy.  The receipt must therefore not treat a
    retained copy, or a manifest resealed around that copy, as the origin of
    truth for these installed roles.
    """

    for relative, expected_mode in expected.items():
        artifact = _physical_regular(root / relative, f"{label} {relative}")
        observed_mode = stat.S_IMODE(artifact.stat().st_mode)
        if observed_mode != expected_mode:
            _fail(
                f"{label} source-bound mode differs: {relative} "
                f"({observed_mode:04o} != {expected_mode:04o})"
            )


def link_input_mode_projection() -> dict[str, dict[str, int]]:
    """Return the JSON-safe finite source-mode contract for receipt consumers."""

    return {"static": dict(STATIC_LINK_INPUT_MODES), "dynamic": dict(DYNAMIC_LINK_INPUT_MODES)}


def _product_manifest(root: Path, product: str, product_format: str) -> tuple[Path, dict[str, Any], dict | None]:
    """Return the tree manifest path, this product's manifest, and any combined record.

    For a combined tree the returned path is the combined manifest, which the
    installed drivers bind into every link receipt.
    """

    manifest_path = _physical_regular(root / PRODUCT_MANIFEST, f"{product} product manifest")
    manifest = _json_object(manifest_path, f"{product} product manifest")
    if manifest.get("format") != COMBINED_SYSROOT_FORMAT:
        return manifest_path, manifest, None
    products = manifest.get("products")
    record = products.get(product) if isinstance(products, dict) else None
    embedded = f"share/crabc/{product}/manifest.json"
    if (manifest.get("schema"), manifest.get("target")) != (1, TARGET) or not isinstance(record, dict) or (
        record.get("format"), record.get("manifest")
    ) != (product_format, embedded) or not isinstance(record.get("placements"), dict):
        _fail(f"combined sysroot does not embed the {product} product")
    embedded_manifest = _json_object(root / embedded, f"embedded {product} product manifest")
    other = "dynamic" if product == "static" else "static"
    other_manifest = _json_object(root / f"share/crabc/{other}/manifest.json", f"embedded {other} product manifest")
    if (manifest.get("hardening_profile") != embedded_manifest.get("hardening_profile")
            or manifest.get("hardening_profile") != other_manifest.get("hardening_profile")):
        _fail("combined product profiles differ")
    return manifest_path, embedded_manifest, manifest


def _validate_product_tree(root: Path, product: str, files: dict[str, str], aliases: Mapping[str, str],
                           combined: dict | None) -> dict[str, str]:
    """Require the exact installed tree and return its regular-file payload hashes.

    For a combined tree that is the whole combined roster, and each file of
    this product must also be installed unchanged at its own path.
    """

    if combined is None:
        _validate_payload_tree(root, files, aliases=aliases)
        return files
    installed = _payload_files(combined.get("files"), "combined sysroot manifest")
    links = combined.get("symlinks")
    if not isinstance(links, dict) or not set(aliases.items()) <= set(links.items()):
        _fail(f"combined sysroot aliases omit the {product} product aliases")
    try:
        profile = NativeRuntimeProfile(combined["hardening_profile"])
    except (KeyError, TypeError, ValueError):
        _fail("combined product has an invalid native runtime profile")
    if links != profile.aliases_for_architecture(ARCH) or combined.get("modes") != list(profile.combined_modes):
        _fail("combined sysroot aliases or modes differ from its profile")
    _validate_payload_tree(root, installed, aliases=links)
    placements = combined["products"][product]["placements"]
    for relative, expected in files.items():
        placed = placements.get(relative)
        if placed is None and relative in COMBINED_UNINSTALLED_PAYLOAD[product] and relative in placements:
            continue
        movable = (relative.startswith(PRODUCT_METADATA_PREFIX) and isinstance(placed, str)
                   and placed.startswith(PRODUCT_METADATA_PREFIX))
        if placed != relative and not movable:
            _fail(f"combined sysroot moved {product} payload: {relative}")
        if installed.get(placed) != expected:
            _fail(f"combined sysroot does not install {product} payload unchanged: {relative}")
    return installed


def _validate_static_product_uncached(root: Path) -> tuple[Path, dict[str, str]]:
    manifest_path, manifest, combined = _product_manifest(root, "static", STATIC_PRODUCT_FORMAT)
    if (manifest.get("schema"), manifest.get("format"), manifest.get("target")) != (1, STATIC_PRODUCT_FORMAT, TARGET):
        _fail("static product manifest has the wrong product identity")
    try:
        hardening_profile = NativeRuntimeProfile(manifest["hardening_profile"])
    except (KeyError, TypeError, ValueError):
        _fail("static product has an invalid native runtime profile")
    validate_native_compiler_tool_records(manifest.get("producer_tools"))
    installed = manifest.get("installed")
    if not isinstance(installed, dict):
        _fail("static product manifest lacks its installed record")
    expected_installed = {
        "headers": "usr/include",
        "crt_objects": [f"usr/lib/{name}" for name in STATIC_CRT_OBJECTS],
        "static_libc": "usr/lib/libc.a",
        "bounded_compiler_helpers": "usr/lib/libcrabc-builtins.a",
        "sealed_static_driver": "bin/crabc-cc",
    }
    if any(installed.get(key) != expected for key, expected in expected_installed.items()):
        _fail("static product installed record drifted")
    driver = manifest.get("sealed_static_driver")
    if not isinstance(driver, dict) or (
        driver.get("format"), driver.get("path"), driver.get("status")
    ) != (STATIC_FORMAT, "bin/crabc-cc", STATIC_DRIVER_STATUS):
        _fail("static product sealed driver record drifted")
    modes = hardening_profile.static_modes
    if driver.get("modes") != modes:
        _fail("static product sealed driver modes drifted")
    files = _payload_files(installed.get("files"), "static product manifest")
    receipt = "share/crabc/crt.provenance.json"
    if receipt not in files:
        _fail("static product omits CRT provenance")
    missing = sorted(set(STATIC_REQUIRED) - set(files))
    if missing:
        _fail(f"static product manifest omits required runtime payload: {missing[0]}")
    _physical_executable(root / "bin/crabc-cc", "static product sealed driver")
    _physical_directory(root / "usr/include", "static product headers")
    files = _validate_product_tree(root, "static", files, {}, combined)
    if combined is not None:
        receipt = combined["products"]["static"]["placements"][receipt]
    import crabc_cc_static
    try:
        crabc_cc_static.validate_crt_provenance(root, receipt, hardening_profile)
    except crabc_cc_static.DriverError as error:
        raise ProductEvidenceError(str(error)) from error
    _validate_link_input_modes(root, STATIC_LINK_INPUT_MODES, "static link input")
    return manifest_path, files


def _validate_dynamic_product_uncached(root: Path) -> tuple[Path, dict[str, str]]:
    manifest_path, manifest, combined = _product_manifest(root, "dynamic", DYNAMIC_PRODUCT_FORMAT)
    try:
        profile = NativeRuntimeProfile(manifest["hardening_profile"])
    except (KeyError, TypeError, ValueError):
        _fail("dynamic product has an invalid native runtime profile")
    aliases = profile.aliases_for_architecture(ARCH)
    if (manifest.get("schema"), manifest.get("format"), manifest.get("target"), manifest.get("symlinks")) != (
        1, DYNAMIC_PRODUCT_FORMAT, TARGET, aliases
    ):
        _fail("dynamic product manifest has the wrong product identity")
    tool_relative = "share/crabc/producer-tools.json"
    if combined is not None:
        product_records = combined.get("products")
        dynamic_record = product_records.get("dynamic") if isinstance(product_records, dict) else None
        placements = dynamic_record.get("placements") if isinstance(dynamic_record, dict) else None
        placed = placements.get(tool_relative) if isinstance(placements, dict) else None
        if not isinstance(placed, str):
            _fail("combined dynamic product omits retained producer tools")
        tool_relative = placed
    tools_path = _physical_regular(root / tool_relative, "dynamic producer tools")
    validate_native_compiler_tool_records(_json_object(tools_path, "dynamic producer tools"))
    if manifest.get("build_profile") == "debug":
        source = manifest.get("source_sha256")
        if type(source) is not str or re.fullmatch(r"[0-9a-f]{64}", source) is None:
            _fail("debug dynamic product source digest is invalid")
    files = _payload_files(manifest.get("files"), "dynamic product manifest")
    interpreter = profile.interpreter if ARCH == "x86_64" else ("/lib/ld-crabc-aarch64-hardened.so.1" if profile is NativeRuntimeProfile.HARDENED else INTERPRETER)
    required = (set(DYNAMIC_REQUIRED) - {INTERPRETER.lstrip("/")}) | {interpreter.lstrip("/")}
    missing = sorted(required - set(files))
    if missing:
        _fail(f"dynamic product manifest omits required runtime payload: {missing[0]}")
    _physical_executable(root / "bin/crabc-cc-dynamic", "dynamic product sealed driver")
    _physical_regular(
        root / "share/crabc/crabc_cc_static.py", "dynamic product shared static helper"
    )
    _physical_directory(root / "usr/include", "dynamic product headers")
    files = _validate_product_tree(root, "dynamic", files, aliases, combined)
    receipt = "share/crabc/crt.provenance.json"
    if combined is not None:
        receipt = combined["products"]["dynamic"]["placements"][receipt]
    import crabc_cc_static
    try:
        crabc_cc_static.validate_crt_provenance(root, receipt, profile, "Scrt1.o")
    except crabc_cc_static.DriverError as error:
        raise ProductEvidenceError(str(error)) from error
    loader_receipt = "share/crabc/loader.provenance.json"
    if combined is not None:
        loader_receipt = combined["products"]["dynamic"]["placements"][loader_receipt]
    import crabc_cc_owned_dynamic
    try:
        crabc_cc_owned_dynamic.validate_loader_provenance(root, loader_receipt,
                                                         crabc_cc_owned_dynamic.shared.NativeRuntimeProfile(profile.value),
                                                         manifest.get("build_profile"), architecture=ARCH)
    except crabc_cc_static.DriverError as error:
        raise ProductEvidenceError(str(error)) from error
    _validate_link_input_modes(root, DYNAMIC_LINK_INPUT_MODES, "dynamic link input")
    return manifest_path, files


_product_validation_cache: ContextVar[tuple[frozenset[Path], dict] | None] = ContextVar(
    "product_validation_cache", default=None,
)


@contextmanager
def _reuse_product_validations(products: set[Path]):
    """Reuse authenticated physical products between the caller's full tree checks.

    The caller must snapshot these exact trees before entering and rehash them
    after leaving, before accepting any result. Each reader pass needs a fresh
    scope; independent readers retain full validation outside the scope.
    """
    token = _product_validation_cache.set((frozenset(products), {}))
    try:
        yield
    finally:
        _product_validation_cache.reset(token)


def _validated_product(root: Path, kind: str, validate) -> tuple[Path, dict[str, str]]:
    state = _product_validation_cache.get()
    if state is None or root not in state[0]:
        return validate(root)
    cache = state[1]
    key = (root, kind)
    if key not in cache:
        manifest, files = validate(root)
        paths = [manifest]
        embedded = root / f"share/crabc/{kind}/manifest.json"
        if embedded.is_file():
            paths.append(embedded)
        cache[key] = (manifest, files, {path: _sha256(path) for path in paths})
    manifest, files, manifests = cache[key]
    if any(_sha256(path) != digest for path, digest in manifests.items()):
        _fail(f"cached {kind} product manifest changed")
    return manifest, files.copy()


def _allocator_elf_symbols(data: bytes) -> tuple[set[str], set[str], set[str]]:
    def part(offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
            _fail("allocator ELF section escapes artifact")
        return data[offset:offset + size]

    if part(0, 7) != b"\x7fELF\x02\x01\x01":
        _fail("allocator artifact is not ELF64 little-endian")
    header = struct.unpack("<HHIQQQIHHHHHH", part(16, 48))
    if header[1] != NATIVE_ELF_MACHINE or header[2] != 1 or header[7] != 64:
        _fail("allocator ELF architecture or header differs")
    offset, size, count = header[5], header[10], header[11]
    if size != 64 or count == 0:
        _fail("allocator ELF has no supported section table")
    sections = [struct.unpack("<IIQQQQIIQQ", part(offset + index * size, size)) for index in range(count)]
    symbols: set[str] = set()
    definitions: set[str] = set()
    external_definitions: set[str] = set()
    found_symtab = False
    for section in sections:
        _, kind, _, _, table_offset, table_size, link, _, _, entry_size = section
        if kind not in (2, 11):
            continue
        found_symtab |= kind == 2
        if link >= count or sections[link][1] != 3 or entry_size != 24 or table_size % entry_size:
            _fail("allocator ELF symbol table differs")
        strings = part(sections[link][4], sections[link][5])
        table = part(table_offset, table_size)
        for entry in range(0, len(table), entry_size):
            name_offset, info, _, section_index, _, _ = struct.unpack_from("<IBBHQQ", table, entry)
            if not name_offset or info & 15 in (3, 4):
                continue
            if section_index == 0xffff or name_offset >= len(strings):
                _fail("allocator ELF symbol identity differs")
            end = strings.find(b"\0", name_offset)
            if end < 0:
                _fail("allocator ELF symbol name is unterminated")
            name = strings[name_offset:end].decode("latin-1")
            symbols.add(name)
            if section_index:
                definitions.add(name)
                if info >> 4 in (1, 2, 10):
                    external_definitions.add(name)
    if not found_symtab:
        _fail("allocator ELF lacks a complete symbol table")
    return symbols, definitions, external_definitions


def _allocator_file_data(path: Path) -> bytes:
    try:
        return _physical_regular(path, "allocator artifact").read_bytes()
    except OSError as error:
        raise ProductEvidenceError(f"allocator artifact is unreadable: {path}") from error


def _audit_bitmap_symbols(archive: Path) -> None:
    data = _allocator_file_data(archive)
    if not data.startswith(b"!<arch>\n"):
        _fail("bitmap archive format differs")
    offset = 8
    symbols: set[str] = set()
    external_definitions: set[str] = set()
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            _fail("bitmap archive member header differs")
        try:
            size = int(header[48:58])
        except ValueError as error:
            raise ProductEvidenceError("bitmap archive member size differs") from error
        start = offset + 60
        if size < 0 or size > len(data) - start:
            _fail("bitmap archive member escapes artifact")
        name = header[:16].strip()
        payload = data[start:start + size]
        if name.startswith(b"#1/"):
            try:
                name_size = int(name[3:])
            except ValueError as error:
                raise ProductEvidenceError("bitmap archive member name differs") from error
            if name_size < 0 or name_size > len(payload):
                _fail("bitmap archive member name escapes artifact")
            payload = payload[name_size:]
        if name not in (b"/", b"//", b"/SYM64/"):
            member_symbols, _, member_external = _allocator_elf_symbols(payload)
            symbols.update(member_symbols)
            external_definitions.update(member_external)
        offset = start + size + size % 2
    if offset != len(data):
        _fail("bitmap archive padding differs")
    if (any(name.startswith(("mi_", "_mi_")) or (name.startswith("_R") and "crabc_mimalloc" in name)
            for name in symbols)
            or not any(rust_bitmap_symbol(name) for name in external_definitions)):
        _fail("bitmap archive allocator symbols differ")


def _validate_bitmap_product(root: Path, manifest: dict, combined: dict | None) -> None:
    import crabc_cc_static
    receipt = "share/crabc/libc-static.provenance.json"
    if combined is not None:
        receipt = combined["products"]["static"]["placements"].get(receipt)
    if not isinstance(receipt, str):
        if manifest.get("allocator_backend") == "bitmap" or manifest.get("build_profile") == "debug":
            _fail("bitmap provenance placement is missing")
    else:
        try:
            crabc_cc_static.validate_bitmap_provenance(root, manifest, receipt)
        except (crabc_cc_static.DriverError, OSError) as error:
            raise ProductEvidenceError(str(error)) from error
    if manifest.get("allocator_backend") == "bitmap":
        cache_state = _product_validation_cache.get()
        key = (root, "static-allocator-symbols")
        identity = manifest["installed"]["files"]["usr/lib/libc.a"]
        if cache_state is None or root not in cache_state[0] or cache_state[1].get(key) != identity:
            _audit_bitmap_symbols(root / "usr/lib/libc.a")
            if cache_state is not None and root in cache_state[0]:
                cache_state[1][key] = identity


def _validate_static_product(root: Path) -> tuple[Path, dict[str, str]]:
    result = _validated_product(root, "static", _validate_static_product_uncached)
    _, manifest, combined = _product_manifest(root, "static", STATIC_PRODUCT_FORMAT)
    _validate_bitmap_product(root, manifest, combined)
    return result


def _validate_dynamic_product(root: Path) -> tuple[Path, dict[str, str]]:
    result = _validated_product(root, "dynamic", _validate_dynamic_product_uncached)
    _, manifest, combined = _product_manifest(root, "dynamic", DYNAMIC_PRODUCT_FORMAT)
    _validate_dynamic_allocator(root, manifest, combined)
    return result


def _dynamic_allocator_symbols(library: Path) -> tuple[set[str], set[str]]:
    symbols, definitions, _ = _allocator_elf_symbols(_allocator_file_data(library))
    return symbols, definitions


def _audit_dynamic_bitmap_symbols(library: Path) -> None:
    symbols, definitions = _dynamic_allocator_symbols(library)
    if (any(name.startswith(("mi_", "_mi_")) or "crabc_mimalloc" in name for name in symbols)
            or not any(rust_bitmap_symbol(name) for name in definitions)):
        _fail("dynamic bitmap allocator symbols differ")


def _reject_unclaimed_bitmap_symbols(library: Path) -> None:
    symbols, _ = _dynamic_allocator_symbols(library)
    if any(rust_bitmap_symbol(name) for name in symbols):
        _fail("dynamic library contains an unclaimed bitmap allocator")


class AllocatorBackend(str, Enum):
    ACCEPTED_C = "accepted-" "c"
    PINNED_C_EVIDENCE = "pinned-c-evidence"
    NATIVE_SHADOW = "native-shadow"
    NATIVE = "native"
    BITMAP = "bitmap"


@dataclass(frozen=True)
class DynamicAllocatorRecord:
    backend: AllocatorBackend | None = None
    audit: bool | None = None
    schema: str | None = None
    payload: dict[str, str] | None = None
    accepted_null: bool = False
    flags_empty: bool = False
    bitmap_hidden: bool = False
    bitmap_selected: bool = False
    native_unselected: bool = False
    bitmap_native_path: bool = False

    @property
    def claims_bitmap(self) -> bool:
        return (self.backend == AllocatorBackend.BITMAP or self.bitmap_selected
                or self.bitmap_native_path or self.bitmap_hidden)


def _dynamic_allocator_record(path: Path) -> DynamicAllocatorRecord:
    try:
        value = json.loads(_physical_regular(path, "dynamic allocator record").read_text(),
                           object_pairs_hook=_no_duplicate_object)
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise ProductEvidenceError("dynamic allocator record is not valid JSON") from error
    if not isinstance(value, dict):
        _fail("dynamic allocator record is not an object")
    graph = value.get("dependency_graph")
    native = value.get("native_allocator")
    backend = None
    if "allocator_backend" in value:
        try:
            backend = AllocatorBackend(value["allocator_backend"])
        except (ValueError, TypeError) as error:
            raise ProductEvidenceError("invalid dynamic allocator backend") from error
    audit = value.get("allocator_lifecycle_test_audit")
    schema = value.get("schema")
    payload = value.get("payload_files")
    if (("allocator_lifecycle_test_audit" in value and type(audit) is not bool)
            or ("schema" in value and type(schema) is not str)
            or ("payload_files" in value and (not isinstance(payload, dict)
                or any(type(k) is not str or type(v) is not str for k, v in payload.items())))):
        _fail("invalid dynamic allocator record fields")
    return DynamicAllocatorRecord(
        backend=backend, audit=audit, schema=schema, payload=payload,
        accepted_null="accepted_allocator" in value and value["accepted_allocator"] is None,
        flags_empty=value.get("allocator_flags") == [],
        bitmap_hidden=value.get("shared_mimalloc_hidden_exports") == {"status": "not-selected-bitmap"},
        bitmap_selected=isinstance(graph, dict) and graph.get("bitmap_allocator_selected") is True,
        native_unselected=isinstance(graph, dict) and graph.get("native_allocator_selected") is False,
        bitmap_native_path=isinstance(native, dict) and native.get("path") == "crabc-allocator/PROVENANCE.md",
    )


def _audit_dynamic_provider(root: Path, files: dict[str, str], bitmap: bool) -> None:
    library = root / "usr/lib/libc.so"
    if files.get("usr/lib/libc.so") != _sha256(library):
        _fail("dynamic allocator library changed")
    cache_state = _product_validation_cache.get()
    key = (root, "dynamic-allocator-symbols")
    identity = (files["usr/lib/libc.so"], bitmap)
    if cache_state is None or root not in cache_state[0] or cache_state[1].get(key) != identity:
        if bitmap:
            _audit_dynamic_bitmap_symbols(library)
        else:
            _reject_unclaimed_bitmap_symbols(library)
        if cache_state is not None and root in cache_state[0]:
            cache_state[1][key] = identity


def _validate_dynamic_allocator(root: Path, manifest: dict, combined: dict | None) -> None:
    files = _payload_files(manifest.get("files"), "dynamic product manifest")
    state_name = "share/crabc/dynamic-product-state.json"
    provenance_name = "share/crabc/libc-shared.provenance.json"
    tools_name = "share/crabc/producer-tools.json"
    paths = {}
    for name in (state_name, provenance_name, tools_name):
        if name in files:
            path = _dynamic_metadata_path(root, combined, name)
            if _sha256(path) != files[name]:
                _fail(f"dynamic allocator metadata changed: {name}")
            paths[name] = path
    provenance = (_dynamic_allocator_record(paths[provenance_name])
                  if provenance_name in paths else DynamicAllocatorRecord())
    if state_name not in paths:
        if manifest.get("build_profile") == "debug" or provenance.claims_bitmap:
            _fail("dynamic bitmap state is missing")
        _audit_dynamic_provider(root, files, False)
        return
    state = _dynamic_allocator_record(paths[state_name])
    bitmap_claim = state.claims_bitmap or provenance.claims_bitmap
    if manifest.get("build_profile") == "debug":
        if provenance_name not in paths:
            _fail("debug bitmap provenance is missing")
        try:
            state_value, receipt = [json.loads(paths[name].read_text(), object_pairs_hook=_no_duplicate_object)
                                    for name in (state_name, provenance_name)]
        except (OSError, UnicodeDecodeError, ValueError) as error:
            raise ProductEvidenceError("debug dynamic bitmap metadata is invalid") from error
        runtime = receipt.get("source_runtime")
        if (set(state_value) != {"build_profile", "allocator_backend", "allocator_lifecycle_test_audit", "status"}
                or state_value.get("build_profile") != "debug" or state_value.get("status") != "materialized-unqualified"
                or state.backend != AllocatorBackend.BITMAP or state.audit is not False
                or receipt.get("build_profile") != "debug" or provenance.backend != AllocatorBackend.BITMAP
                or provenance.audit is not False or not provenance.accepted_null or not provenance.bitmap_hidden
                or not isinstance(runtime, dict) or runtime.get("features") != "x86-owned-dynamic-runtime"
                or runtime.get("cargo_profile") != "dev" or runtime.get("c_allocator", False) is not None):
            _fail("debug dynamic bitmap provider provenance differs")
        profile = NativeRuntimeProfile(manifest["hardening_profile"])
        interpreter = profile.interpreter.lstrip("/")
        if files.get("usr/lib/libc.so") != files.get(interpreter):
            _fail("debug dynamic bitmap loader differs from libc")
        _audit_dynamic_provider(root, files, True)
        return
    release_state = (manifest.get("build_profile") == "release"
                     and state.schema == "crabc.x86_64-owned-dynamic-materialization/v1"
                     and provenance_name in paths)
    if not bitmap_claim and not release_state:
        _audit_dynamic_provider(root, files, False)
        return
    if not bitmap_claim and (state.backend is None or state.audit is None
            or provenance.backend is None or provenance.audit is None
            or state.backend != provenance.backend or state.audit is not provenance.audit):
        _fail("dynamic allocator provider provenance differs")
    if bitmap_claim and (manifest.get("build_profile") != "release"
            or state.schema != "crabc.x86_64-owned-dynamic-materialization/v1"
            or state.backend != AllocatorBackend.BITMAP
            or state.audit is not False
            or provenance.backend != AllocatorBackend.BITMAP
            or provenance.audit is not False
            or not provenance.accepted_null
            or not provenance.flags_empty
            or not provenance.bitmap_hidden or not provenance.bitmap_selected or not provenance.native_unselected):
        _fail("dynamic bitmap provider provenance differs")
    payload = state.payload
    profile = NativeRuntimeProfile(manifest["hardening_profile"])
    interpreter = profile.interpreter if ARCH == "x86_64" else ("/lib/ld-crabc-aarch64-hardened.so.1" if profile is NativeRuntimeProfile.HARDENED else INTERPRETER)
    for name in ("usr/lib/libc.so", interpreter.lstrip("/"), provenance_name, tools_name):
        if not isinstance(payload, dict) or name not in files or payload.get(name) != files[name]:
            _fail(f"dynamic bitmap state does not bind payload: {name}")
        path = _dynamic_metadata_path(root, combined, name) if name.startswith(PRODUCT_METADATA_PREFIX) else root / name
        if _sha256(path) != files[name]:
            _fail(f"dynamic bitmap payload changed: {name}")
    if bitmap_claim and files["usr/lib/libc.so"] != files[interpreter.lstrip("/")]:
        _fail("dynamic bitmap loader differs from libc")
    _audit_dynamic_provider(root, files, bitmap_claim)


def _validate_static_link_mode(root: Path, linkage: str) -> None:
    _, manifest, _ = _product_manifest(root, "static", STATIC_PRODUCT_FORMAT)
    mode = "static-et-exec" if linkage == "static" else "static-pie"
    if mode not in {item["id"] for item in manifest["sealed_static_driver"]["modes"]}:
        _fail("static link mode differs from product profile")


def _dynamic_profile(root: Path, linkage: str) -> NativeRuntimeProfile:
    _, manifest, _ = _product_manifest(root, "dynamic", DYNAMIC_PRODUCT_FORMAT)
    try:
        profile = NativeRuntimeProfile(manifest["hardening_profile"])
    except (KeyError, TypeError, ValueError):
        _fail("dynamic product has an invalid native runtime profile")
    if profile is NativeRuntimeProfile.HARDENED and linkage != "pie":
        _fail("dynamic link mode differs from product profile")
    return profile


def _dynamic_metadata_path(root: Path, combined: dict | None, relative: str) -> Path:
    if combined is not None:
        relative = _relative_payload_path(combined["products"]["dynamic"]["placements"].get(relative),
                                          "combined dynamic metadata")
    return root / relative



def validate_dynamic_product_source(root: Path, source_sha256: str) -> None:
    _validate_dynamic_product(root)
    _, manifest, combined = _product_manifest(root, "dynamic", DYNAMIC_PRODUCT_FORMAT)
    if manifest.get("build_profile") == "debug":
        validate_debug_product_source(root, source_sha256)
        return
    if manifest.get("build_profile") != "release":
        _fail("dynamic product build profile differs")
    try:
        state = json.loads(_physical_regular(_dynamic_metadata_path(root, combined, "share/crabc/dynamic-product-state.json"),
                                            "dynamic materialization state").read_text(),
                           object_pairs_hook=_no_duplicate_object)
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise ProductEvidenceError("dynamic product source state is not valid JSON") from error
    if type(state) is not dict or state.get("schema") != "crabc.x86_64-owned-dynamic-materialization/v1":
        _fail("dynamic product source state schema differs")
    if state.get("source_sha256") != source_sha256:
        _fail("dynamic product source differs from current checkout")


def validate_debug_product_source(root: Path, source_sha256: str) -> None:
    """Bind an unqualified debug product to live source, without release claims.

    The debug producer seals source content in its manifest because its four
    state fields describe backend selection only. Payload validation must run
    first, so both state and provenance are already bound to installed bytes.
    """
    _, manifest, combined = _product_manifest(root, "dynamic", DYNAMIC_PRODUCT_FORMAT)
    if manifest.get("build_profile") != "debug":
        _fail("dynamic product debug profile differs")
    recorded_source = manifest.get("source_sha256")
    if type(recorded_source) is not str or re.fullmatch(r"[0-9a-f]{64}", recorded_source) is None:
        _fail("dynamic product source digest is invalid")
    if recorded_source != source_sha256:
        _fail("dynamic product source differs from current checkout")
    try:
        state, provenance = [json.loads(_physical_regular(_dynamic_metadata_path(root, combined, name), "debug dynamic metadata").read_text(),
                                       object_pairs_hook=_no_duplicate_object)
                             for name in ("share/crabc/dynamic-product-state.json",
                                          "share/crabc/libc-shared.provenance.json")]
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise ProductEvidenceError("debug dynamic metadata is not valid JSON") from error
    expected = {"build_profile", "allocator_backend", "allocator_lifecycle_test_audit", "status"}
    if (type(state) is not dict or set(state) != expected
            or state["build_profile"] != "debug" or state["status"] != "materialized-unqualified"
            or type(state["allocator_backend"]) is not str
            or state["allocator_backend"] not in {"bitmap"}
            or type(state["allocator_lifecycle_test_audit"]) is not bool):
        _fail("debug dynamic product state differs")
    if (type(provenance) is not dict or provenance.get("build_profile") != "debug"
            or provenance.get("allocator_backend") != state["allocator_backend"]
            or provenance.get("allocator_lifecycle_test_audit") is not state["allocator_lifecycle_test_audit"]):
        _fail("debug dynamic product provenance differs")


def _recorded_file(value: object, receipt: Path, description: str) -> Path:
    if not isinstance(value, str) or not value:
        _fail(f"{description} has no path")
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = receipt.parent / candidate
    return _physical_regular(candidate, description)


def _check_file_record(value: object, receipt: Path, expected: Path, description: str) -> None:
    record = _require_keys(value, {"path", "sha256"}, description)
    recorded = _recorded_file(record["path"], receipt, description)
    if recorded != expected:
        _fail(f"{description} path differs from this evidence invocation")
    _require_digest(record["sha256"], _sha256(expected), description)


def _check_linker(value: object, receipt: Path) -> str:
    record = _require_keys(value, {"path", "sha256"}, "resolved linker")
    if ARCH == "aarch64":
        expected = source_native_compiler_tool_records()["linker"]
        if record != expected:
            _fail("resolved linker differs from source image manifest")
        return expected["path"]
    linker = _recorded_file(record["path"], receipt, "resolved linker")
    if linker != native_build_tools.MOLD:
        _fail("resolved linker is not the pinned mold")
    _physical_executable(linker, "resolved linker")
    if record["path"] != str(linker):
        _fail("resolved linker path is not physical")
    _require_digest(record["sha256"], _sha256(linker), "resolved linker")
    return str(linker)


def _static_link_plan(root: Path, linkage: str) -> list[str]:
    mode = LINKAGES[linkage]
    library = root / "usr/lib"
    return [
        Path(native_build_tools.MOLD).name, "-static", *(["-pie"] if linkage == "static-pie" else []),
        "--no-dynamic-linker", "--no-undefined", "--eh-frame-hdr", "--gc-sections", "-z", "relro", "-z", "now",
        "-e", "_start", str(library / mode["crt"]), str(library / "crti.o"),
        "<application-objects>", *(["--start-group"] if ARCH == "aarch64" else []), str(library / "libc.a"), str(library / "libcrabc-builtins.a"), *(["--end-group"] if ARCH == "aarch64" else []),
        str(library / "crtn.o"), "-o", "<output>",
    ]


def _declared_static_inputs(contract: list[str], workload: str) -> tuple[set[str], str, set[str]]:
    """Classify the sealed static link contract's inputs as LLD traces them.

    Direct objects (the CRT objects and the application) are always loaded.
    LLD traces an archive only when it extracts a member: `libc.a` always
    does, since it defines the CRT entry's startup target, while every other
    declared archive (the compiler-helper archive) is admitted but
    conditional. A Rust-only native-shadow `libc.a` references no helper, so
    a helper-free application extracts nothing from it.
    """
    inputs = [item for item in contract[contract.index("_start") + 1:contract.index("-o")]
              if item not in {"--start-group", "--end-group"}]
    direct = {workload if item == "<application-objects>" else item
              for item in inputs if not item.endswith(".a") and item not in {"--start-group", "--end-group"}}
    archives = [item for item in inputs if item.endswith(".a")]
    libc = next((item for item in archives if Path(item).name == "libc.a"), None)
    if libc is None:
        _fail("static link contract declares no libc archive")
    return direct, libc, set(archives) - {libc}


def _check_static_trace_lines(lines: list[str], contract: list[str], workload: str,
                              description: str) -> None:
    direct, libc, conditional = _declared_static_inputs(contract, workload)
    archives = {libc, *conditional}
    seen: set[str] = set()
    for line in semantic_link_trace(lines):
        if not line:
            continue
        if line in direct:
            seen.add(line)
            continue
        archive = next((archive for archive in archives
                        if line == archive or (line.startswith(archive + "(") and line.endswith(")"))), None)
        if archive is None:
            _fail(f"{description} names an unowned input: {line}")
        seen.add(archive)
    missing = sorted((direct | {libc}) - seen)
    if missing:
        _fail(f"{description} omits an owned input: {missing[0]}")


def _validate_static_trace(trace: Path, root: Path, workload: Path, linkage: str) -> None:
    try:
        lines = trace.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ProductEvidenceError(f"static link trace is unreadable: {trace}") from error
    _check_static_trace_lines(lines, _static_link_plan(root, linkage), str(workload), "static link trace")


def _validate_static_receipt(
    root: Path, workload: Path, executable: Path, receipt: Path, linkage: str,
) -> str:
    record = _json_object(receipt, "static link receipt")
    expected_keys = {"schema", "format", "target", "mode", "resolved_linker", "owned_link_contract", "input_receipts", "output", "map", "trace"}
    _require_keys(record, expected_keys, "static link receipt")
    mode = LINKAGES[linkage]
    if (record["schema"], record["format"], record["target"]) != (1, STATIC_FORMAT, TARGET):
        _fail("static link receipt has the wrong sealed driver identity")
    if record["mode"] != {
        "id": mode["receipt_mode"], "elf_type": mode["elf_type"], "crt_object": mode["crt"], "interpreter": "absent",
    }:
        _fail("static link receipt mode differs from the requested linkage")
    _check_linker(record["resolved_linker"], receipt)
    if record["owned_link_contract"] != _static_link_plan(root, linkage):
        _fail("static link receipt sealed link contract differs from the current product")
    inputs = record["input_receipts"]
    if not isinstance(inputs, list) or len(inputs) != 6:
        _fail("static link receipt has the wrong input roster")
    library = root / "usr/lib"
    expected_inputs = (
        ("crt-entry", "usr/lib/" + str(mode["crt"]), library / str(mode["crt"])),
        ("crt-prologue", "usr/lib/crti.o", library / "crti.o"),
        ("libc", "usr/lib/libc.a", library / "libc.a"),
        ("builtins", "usr/lib/libcrabc-builtins.a", library / "libcrabc-builtins.a"),
        ("crt-epilogue", "usr/lib/crtn.o", library / "crtn.o"),
        ("application", None, workload),
    )
    for received, (role, relative, path) in zip(inputs, expected_inputs):
        item = _require_keys(received, {"role", "path", "sha256"}, "static input receipt")
        if item["role"] != role:
            _fail("static link receipt input role differs from the sealed roster")
        if relative is not None:
            if item["path"] != relative:
                _fail("static link receipt runtime input path differs from the sealed roster")
        elif _recorded_file(item["path"], receipt, "static workload receipt") != workload:
            _fail("static link receipt workload differs from this evidence invocation")
        _require_digest(item["sha256"], _sha256(path), f"static {role} input")
    _check_file_record(record["output"], receipt, executable, "static output")
    map_path = _physical_regular(receipt.with_suffix(".map"), "static link map")
    trace_path = _physical_regular(receipt.with_suffix(".trace"), "static link trace")
    _check_file_record(record["map"], receipt, map_path, "static link map")
    _check_file_record(record["trace"], receipt, trace_path, "static link trace")
    _validate_static_trace(trace_path, root, workload, linkage)
    return _sha256(receipt)


def _dynamic_link_command(root: Path, workload: Path, executable: Path, linkage: str, linker: str,
                          *, export_dynamic: bool = False) -> list[str]:
    if not isinstance(workload, Path):
        _fail("single-object dynamic link command requires one path")
    return _dynamic_link_command_for_workloads(
        root, (workload,), executable, linkage, linker, export_dynamic=export_dynamic,
    )


def _dynamic_link_command_for_workloads(
    root: Path, workloads: tuple[Path, ...], executable: Path, linkage: str, linker: str,
    *, export_dynamic: bool = False, interpreter: str = INTERPRETER,
) -> list[str]:
    if type(workloads) is not tuple or not workloads or not all(isinstance(path, Path) for path in workloads):
        _fail("dynamic link command workloads must be an ordered nonempty path tuple")
    library = root / "usr/lib"
    entry = str(LINKAGES[linkage]["crt"])
    command = [
        linker, *(["-pie"] if linkage == "pie" else []), "--hash-style=sysv", "--eh-frame-hdr", "-z", "relro",
        "-z", "now", "-z", "noexecstack", "-z", "text", "--no-undefined",
        "--allow-shlib-undefined", "--enable-new-dtags", "-rpath", "/usr/lib",
        "--exclude-libs=libcrabc-builtins.a",
    ]
    if export_dynamic:
        command.append("--export-dynamic")
    command.extend((*receipt_contract.EXECUTABLE_WEAK_IMPORT_FLAGS, "--dynamic-linker",
        interpreter, str(library / entry), *([str(library / "crabc-dynamic-attach.o")] if ARCH == "x86_64" else []),
        str(library / "crti.o"), *([str(library / "crabc-dynamic-attach.o")] if ARCH == "aarch64" and linkage == "non-pie" else []), *(str(workload) for workload in workloads), str(library / "libcrabc-builtins.a"),
        str(library / "libc.so"), str(library / "crtn.o"), "-o", str(executable)))
    return command


def _validate_dynamic_trace(value: object, root: Path, workloads: tuple[Path, ...], linkage: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        _fail("dynamic link trace is not a string list")
    library = root / "usr/lib"
    entry = str(library / str(LINKAGES[linkage]["crt"]))
    direct = {
        entry, *([str(library / "crabc-dynamic-attach.o")] if ARCH == "x86_64" or linkage == "non-pie" else []), str(library / "crti.o"),
        *(str(workload) for workload in workloads),
        str(library / "libc.so"), str(library / "crtn.o"),
    }
    archive = str(library / "libcrabc-builtins.a")
    seen: set[str] = set()
    for line in semantic_link_trace(value):
        if line in direct:
            seen.add(line)
        elif line == archive or (line.startswith(archive + "(") and line.endswith(")")):
            continue
        else:
            _fail(f"dynamic link trace names an unowned input: {line}")
    if seen != direct:
        _fail("dynamic link trace omits an owned input")


def _validate_dynamic_receipt(
    root: Path, workload: Path, executable: Path, receipt: Path, linkage: str, manifest: Path,
    *, export_dynamic: bool = False,
) -> str:
    if not isinstance(workload, Path):
        _fail("single-object dynamic receipt validation requires one path")
    return _validate_dynamic_receipt_for_workloads(
        root, (workload,), executable, receipt, linkage, manifest, export_dynamic=export_dynamic,
    )


def _validate_dynamic_receipt_for_workloads(
    root: Path, workloads: tuple[Path, ...], executable: Path, receipt: Path, linkage: str, manifest: Path,
    *, export_dynamic: bool = False,
) -> str:
    if type(workloads) is not tuple or not workloads or not all(isinstance(path, Path) for path in workloads):
        _fail("dynamic receipt workloads must be an ordered nonempty path tuple")
    record = _json_object(receipt, "dynamic link receipt")
    search = receipt_contract.validate(
        record, format=DYNAMIC_PRODUCT_FORMAT, label="dynamic link receipt", fail=_fail
    )
    mode = LINKAGES[linkage]
    if record["mode"] != mode["receipt_mode"]:
        _fail("dynamic link receipt mode differs from the requested linkage")
    if record["binding"] != "now" or record["runtime_imports"] != [] or record["application_dsos"] != {}:
        _fail("dynamic link receipt admits foreign runtime imports or DSOs")
    receipt_contract.require_runpath(search, "/usr/lib", label="dynamic link receipt", fail=_fail)
    if record["campaign_complete"] is not False:
        _fail("dynamic link receipt search-path or campaign state drifted")
    if record["output_path"] != str(executable):
        _fail("dynamic output path differs from this evidence invocation")
    _require_digest(record["output_sha256"], _sha256(executable), "dynamic output")
    _require_digest(record["manifest_sha256"], _sha256(manifest), "dynamic product manifest")
    library = root / "usr/lib"
    entry = str(mode["crt"])
    runtime = [
        library / "crti.o", library / "libc.so", library / "crtn.o", library / entry,
        *([library / "crabc-dynamic-attach.o"] if ARCH == "x86_64" or linkage == "non-pie" else []),
    ]
    archive = library / "libcrabc-builtins.a"
    expected_roster = sorted(path.relative_to(root).as_posix() for path in [*runtime, archive])
    if record["owned_runtime_inputs"] != expected_roster:
        _fail("dynamic link receipt owned runtime roster differs from the sealed product")
    inputs = record["input_receipts"]
    expected_inputs = [
        *((path, "runtime") for path in runtime),
        *((workload, "workload") for workload in workloads),
        (archive, "runtime"),
    ]
    if not isinstance(inputs, list) or len(inputs) != len(expected_inputs):
        _fail("dynamic link receipt has the wrong input roster")
    for received, (expected, role) in zip(inputs, expected_inputs):
        item = _require_keys(received, {"path", "sha256"}, "dynamic input receipt")
        if item["path"] != str(expected):
            _fail("dynamic link receipt input path differs from this evidence invocation")
        _require_digest(item["sha256"], _sha256(expected), f"dynamic {role} input")
    linker = _check_linker(record["resolved_linker"], receipt)
    if record["link_command"] != _dynamic_link_command_for_workloads(
            root, workloads, executable, linkage, linker, export_dynamic=export_dynamic,
            interpreter=_dynamic_profile(root, linkage).interpreter.replace("x86_64", ARCH)):
        _fail("dynamic link command differs from the sealed product contract")
    _validate_dynamic_trace(record["link_trace"], root, workloads, linkage)
    return _sha256(receipt)


def _readelf(path: Path) -> dict[str, str]:
    """Capture just the three stable ELF views consumed by the receipt audit."""

    result: dict[str, str] = {}
    for label, option in (("header", "-hW"), ("program", "-lW"), ("dynamic", "-dW")):
        try:
            completed = subprocess.run(
                ["readelf", option, str(path)], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
        except OSError as error:
            raise ProductEvidenceError("readelf could not inspect the linked executable") from error
        if completed.returncode != 0:
            _fail(f"readelf {option} failed for linked executable: {completed.stderr.strip()}")
        result[label] = completed.stdout
    return result


def _audit_elf(executable: Path, linkage: str, interpreter: str = INTERPRETER, *, arm: bool = False) -> None:
    inspection = _readelf(executable)
    if set(inspection) != {"header", "program", "dynamic"} or not all(isinstance(value, str) for value in inspection.values()):
        _fail("readelf inspection is incomplete")
    header, program, dynamic = inspection["header"], inspection["program"], inspection["dynamic"]
    mode = LINKAGES[linkage]
    machine = "AArch64" if arm else "Advanced Micro Devices X86-64"
    if re.search(rf"^\s*Machine:\s+{machine}\s*$", header, re.MULTILINE) is None:
        _fail("linked executable is not an aarch64 ELF" if arm else "linked executable is not an x86-64 ELF")
    if re.search(rf"^\s*Type:\s+{mode['readelf_type']}(?:\s|\()", header, re.MULTILINE) is None:
        _fail("linked executable ELF type differs from the requested linkage")
    if re.search(r"\bTEXTREL\b", dynamic):
        _fail("linked executable has DT_TEXTREL")
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
    if linkage in {"static", "static-pie"}:
        if re.search(r"^\s*INTERP\b", program, re.MULTILINE) is not None:
            _fail("static linked executable has PT_INTERP")
        if needed:
            _fail("static linked executable has DT_NEEDED")
        return
    requested = re.findall(r"Requesting program interpreter:\s*([^\]\n]+)", program)
    if requested != [interpreter]:
        _fail("dynamic linked executable interpreter differs from the owned loader")
    if needed != ["libc.so"]:
        _fail("dynamic linked executable has foreign DT_NEEDED entries")
    if re.search(r"\(RPATH\)", dynamic) is not None:
        _fail("dynamic linked executable has DT_RPATH")
    runpaths = re.findall(r"\(RUNPATH\).*?\[([^\]]*)\]", dynamic)
    if runpaths != ["/usr/lib"]:
        _fail("dynamic linked executable search path differs from the owned runtime")


def _audit_retained_elf(executable: Path, linkage: str, interpreter: str = INTERPRETER, *, arm: bool = False) -> None:
    """Validate replayed link output without invoking a host ELF tool."""
    facts = retained_elf_facts(executable, machine_id=183 if arm else 62)
    mode = LINKAGES[linkage]
    expected_type = 3 if mode["readelf_type"] == "DYN" else 2
    if facts["machine"] != (183 if arm else 62) or facts["type"] != expected_type:
        _fail("retained linked executable ELF type differs from requested linkage")
    if facts["textrel"]:
        _fail("retained linked executable has DT_TEXTREL")
    if linkage in {"static", "static-pie"}:
        if facts["interpreters"] or facts["needed"]:
            _fail("retained static linked executable has dynamic runtime state")
        return
    if not facts["dynamic"]:
        _fail("retained dynamic linked executable has no PT_DYNAMIC segment")
    if facts["interpreters"] != [interpreter]:
        _fail("retained dynamic linked executable interpreter differs from the owned loader")
    if facts["needed"] != ["libc.so"]:
        _fail("retained dynamic linked executable has foreign DT_NEEDED entries")
    if facts["rpaths"]:
        _fail("retained dynamic linked executable has DT_RPATH")
    if facts["runpaths"] != ["/usr/lib"]:
        _fail("retained dynamic linked executable search path differs from the owned runtime")


def _retained_source_path(root: Path, source_mount: str, value: object, receipt: Path,
                          description: str) -> Path:
    """Translate one recorded native path to the physical host checkout.

    Producer validation intentionally reads the live compiler/linker paths in a
    native container.  A later receipt reader cannot depend on those paths
    existing on its host, so it admits only the fixed native `/workspace`
    spelling and translates it through the caller's physical checkout root.
    Relative sidecars remain relative to the link receipt itself.
    """

    if source_mount != "/workspace":
        _fail("retained link source mount must be /workspace")
    if not isinstance(value, str) or not value:
        _fail(f"{description} has no path")
    candidate = Path(value)
    if candidate.is_absolute():
        prefix = source_mount + "/"
        if not value.startswith(prefix) or ".." in candidate.parts:
            _fail(f"{description} escapes retained source mount")
        candidate = root / value[len(prefix):]
    else:
        candidate = receipt.parent / candidate
    return _physical_regular(candidate, description)


def _retained_recorded(root: Path, source_mount: str, path: Path, description: str) -> str:
    path = _physical_regular(path, description)
    root = _physical_directory(root, "retained checkout root")
    if not path.is_relative_to(root):
        _fail(f"{description} is outside retained checkout root")
    return source_mount + "/" + path.relative_to(root).as_posix()


def _retained_file_record(root: Path, source_mount: str, value: object, receipt: Path,
                          expected: Path, description: str) -> None:
    record = _require_keys(value, {"path", "sha256"}, description)
    recorded = _retained_source_path(root, source_mount, record["path"], receipt, description)
    expected = _physical_regular(expected, description)
    if recorded != expected:
        _fail(f"{description} path differs from retained evidence")
    _require_digest(record["sha256"], _sha256(expected), description)


def _retained_linker(value: object, tool: object) -> str:
    record = _require_keys(value, {"path", "sha256"}, "resolved linker")
    expected = _require_keys(tool, {"path", "sha256"}, "retained linker")
    path, digest = record["path"], record["sha256"]
    if (not isinstance(path, str) or not Path(path).is_absolute() or ".." in Path(path).parts
            or Path(path) != native_build_tools.MOLD or not isinstance(digest, str)
            or SHA256.fullmatch(digest) is None):
        _fail("retained linker identity is malformed")
    if record != expected:
        _fail("resolved linker differs from retained tool seal")
    if ARCH == "aarch64" and expected != source_native_compiler_tool_records()["linker"]:
        _fail("retained linker differs from source image manifest")
    return path


def _retained_static_plan(root: Path, source_mount: str, product: Path, linkage: str) -> list[str]:
    mode = LINKAGES[linkage]
    library = product / "usr/lib"
    return [
        native_build_tools.MOLD.name, "-static", *(["-pie"] if linkage == "static-pie" else []),
        "--no-dynamic-linker", "--no-undefined", "--eh-frame-hdr", "--gc-sections", "-z", "relro", "-z", "now",
        "-e", "_start", _retained_recorded(root, source_mount, library / mode["crt"], "static CRT"),
        _retained_recorded(root, source_mount, library / "crti.o", "static CRT"),
        "<application-objects>", *(["--start-group"] if ARCH == "aarch64" else []),
        _retained_recorded(root, source_mount, library / "libc.a", "static libc"),
        _retained_recorded(root, source_mount, library / "libcrabc-builtins.a", "static builtins"),
        *(["--end-group"] if ARCH == "aarch64" else []),
        _retained_recorded(root, source_mount, library / "crtn.o", "static CRT"), "-o", "<output>",
    ]


def _validate_retained_static_trace(trace: Path, root: Path, source_mount: str, product: Path,
                                    workload: Path, linkage: str) -> None:
    try:
        lines = trace.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise ProductEvidenceError(f"retained static link trace is unreadable: {trace}") from error
    _check_static_trace_lines(
        lines, _retained_static_plan(root, source_mount, product, linkage),
        _retained_recorded(root, source_mount, workload, "static workload"), "retained static link trace",
    )


def _validate_retained_static_receipt(root: Path, source_mount: str, product: Path, workload: Path,
                                      executable: Path, receipt: Path, linkage: str, linker: object) -> str:
    record = _json_object(receipt, "retained static link receipt")
    expected_keys = {"schema", "format", "target", "mode", "resolved_linker", "owned_link_contract", "input_receipts", "output", "map", "trace"}
    _require_keys(record, expected_keys, "retained static link receipt")
    mode = LINKAGES[linkage]
    if (record["schema"], record["format"], record["target"]) != (1, STATIC_FORMAT, TARGET):
        _fail("retained static link receipt has the wrong sealed driver identity")
    if record["mode"] != {
        "id": mode["receipt_mode"], "elf_type": mode["elf_type"], "crt_object": mode["crt"], "interpreter": "absent",
    }:
        _fail("retained static link receipt mode differs from requested linkage")
    _retained_linker(record["resolved_linker"], linker)
    if record["owned_link_contract"] != _retained_static_plan(root, source_mount, product, linkage):
        _fail("retained static link receipt sealed link contract differs")
    inputs = record["input_receipts"]
    if not isinstance(inputs, list) or len(inputs) != 6:
        _fail("retained static link receipt has the wrong input roster")
    library = product / "usr/lib"
    expected_inputs = (
        ("crt-entry", "usr/lib/" + str(mode["crt"]), library / str(mode["crt"])),
        ("crt-prologue", "usr/lib/crti.o", library / "crti.o"),
        ("libc", "usr/lib/libc.a", library / "libc.a"),
        ("builtins", "usr/lib/libcrabc-builtins.a", library / "libcrabc-builtins.a"),
        ("crt-epilogue", "usr/lib/crtn.o", library / "crtn.o"),
        ("application", _retained_recorded(root, source_mount, workload, "static workload"), workload),
    )
    for received, (role, expected_path, path) in zip(inputs, expected_inputs):
        item = _require_keys(received, {"role", "path", "sha256"}, "retained static input receipt")
        if item["role"] != role or item["path"] != expected_path:
            _fail("retained static link receipt input differs from sealed roster")
        _require_digest(item["sha256"], _sha256(path), f"retained static {role} input")
    _retained_file_record(root, source_mount, record["output"], receipt, executable, "retained static output")
    map_path = _physical_regular(receipt.with_suffix(".map"), "retained static link map")
    trace_path = _physical_regular(receipt.with_suffix(".trace"), "retained static link trace")
    _retained_file_record(root, source_mount, record["map"], receipt, map_path, "retained static link map")
    _retained_file_record(root, source_mount, record["trace"], receipt, trace_path, "retained static link trace")
    _validate_retained_static_trace(trace_path, root, source_mount, product, workload, linkage)
    return _sha256(receipt)


def _retained_dynamic_command(root: Path, source_mount: str, product: Path, workload: Path,
                              executable: Path, linkage: str, linker: str,
                              *, export_dynamic: bool = False, interpreter: str = INTERPRETER) -> list[str]:
    library = product / "usr/lib"
    entry = str(LINKAGES[linkage]["crt"])
    recorded = lambda path, description: _retained_recorded(root, source_mount, path, description)
    command = [
        linker, *(["-pie"] if linkage == "pie" else []), "--hash-style=sysv", "--eh-frame-hdr", "-z", "relro", "-z", "now",
        "-z", "noexecstack", "-z", "text", "--no-undefined", "--allow-shlib-undefined", "--enable-new-dtags",
        "-rpath", "/usr/lib", "--exclude-libs=libcrabc-builtins.a",
    ]
    if export_dynamic:
        command.append("--export-dynamic")
    command.extend((*receipt_contract.EXECUTABLE_WEAK_IMPORT_FLAGS, "--dynamic-linker", interpreter,
        *(recorded(path, "dynamic link input") for path in (
            library / entry, *([library / "crabc-dynamic-attach.o"] if ARCH == "x86_64" else []), library / "crti.o", *([library / "crabc-dynamic-attach.o"] if ARCH == "aarch64" and linkage == "non-pie" else []), workload,
            library / "libcrabc-builtins.a", library / "libc.so", library / "crtn.o",
        )), "-o", recorded(executable, "dynamic output")))
    return command


def _validate_retained_dynamic_trace(value: object, root: Path, source_mount: str, product: Path,
                                     workload: Path, linkage: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        _fail("retained dynamic link trace is not a string list")
    library = product / "usr/lib"
    recorded = lambda path, description: _retained_recorded(root, source_mount, path, description)
    direct = {
        recorded(library / str(LINKAGES[linkage]["crt"]), "dynamic CRT"),
        *([recorded(library / "crabc-dynamic-attach.o", "dynamic attach object")] if ARCH == "x86_64" or linkage == "non-pie" else []),
        recorded(library / "crti.o", "dynamic CRT"), recorded(workload, "dynamic workload"),
        recorded(library / "libc.so", "dynamic libc"), recorded(library / "crtn.o", "dynamic CRT"),
    }
    archive = recorded(library / "libcrabc-builtins.a", "dynamic builtins")
    normalized = semantic_link_trace(value)
    if (any(item not in direct and item != archive and not (item.startswith(archive + "(") and item.endswith(")"))
            for item in normalized) or not direct <= set(normalized)):
        _fail("retained dynamic link trace admits foreign or missing inputs")


def _validate_retained_dynamic_receipt(root: Path, source_mount: str, product: Path, workload: Path,
                                       executable: Path, receipt: Path, linkage: str, manifest: Path,
                                       linker: object, *, export_dynamic: bool = False) -> str:
    record = _json_object(receipt, "retained dynamic link receipt")
    search = receipt_contract.validate(
        record, format=DYNAMIC_PRODUCT_FORMAT, label="retained dynamic link receipt", fail=_fail
    )
    mode = LINKAGES[linkage]
    if record["mode"] != mode["receipt_mode"]:
        _fail("retained dynamic link receipt mode differs from requested linkage")
    if record["binding"] != "now" or record["runtime_imports"] != [] or record["application_dsos"] != {}:
        _fail("retained dynamic link receipt admits foreign runtime imports or DSOs")
    receipt_contract.require_runpath(search, "/usr/lib", label="retained dynamic link receipt", fail=_fail)
    if record["campaign_complete"] is not False:
        _fail("retained dynamic link receipt search-path or campaign state drifted")
    if record["output_path"] != _retained_recorded(root, source_mount, executable, "dynamic output"):
        _fail("retained dynamic output path differs")
    _require_digest(record["output_sha256"], _sha256(executable), "retained dynamic output")
    _require_digest(record["manifest_sha256"], _sha256(manifest), "retained dynamic product manifest")
    library = product / "usr/lib"
    runtime = [
        library / "crti.o", library / "libc.so", library / "crtn.o", library / str(mode["crt"]),
        *([library / "crabc-dynamic-attach.o"] if ARCH == "x86_64" or linkage == "non-pie" else []),
    ]
    archive = library / "libcrabc-builtins.a"
    expected_roster = sorted(path.relative_to(product).as_posix() for path in [*runtime, archive])
    if record["owned_runtime_inputs"] != expected_roster:
        _fail("retained dynamic link receipt owned runtime roster differs")
    expected_inputs = [*((path, "runtime") for path in runtime), (workload, "workload"), (archive, "runtime")]
    if not isinstance(record["input_receipts"], list) or len(record["input_receipts"]) != len(expected_inputs):
        _fail("retained dynamic link receipt has the wrong input roster")
    for received, (expected, role) in zip(record["input_receipts"], expected_inputs):
        item = _require_keys(received, {"path", "sha256"}, "retained dynamic input receipt")
        if item["path"] != _retained_recorded(root, source_mount, expected, "dynamic link input"):
            _fail("retained dynamic link receipt input path differs")
        _require_digest(item["sha256"], _sha256(expected), f"retained dynamic {role} input")
    retained_linker = _retained_linker(record["resolved_linker"], linker)
    if record["link_command"] != _retained_dynamic_command(
            root, source_mount, product, workload, executable, linkage, retained_linker,
            export_dynamic=export_dynamic, interpreter=_dynamic_profile(product, linkage).interpreter.replace("x86_64", ARCH)):
        _fail("retained dynamic link command differs")
    _validate_retained_dynamic_trace(record["link_trace"], root, source_mount, product, workload, linkage)
    return _sha256(receipt)


def validate_retained_link(root: Path, source_mount: str, product: Path, workload: Path,
                           executable: Path, receipt: Path, linkage: str, linker: object,
                           *, export_dynamic: bool = False) -> dict[str, str]:
    """Read one native `/workspace` link receipt after its container has gone away.

    Unlike :func:`validate_link`, this reader never probes the recorded native
    linker.  It requires its sealed identity from an outer before/after tool
    roster, translates only the fixed source mount to the host checkout, and
    still rehashes every current product payload, link input, output, sidecar,
    receipt, and ELF view.
    """

    if source_mount != "/workspace":
        _fail("retained link source mount must be /workspace")
    if linkage not in LINKAGES:
        _fail("retained linkage must be static, static-pie, pie, or non-pie")
    if type(export_dynamic) is not bool or (export_dynamic and linkage in {"static", "static-pie"}):
        _fail("retained export-dynamic contract differs from linkage")
    checkout = _physical_directory(root, "retained checkout root")
    product_path = _physical_directory(product, "retained owned product")
    workload_path = _physical_regular(workload, "retained workload object")
    executable_path = _physical_regular(executable, "retained linked executable")
    receipt_path = _physical_regular(receipt, "retained link receipt")
    if not all(path.is_relative_to(checkout) for path in (product_path, workload_path, executable_path, receipt_path)):
        _fail("retained link evidence escapes checkout root")
    if linkage in {"static", "static-pie"}:
        receipt_hash = _validate_retained_static_receipt(
            checkout, source_mount, product_path, workload_path, executable_path, receipt_path, linkage, linker
        )
        manifest, _ = _validate_static_product(product_path)
        _validate_static_link_mode(product_path, linkage)
        product_format = STATIC_PRODUCT_FORMAT
        arm = _json_object(manifest, "static product manifest").get("target") == "aarch64-unknown-linux-musl"
    else:
        manifest = _physical_regular(product_path / PRODUCT_MANIFEST, "dynamic product manifest")
        receipt_hash = _validate_retained_dynamic_receipt(
            checkout, source_mount, product_path, workload_path, executable_path, receipt_path, linkage, manifest,
            linker, export_dynamic=export_dynamic,
        )
        manifest, _ = _validate_dynamic_product(product_path)
        profile = _dynamic_profile(product_path, linkage)
        arm = _json_object(manifest, "dynamic product manifest").get("target") == "aarch64-unknown-linux-musl"
        product_format = "crabc-aarch64-owned-dynamic-sysroot-v1" if arm else DYNAMIC_PRODUCT_FORMAT
    interpreter = (profile.interpreter.replace("x86_64", ARCH)
                   if linkage in {"pie", "non-pie"} else INTERPRETER)
    _audit_retained_elf(executable_path, linkage, interpreter, arm=arm)
    return {
        "linkage": linkage,
        "product": str(product_path),
        "product_format": product_format,
        "product_manifest_sha256": _sha256(manifest),
        "workload_sha256": _sha256(workload_path),
        "executable_sha256": _sha256(executable_path),
        "receipt_sha256": receipt_hash,
    }


def validate_link(
    product: Path, workload: Path, executable: Path, receipt: Path, linkage: str, *, export_dynamic: bool = False,
) -> dict[str, str]:
    """Return an identity only when one receipt proves one current owned link.

    ``linkage`` is exactly ``static``, ``static-pie``, ``pie``, or ``non-pie``.
    Every path must name the current physical artifact; relocated, stale, or
    ambient-runtime receipts fail instead of being interpreted heuristically.
    """

    if linkage not in LINKAGES:
        _fail("linkage must be static, static-pie, pie, or non-pie")
    if type(export_dynamic) is not bool or (export_dynamic and linkage in {"static", "static-pie"}):
        _fail("export-dynamic contract differs from linkage")
    return cast(
        dict[str, str],
        _validate_link(product, (workload,), executable, receipt, linkage, export_dynamic=export_dynamic),
    )


def validate_multi_object_link(
    product: Path, workloads: tuple[Path, ...], executable: Path, receipt: Path, linkage: str,
) -> dict[str, object]:
    """Validate one dynamic executable receipt with its exact ordered object tuple."""

    if type(workloads) is not tuple or not workloads or not all(isinstance(path, Path) for path in workloads):
        _fail("multi-object workload must be a nonempty tuple of paths")
    if linkage not in {"pie", "non-pie"}:
        _fail("multi-object linkage must be pie or non-pie")
    return _validate_link(product, workloads, executable, receipt, linkage, export_dynamic=False)


def _validate_link(
    product: Path, workloads: tuple[Path, ...], executable: Path, receipt: Path, linkage: str,
    *, export_dynamic: bool,
) -> dict[str, object]:
    root = _physical_directory(product, "owned product")
    workload_paths = tuple(_physical_regular(workload, "workload object") for workload in workloads)
    if len({(path.stat().st_dev, path.stat().st_ino) for path in workload_paths}) != len(workload_paths):
        _fail("workload object tuple contains a duplicate physical object")
    executable_path = _physical_regular(executable, "linked executable")
    receipt_path = _physical_regular(receipt, "link receipt")
    if linkage in {"static", "static-pie"}:
        if len(workload_paths) != 1:
            _fail("static links require exactly one workload object")
        receipt_hash = _validate_static_receipt(
            root, workload_paths[0], executable_path, receipt_path, linkage
        )
        manifest, _ = _validate_static_product(root)
        _validate_static_link_mode(root, linkage)
        product_format = STATIC_PRODUCT_FORMAT
        arm = _json_object(manifest, "static product manifest").get("target") == "aarch64-unknown-linux-musl"
    else:
        manifest = _physical_regular(root / PRODUCT_MANIFEST, "dynamic product manifest")
        receipt_hash = _validate_dynamic_receipt_for_workloads(
            root, workload_paths, executable_path, receipt_path, linkage, manifest,
            export_dynamic=export_dynamic,
        )
        manifest, _ = _validate_dynamic_product(root)
        profile = _dynamic_profile(root, linkage)
        arm = _json_object(manifest, "dynamic product manifest").get("target") == "aarch64-unknown-linux-musl"
        product_format = "crabc-aarch64-owned-dynamic-sysroot-v1" if arm else DYNAMIC_PRODUCT_FORMAT
    interpreter = (profile.interpreter.replace("x86_64", ARCH)
                   if linkage in {"pie", "non-pie"} else INTERPRETER)
    _audit_elf(executable_path, linkage, interpreter, arm=arm)
    return {
        "linkage": linkage,
        "product": str(root),
        "product_format": product_format,
        "product_manifest_sha256": _sha256(manifest),
        "executable_sha256": _sha256(executable_path),
        "receipt_sha256": receipt_hash,
        **({"workload_sha256": _sha256(workload_paths[0])} if len(workload_paths) == 1 else {
            "workload_sha256s": [_sha256(workload) for workload in workload_paths],
        }),
    }
