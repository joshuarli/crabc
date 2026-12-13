#!/usr/bin/env python3
"""Generate the canonical x86 public-header callable inventory.

This is deliberately a compiler-front-end inventory, not a regular-expression
scan of C headers.  For every fixed feature/language profile it invokes Clang
against the isolated pinned-musl and project header roots, consumes Clang's
JSON AST for function declarations, and consumes its preprocessor record for
callable macros.  The checked JSON has no machine-local paths or timestamps.

The resulting inventory is an accounting input to, rather than evidence of,
``libc.headers-layouts`` completion. It distinguishes the default archive,
verified opt-in feature archives, declared-but-unverified feature profiles,
and truly unprovided declarations. A nonempty default static-export complement
still makes the inventory explicitly incomplete; feature ownership cannot
silently promote a header or runtime family.

The feature roster can separately name archive functions with no installed
declaration. They do not enter this compiler-derived inventory or its provider
partition; the selected feature-provider reader records their function binding
without claiming a generated header signature.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
LOCAL_MODULE_DIR = ROOT / "compat" / "x86_64"
if str(LOCAL_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(LOCAL_MODULE_DIR))

from feature_archive_roster import (  # noqa: E402
    FeatureArchiveRosterError,
    load_feature_archive_roster,
    partition_candidate_callables,
)
from header_callable_disposition import (  # noqa: E402
    HeaderCallableDispositionError,
    ScopeCutRecord,
    load_scope_cut_record,
)

CONTRACT_PATH = ROOT / "compat" / "x86_64" / "header_callable_inventory.toml"
SCHEMA = "crabc.x86_64-header-callable-inventory-report/v2"
TARGET = "x86_64-unknown-linux-musl"
PLATFORM = "Linux/x86-64 little-endian"
MUSL_VERSION = "1.2.6"
MUSL_PIN = tomllib.loads((ROOT / "compat/upstreams.toml").read_text(encoding="utf-8"))["musl_native"]
MUSL_SOURCE_SHA256 = MUSL_PIN["sha256"]
CONTRACT_LINUX_UAPI_HEADER_MANIFEST_SHA256 = "00cdc98ceb35926f68dc57dc0d84a989a6df4f60f84b1ae5981b54bb1088eb0e"
LINUX_UAPI_VERSION = "5.10"
LINUX_UAPI_SOURCE_SHA256 = "dcdf99e43e98330d925016985bfbc7b83c66d367b714b2de0cbbfcbf83d8ca43"
from native_arch import native_arch

ARCH = native_arch()["arch"]
if ARCH == "aarch64":
    import re
    dockerfile = (ROOT / "docker/Dockerfile.aarch64").read_text(encoding="utf-8")
    def docker_arg(name: str) -> str:
        matches = re.findall(r"^ARG " + re.escape(name) + r"=([^\s]+)$", dockerfile, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError(f"expected one Dockerfile ARG {name}")
        return matches[0]
    LINUX_UAPI_VERSION = docker_arg("LINUX_UAPI_VERSION")
    LINUX_UAPI_SOURCE_SHA256 = docker_arg("LINUX_UAPI_SHA256")
    LINUX_UAPI_HEADER_MANIFEST_SHA256 = docker_arg("LINUX_UAPI_HEADER_MANIFEST_SHA256")
else:
    entries = [item for item in json.loads((ROOT / "docker/image/sources.lock.json").read_text(encoding="utf-8"))["inputs"] if item.get("name") == "linux-uapi"]
    if len(entries) != 1:
        raise ValueError("expected one locked Linux UAPI input")
    uapi = entries[0]
    LINUX_UAPI_VERSION = uapi["version"]
    LINUX_UAPI_SOURCE_SHA256 = uapi["sha256"]
    LINUX_UAPI_HEADER_MANIFEST_SHA256 = uapi["header_manifest_sha256"]
MUSL_ORACLE_MARKER = {
    "format": "crabc-pinned-musl-oracle-v1",
    "version": MUSL_VERSION,
    "source_sha256": MUSL_SOURCE_SHA256,
    "fallback_revision": MUSL_PIN["fallback_revision"],
    "architecture": ARCH,
}
LINUX_UAPI_MARKER = {
    "format": "crabc-linux-uapi-v1",
    "version": LINUX_UAPI_VERSION,
    "source_sha256": LINUX_UAPI_SOURCE_SHA256,
    "architecture": ARCH,
    "install_arch": "arm64" if ARCH == "aarch64" else "x86",
    "header_count": docker_arg("LINUX_UAPI_HEADER_COUNT") if ARCH == "aarch64" else str(uapi["header_count"]),
    "header_manifest_sha256": LINUX_UAPI_HEADER_MANIFEST_SHA256,
}


class InventoryError(ValueError):
    """The callable inventory contract cannot be evaluated safely."""


@dataclass(frozen=True)
class Profile:
    identifier: str
    language: str
    standard: str
    defines: tuple[str, ...]


@dataclass(frozen=True)
class InventoryContract:
    public_headers: Path
    static_exports: Path
    parity_ledger: Path
    generated_inventory: Path
    pinned_public_header_count: int
    candidate_public_header_count: int
    profiles: tuple[Profile, ...]
    oracle_not_applicable: Mapping[tuple[str, str], str]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InventoryError(message)


def relative_project_path(value: object, location: str) -> Path:
    require(isinstance(value, str) and value, f"{location} must be a nonempty path")
    path = Path(value)
    require(not path.is_absolute() and ".." not in path.parts, f"{location} escapes the repository")
    result = ROOT / path
    require(result.is_file(), f"{location} does not name a regular repository file: {value}")
    return result


def relative_project_destination(value: object, location: str) -> Path:
    require(isinstance(value, str) and value, f"{location} must be a nonempty path")
    path = Path(value)
    require(not path.is_absolute() and ".." not in path.parts, f"{location} escapes the repository")
    parent = ROOT / path.parent
    require(parent.is_dir() and not parent.is_symlink(), f"{location} parent is unsafe: {path.parent}")
    return ROOT / path


def load_contract(path: Path = CONTRACT_PATH) -> InventoryContract:
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise InventoryError(f"cannot load {path.relative_to(ROOT)}: {error}") from error

    require(raw.get("schema") == "crabc.x86_64-header-callable-inventory/v2", "inventory contract schema changed")
    require(raw.get("target") == TARGET, "inventory contract target changed")
    require(raw.get("platform") == PLATFORM, "inventory contract platform changed")
    require(raw.get("oracle") == "Pinned native musl snapshot", "inventory contract oracle changed")

    inputs = raw.get("inputs")
    require(isinstance(inputs, Mapping), "inventory contract inputs are missing")
    require(inputs.get("musl_version") == MUSL_VERSION, "inventory contract musl version changed")
    require(inputs.get("musl_source_sha256") == MUSL_SOURCE_SHA256, "inventory contract musl pin changed")
    require(inputs.get("linux_uapi_version") == LINUX_UAPI_VERSION, "inventory contract Linux UAPI version changed")
    require(inputs.get("linux_uapi_source_sha256") == LINUX_UAPI_SOURCE_SHA256, "inventory contract Linux UAPI pin changed")
    require(
        inputs.get("linux_uapi_header_manifest_sha256") == CONTRACT_LINUX_UAPI_HEADER_MANIFEST_SHA256,
        "inventory contract Linux UAPI export manifest changed",
    )

    policy = raw.get("policy")
    require(
        policy
        == {
            "compiler_ast_json": True,
            "compiler_preprocessor_records": True,
            "header_text_parsing": False,
            "candidate_headers_first": True,
            "native_execution_only": True,
            "archive_extraction_required_for_external": True,
            "feature_archive_provider_accounting": True,
            "family_promotion": False,
            "public_support": False,
        },
        "inventory policy changed",
    )

    raw_profiles = raw.get("profile")
    require(isinstance(raw_profiles, list) and raw_profiles, "inventory profiles are missing")
    profiles: list[Profile] = []
    seen_profiles: set[str] = set()
    for index, item in enumerate(raw_profiles):
        require(isinstance(item, Mapping), f"profile[{index}] is invalid")
        identifier = item.get("id")
        language = item.get("language")
        standard = item.get("standard")
        defines = item.get("defines")
        require(isinstance(identifier, str) and identifier, f"profile[{index}].id is invalid")
        require(identifier not in seen_profiles, f"profile {identifier} is duplicated")
        seen_profiles.add(identifier)
        require(language in {"c", "cxx"}, f"profile {identifier} has an unsupported language")
        require(isinstance(standard, str) and standard, f"profile {identifier}.standard is invalid")
        require(isinstance(defines, list), f"profile {identifier}.defines is invalid")
        checked_defines: list[str] = []
        for define in defines:
            require(isinstance(define, str) and define and "\n" not in define, f"profile {identifier} has an invalid define")
            checked_defines.append(define)
        require(len(checked_defines) == len(set(checked_defines)), f"profile {identifier} repeats a define")
        profiles.append(Profile(identifier, language, standard, tuple(checked_defines)))

    expected_profiles = (
        "c11-gnu",
        "cxx17-gnu",
        "c11-strict",
        "c11-posix-2008",
        "c11-xopen-700",
        "c11-bsd",
        "cxx17-strict",
    )
    require(tuple(profile.identifier for profile in profiles) == expected_profiles, "inventory profile order changed")

    raw_na = raw.get("oracle_not_applicable")
    require(isinstance(raw_na, list), "inventory oracle-not-applicable rows are missing")
    oracle_not_applicable: dict[tuple[str, str], str] = {}
    for index, item in enumerate(raw_na):
        require(isinstance(item, Mapping), f"oracle_not_applicable[{index}] is invalid")
        header = item.get("header")
        profile = item.get("profile")
        reason = item.get("reason")
        require(isinstance(header, str) and header, f"oracle_not_applicable[{index}].header is invalid")
        require(isinstance(profile, str) and profile in seen_profiles, f"oracle_not_applicable[{index}].profile is invalid")
        require(isinstance(reason, str) and reason, f"oracle_not_applicable[{index}].reason is invalid")
        key = (header, profile)
        require(key not in oracle_not_applicable, f"oracle-not-applicable row {header}:{profile} is duplicated")
        oracle_not_applicable[key] = reason
    require(
        set(oracle_not_applicable) == {("aio.h", "c11-strict"), ("aio.h", "cxx17-strict")},
        "inventory oracle-not-applicable rows changed",
    )

    pinned_count = raw.get("pinned_public_header_count")
    candidate_count = raw.get("candidate_public_header_count")
    require(pinned_count == 183, "inventory pinned public header count changed")
    require(candidate_count == 191, "inventory candidate public header count changed")

    return InventoryContract(
        public_headers=relative_project_path(raw.get("public_headers"), "public_headers"),
        static_exports=relative_project_path(raw.get("static_c_abi_exports"), "static_c_abi_exports"),
        parity_ledger=relative_project_path(raw.get("parity_ledger"), "parity_ledger"),
        generated_inventory=relative_project_destination(raw.get("generated_inventory"), "generated_inventory"),
        pinned_public_header_count=pinned_count,
        candidate_public_header_count=candidate_count,
        profiles=tuple(profiles),
        oracle_not_applicable=oracle_not_applicable,
    )


def load_headers(path: Path) -> list[str]:
    try:
        values = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise InventoryError(f"cannot read public header inventory: {error}") from error
    headers: list[str] = []
    for line_number, value in enumerate(values, start=1):
        require(value and not value.startswith("#"), f"public header inventory line {line_number} is invalid")
        relative = Path(value)
        require(not relative.is_absolute() and ".." not in relative.parts, f"public header inventory path escapes root: {value}")
        require(value == relative.as_posix(), f"public header inventory path is not canonical: {value}")
        headers.append(value)
    require(headers == sorted(headers), "public header inventory is not ASCII sorted")
    require(len(headers) == len(set(headers)), "public header inventory contains duplicates")
    require(len(headers) == 183, "pinned public header inventory count changed")
    return headers


def is_public_header_path(relative: Path) -> bool:
    """Select public roots while retaining private headers as compiler dependencies.

    The installed kernel interface tree lives under its owned private namespace;
    project and musl implementation headers live under ``bits``.
    """
    return relative.suffix == ".h" and relative.parts[0] not in {"bits", "crabc-linux-uapi"}


def public_header_paths(header_root: Path) -> list[str]:
    paths: list[str] = []
    for path in header_root.rglob("*.h"):
        require(path.is_file() and not path.is_symlink(), f"public header is unsafe: {path}")
        relative = path.relative_to(header_root)
        if not is_public_header_path(relative):
            continue
        paths.append(relative.as_posix())
    paths.sort()
    require(len(paths) == len(set(paths)), "candidate public header paths are duplicated")
    return paths


def candidate_header_paths(
    project_include: Path, pinned_headers: Sequence[str], *, scope_cut_headers: frozenset[str]
) -> list[str]:
    """Return the project public headers: pinned headers minus recorded cuts, plus project-only headers."""

    require(scope_cut_headers <= set(pinned_headers), "a recorded scope-cut header is not a pinned public header")
    paths = public_header_paths(project_include)
    require(scope_cut_headers.isdisjoint(paths), "candidate public header tree still contains a recorded scope-cut header")
    require(len(paths) + len(scope_cut_headers) == 191, "candidate public header count changed")
    require(
        set(pinned_headers) - scope_cut_headers <= set(paths),
        "candidate public header tree omits a pinned public header",
    )
    return paths


def scope_cut_record() -> ScopeCutRecord:
    try:
        return load_scope_cut_record()
    except HeaderCallableDispositionError as error:
        raise InventoryError(f"scope-cut record is invalid: {error}") from error


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def load_static_exports(path: Path) -> list[str]:
    try:
        values = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise InventoryError(f"cannot read static export ratchet: {error}") from error
    exports = [value.strip() for value in values if value.strip() and not value.startswith("#")]
    require(len(exports) == len(set(exports)), "static export ratchet contains duplicates")
    # The ratchet is an independent artifact whose comments claim
    # ASCII ordering but whose authoritative contents are not fully
    # ordered.  Treat it as an exact input (its complete-file digest is in the
    # report) and canonicalize only this generated view.
    return sorted(exports)


def require_provenance_marker_text(
    text: str,
    *,
    expected: Mapping[str, str],
    label: str,
) -> None:
    """Validate an exact frozen marker schema without opening an include root."""
    observed: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        require(separator and key and value, f"{label} provenance marker is malformed")
        require(key not in observed, f"{label} provenance marker repeats {key}")
        observed[key] = value
    require(observed == dict(expected), f"{label} provenance marker does not match the frozen x86 input")


def require_pinned_musl_marker_text(text: str) -> None:
    require_provenance_marker_text(
        text,
        expected=MUSL_ORACLE_MARKER,
        label="pinned musl",
    )


def require_pinned_linux_uapi_marker_text(text: str) -> None:
    require_provenance_marker_text(
        text,
        expected=LINUX_UAPI_MARKER,
        label="Linux UAPI",
    )


def require_pinned_musl_include(path: Path) -> None:
    require(path.is_dir() and not path.is_symlink(), f"pinned musl include root is unsafe: {path}")
    marker = path.parent / ".crabc-oracle"
    require(marker.is_file() and not marker.is_symlink(), f"pinned musl provenance marker is missing: {marker}")
    require_pinned_musl_marker_text(marker.read_text(encoding="utf-8"))


def require_pinned_linux_uapi_include(path: Path) -> None:
    require(path.is_dir() and not path.is_symlink(), f"Linux UAPI include root is unsafe: {path}")
    marker = path.parent / ".crabc-linux-uapi"
    require(marker.is_file() and not marker.is_symlink(), f"Linux UAPI provenance marker is missing: {marker}")
    require_pinned_linux_uapi_marker_text(marker.read_text(encoding="utf-8"))
    for required in ("linux/kd.h", "linux/soundcard.h", "linux/vt.h"):
        require((path / required).is_file(), f"pinned Linux UAPI export lacks {required}")


def compiler_resource_include(compiler: str) -> Path:
    result = subprocess.run(
        [compiler, "-print-resource-dir"],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    require(result.returncode == 0, f"compiler does not report a resource directory: {result.stderr.strip()}")
    path = Path(result.stdout.strip()) / "include"
    require(path.is_dir(), f"compiler resource include directory is missing: {path}")
    return path


def compiler_command(
    compiler: str,
    profile: Profile,
    header_root: Path,
    resource_include: Path,
    linux_uapi_include: Path,
    source: Path,
    *,
    ast: bool,
    preprocess: bool,
) -> list[str]:
    require(ast != preprocess, "compiler invocation must select exactly one record mode")
    command = [compiler, "-x", "c" if profile.language == "c" else "c++", f"-std={profile.standard}"]
    if profile.language == "cxx":
        command.append("-nostdinc++")
    command.extend(["-nostdinc", "-I", str(header_root), "-isystem", str(resource_include), "-isystem", str(linux_uapi_include)])
    command.extend(f"-D{define}" for define in profile.defines)
    if ast:
        command.extend(["-Xclang", "-ast-dump=json", "-fsyntax-only"])
    if preprocess:
        command.extend(["-E", "-dD"])
    command.append(str(source))
    return command


def is_bare_source_location(value: object) -> bool:
    """Recognize one `writeBareSourceLocation` JSON object."""

    return (
        isinstance(value, Mapping)
        and isinstance(value.get("offset"), int)
        and isinstance(value.get("col"), int)
        and isinstance(value.get("tokLen"), int)
    )


def reconstruct_source_locations(ast: Mapping[str, Any]) -> dict[int, tuple[str | None, int | None]]:
    """Recover Clang JSONNodeDumper's global bare-location state.

    `writeBareSourceLocation` elides a repeated file or line with dumper-global
    `LastLoc*` fields. The omission crosses declaration parents, source ranges,
    and nested included headers. The dumper writes an actual buffer file and
    line, separately from `presumedFile`, `presumedLine`, and `includedFrom`;
    only the actual pair is declaration provenance. Walk parsed JSON in emitted
    dictionary order so every bare location receives the source file and line
    Clang had when it wrote that object.
    """

    resolved: dict[int, tuple[str | None, int | None]] = {}
    last_file: str | None = None
    last_line: int | None = None

    def visit(value: object) -> None:
        nonlocal last_file, last_line
        if isinstance(value, Mapping):
            if is_bare_source_location(value):
                file_name = value.get("file")
                line = value.get("line")
                actual_file = file_name if isinstance(file_name, str) and file_name else last_file
                actual_line = line if isinstance(line, int) and line > 0 else last_line
                resolved[id(value)] = (actual_file, actual_line)
                last_file = actual_file
                last_line = actual_line
            for nested in value.values():
                visit(nested)
        elif isinstance(value, list):
            for nested in value:
                visit(nested)

    visit(ast)
    return resolved


def resolved_source_location(
    value: object, locations: Mapping[int, tuple[str | None, int | None]]
) -> tuple[str | None, int | None]:
    if not isinstance(value, Mapping):
        return (None, None)
    direct = locations.get(id(value))
    if direct is not None:
        return direct
    # Focused synthetic ASTs can use an uncompressed source location. Real
    # compiler output has `offset`, `col`, and `tokLen` and is covered by the
    # global reconstruction above. This fallback deliberately reads only the
    # direct actual file and line, never a presumed file or include stack.
    direct_file = value.get("file")
    direct_line = value.get("line")
    if isinstance(direct_file, str) and direct_file:
        return (direct_file, direct_line if isinstance(direct_line, int) and direct_line > 0 else None)
    for key in ("spellingLoc", "expansionLoc"):
        nested = value.get(key)
        if isinstance(nested, Mapping):
            resolved = locations.get(id(nested))
            if resolved is not None:
                return resolved
    return (None, None)


def source_path_for_location(
    value: object,
    root: Path,
    locations: Mapping[int, tuple[str | None, int | None]],
) -> str | None:
    file_name, _ = resolved_source_location(value, locations)
    if not isinstance(file_name, str) or not file_name or file_name.startswith("<"):
        return None
    resolved_root = root.resolve()
    try:
        candidate_path = Path(file_name).resolve()
        return candidate_path.relative_to(resolved_root).as_posix()
    except (OSError, ValueError):
        return None


def source_line_for_location(
    value: object, locations: Mapping[int, tuple[str | None, int | None]]
) -> int | None:
    _, line = resolved_source_location(value, locations)
    return line


def has_function_body(node: Mapping[str, Any]) -> bool:
    return any(isinstance(child, Mapping) and child.get("kind") == "CompoundStmt" for child in node.get("inner", []))


def function_classification(node: Mapping[str, Any]) -> str:
    storage = node.get("storageClass")
    inline = node.get("inline") is True
    # A header-local static definition cannot require an archive member.  An
    # external `inline` declaration can still require an out-of-line C
    # definition, so it remains deliberately conservative and external.
    if storage == "static" and inline and has_function_body(node):
        return "inline"
    return "external"


def discover_functions(
    ast: Mapping[str, Any],
    header_root: Path,
    primary_header: str | None = None,
) -> list[dict[str, Any]]:
    """Return declarations physically emitted from one compiler header root."""
    records: list[dict[str, Any]] = []
    locations = reconstruct_source_locations(ast)
    stack: list[Mapping[str, Any]] = [ast]
    while stack:
        node = stack.pop()
        inner = node.get("inner", [])
        if isinstance(inner, list):
            stack.extend(child for child in reversed(inner) if isinstance(child, Mapping))
        if node.get("kind") != "FunctionDecl":
            continue
        name = node.get("name")
        type_info = node.get("type")
        if not isinstance(name, str) or not name or not isinstance(type_info, Mapping):
            continue
        qualified_type = type_info.get("qualType")
        if not isinstance(qualified_type, str) or not qualified_type:
            continue
        location = node.get("loc")
        declaring_header = source_path_for_location(location, header_root, locations)
        origin_resolution = "physical"
        if declaring_header is None and primary_header is not None:
            # An implicit or otherwise unresolvable compiler location has no
            # physical header provenance after full JSON location recovery.
            # Retain the direct consumer boundary explicitly instead of using
            # an include-stack location as if it declared the function.
            declaring_header = primary_header
            origin_resolution = "primary-include-fallback"
        if declaring_header is None:
            continue
        record = {
            "classification": function_classification(node),
            "declaration_kind": "function",
            "declaring_header": declaring_header,
            "line": source_line_for_location(location, locations),
            "name": name,
            "origin_resolution": origin_resolution,
            "storage_class": node.get("storageClass") if isinstance(node.get("storageClass"), str) else "extern",
            "type": qualified_type,
        }
        records.append(record)
    return records


def preprocessor_marker_path(line: str) -> str | None:
    """Read a compiler-emitted line marker, never a source header line."""
    if not line.startswith("#"):
        return None
    try:
        fields = shlex.split(line[1:].strip())
    except ValueError:
        return None
    if len(fields) < 2 or not fields[0].isdigit():
        return None
    return fields[1]


def preprocessor_macro(line: str) -> tuple[str, str, str] | None:
    """Read a normalized `-E -dD` definition record from the compiler."""
    prefix = "#define "
    if not line.startswith(prefix):
        return None
    definition = line[len(prefix) :]
    if not definition:
        return None
    index = 0
    while index < len(definition) and (definition[index].isalnum() or definition[index] == "_"):
        index += 1
    name = definition[:index]
    if not name:
        return None
    function_like = index < len(definition) and definition[index] == "("
    replacement = definition[index:]
    if function_like:
        return (name, "function-like", replacement)
    if "__builtin_" in replacement:
        return (name, "object-like-builtin", replacement)
    return None


def discover_macros(preprocessed: str, header_root: Path) -> list[dict[str, Any]]:
    """Return callable macro records from compiler preprocessor provenance."""
    current_path: Path | None = None
    current_line: int | None = None
    records: list[dict[str, Any]] = []
    resolved_root = header_root.resolve()
    for raw_line in preprocessed.splitlines():
        marker = preprocessor_marker_path(raw_line)
        if marker is not None:
            current_path = None
            current_line = None
            if not marker.startswith("<"):
                try:
                    current_path = Path(marker).resolve()
                    current_path.relative_to(resolved_root)
                except (OSError, ValueError):
                    current_path = None
            fields = raw_line[1:].strip().split(maxsplit=1)
            if fields and fields[0].isdigit():
                current_line = int(fields[0])
            continue
        macro = preprocessor_macro(raw_line)
        if macro is not None and current_path is not None:
            name, macro_form, replacement = macro
            records.append(
                {
                    "classification": "macro",
                    "declaration_kind": "macro",
                    "declaring_header": current_path.relative_to(resolved_root).as_posix(),
                    "line": current_line,
                    "macro_form": macro_form,
                    "name": name,
                    "replacement_sha256": hashlib.sha256(replacement.encode("utf-8")).hexdigest(),
                }
            )
        if current_line is not None:
            current_line += 1
    return records


def record_key(record: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    # One declaration can be visible through many public direct includes.  It
    # remains one callable row per profile/type/classification; the source
    # provenance and every direct visibility path are accumulated below.
    return tuple(
        sorted(
            (key, str(value))
            for key, value in record.items()
            if key not in {"visible_from_headers", "declaring_header", "line", "origin_resolution"}
        )
    )


def run_header_profile(
    *,
    compiler: str,
    profile: Profile,
    header: str,
    header_root: Path,
    resource_include: Path,
    linux_uapi_include: Path,
    work_dir: Path,
) -> tuple[str, str, list[dict[str, Any]]]:
    source = work_dir / ("probe.cpp" if profile.language == "cxx" else "probe.c")
    source.write_text(f"#include <{header}>\n", encoding="utf-8")
    ast_result = subprocess.run(
        compiler_command(
            compiler,
            profile,
            header_root,
            resource_include,
            linux_uapi_include,
            source,
            ast=True,
            preprocess=False,
        ),
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if ast_result.returncode != 0:
        diagnostic = next((line.strip() for line in ast_result.stderr.splitlines() if line.strip()), "compiler produced no diagnostic")
        return ("failed", diagnostic, [])
    try:
        ast = json.loads(ast_result.stdout)
    except json.JSONDecodeError as error:
        raise InventoryError(f"compiler did not emit JSON AST for {header}:{profile.identifier}: {error}") from error
    require(isinstance(ast, Mapping), f"compiler AST root is invalid for {header}:{profile.identifier}")

    macro_result = subprocess.run(
        compiler_command(
            compiler,
            profile,
            header_root,
            resource_include,
            linux_uapi_include,
            source,
            ast=False,
            preprocess=True,
        ),
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if macro_result.returncode != 0:
        diagnostic = next((line.strip() for line in macro_result.stderr.splitlines() if line.strip()), "compiler produced no diagnostic")
        return ("failed", diagnostic, [])
    return (
        "ok",
        "compiler AST and preprocessor records",
        [
            *discover_functions(
                ast,
                header_root,
                header,
            ),
            *discover_macros(macro_result.stdout, header_root),
        ],
    )


def collect_tree(
    *,
    tree: str,
    compiler: str,
    profiles: Sequence[Profile],
    headers: Sequence[str],
    header_root: Path,
    resource_include: Path,
    linux_uapi_include: Path,
    oracle_not_applicable: Mapping[tuple[str, str], str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    records: dict[tuple[tuple[str, str], ...], dict[str, Any]] = {}
    runs: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="crabc-x86-header-callable-inventory.") as temporary:
        work_dir = Path(temporary)
        for profile in profiles:
            for header in headers:
                if tree == "reference" and not (header_root / header).is_file():
                    runs.append(
                        {
                            "detail": "header is a project-only extension and has no pinned-musl pathname",
                            "header": header,
                            "profile": profile.identifier,
                            "status": "not-in-pinned-inventory",
                            "tree": tree,
                        }
                    )
                    continue
                status, detail, observed = run_header_profile(
                    compiler=compiler,
                    profile=profile,
                    header=header,
                    header_root=header_root,
                    resource_include=resource_include,
                    linux_uapi_include=linux_uapi_include,
                    work_dir=work_dir,
                )
                run_status = status
                if status == "failed" and tree == "reference" and (header, profile.identifier) in oracle_not_applicable:
                    run_status = "oracle-not-applicable"
                    detail = oracle_not_applicable[(header, profile.identifier)]
                runs.append(
                    {
                        "detail": detail,
                        "header": header,
                        "profile": profile.identifier,
                        "status": run_status,
                        "tree": tree,
                    }
                )
                if run_status != "ok":
                    continue
                for observed_record in observed:
                    record = {
                        **observed_record,
                        "profile": profile.identifier,
                        "tree": tree,
                        "visible_from_headers": [header],
                    }
                    key = record_key(record)
                    prior = records.get(key)
                    if prior is None:
                        records[key] = record
                    else:
                        prior["visible_from_headers"] = sorted(set(prior["visible_from_headers"]) | {header})
                        # Prefer a physical compiler location to the compact
                        # AST's direct-include fallback.  If both are equally
                        # physical, retain the lexical minimum so reordering
                        # independent compiler work cannot perturb JSON.
                        prior_location = (
                            str(prior.get("origin_resolution", "")),
                            str(prior.get("declaring_header", "")),
                            str(prior.get("line", "")),
                        )
                        observed_location = (
                            str(record.get("origin_resolution", "")),
                            str(record.get("declaring_header", "")),
                            str(record.get("line", "")),
                        )
                        if observed_location < prior_location:
                            for field in ("declaring_header", "line", "origin_resolution"):
                                prior[field] = record.get(field)
    return (list(records.values()), runs)


def missing_candidate_records(reference_records: Iterable[Mapping[str, Any]], candidate_records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    candidate_names = {
        (str(record["profile"]), str(record["name"]))
        for record in candidate_records
        if record.get("classification") in {"external", "inline", "macro"}
    }
    missing: list[dict[str, Any]] = []
    for record in reference_records:
        name = record.get("name")
        profile = record.get("profile")
        classification = record.get("classification")
        if not isinstance(name, str) or not isinstance(profile, str) or classification not in {"external", "inline", "macro"}:
            continue
        if (profile, name) in candidate_names:
            continue
        missing.append(
            {
                "classification": "missing",
                "declaration_kind": record.get("declaration_kind"),
                "declaring_header": record.get("declaring_header"),
                "line": record.get("line"),
                "name": name,
                "profile": profile,
                "reference_classification": classification,
                "tree": "comparison",
                "visible_from_headers": record.get("visible_from_headers", []),
            }
        )
    return missing


def canonical_records(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for record in records:
        value = dict(record)
        headers = value.get("visible_from_headers")
        if isinstance(headers, list):
            value["visible_from_headers"] = sorted(set(str(header) for header in headers))
        normalized.append(value)
    return sorted(
        normalized,
        key=lambda record: (
            str(record.get("tree", "")),
            str(record.get("profile", "")),
            str(record.get("classification", "")),
            str(record.get("name", "")),
            str(record.get("declaration_kind", "")),
            str(record.get("declaring_header", "")),
            str(record.get("line", "")),
            str(record.get("type", "")),
        ),
    )


def refresh_provider_accounting(
    report: Mapping[str, Any], contract: InventoryContract, scope_cut: ScopeCutRecord | None = None
) -> dict[str, Any]:
    """Rebind only provider accounting to a changed feature roster.

    The operation consumes an already reviewed compiler record, retains its
    compiler facts verbatim, and updates just the parity-ledger digest,
    provider partition, and provider counts.  It is not a compiler collection,
    archive-extraction check, or runtime qualification.
    """

    require(
        report.get("schema") == SCHEMA
        and report.get("contract_schema") == "crabc.x86_64-header-callable-inventory/v2"
        and report.get("target") == TARGET
        and report.get("platform") == PLATFORM
        and report.get("oracle") == "Pinned native musl snapshot",
        "checked compiler-derived callable facts have an unexpected schema",
    )
    require(
        report.get("profiles")
        == [
            {
                "defines": list(profile.defines),
                "id": profile.identifier,
                "language": profile.language,
                "standard": profile.standard,
            }
            for profile in contract.profiles
        ],
        "checked compiler-derived callable facts have unexpected profiles",
    )
    inputs = report.get("inputs")
    records = report.get("callables")
    profile_runs = report.get("profile_runs")
    summary = report.get("summary")
    require(isinstance(inputs, Mapping), "checked compiler-derived callable facts have invalid inputs")
    require(
        isinstance(records, list) and all(isinstance(record, Mapping) for record in records),
        "checked compiler-derived callable facts are invalid",
    )
    require(
        isinstance(profile_runs, list) and all(isinstance(run, Mapping) for run in profile_runs),
        "checked compiler-derived profile runs are invalid",
    )
    require(isinstance(summary, Mapping), "checked compiler-derived callable summary is invalid")
    scope_cut = scope_cut_record() if scope_cut is None else scope_cut
    expected_inputs = {
        "compiler": "clang JSON AST and preprocessor records",
        "linux_uapi_header_manifest_sha256": LINUX_UAPI_HEADER_MANIFEST_SHA256,
        "linux_uapi_source_sha256": LINUX_UAPI_SOURCE_SHA256,
        "linux_uapi_version": LINUX_UAPI_VERSION,
        "musl_source_sha256": MUSL_SOURCE_SHA256,
        "musl_version": MUSL_VERSION,
    }
    require(set(inputs) == set(expected_inputs), "checked compiler-derived callable facts have unexpected input bindings")
    for name, expected in expected_inputs.items():
        require(inputs.get(name) == expected, f"checked compiler-derived callable facts have stale {name}")
    candidate_external: list[str] = []
    for index, record in enumerate(records):
        if record.get("tree") == "candidate" and record.get("classification") == "external":
            name = record.get("name")
            require(isinstance(name, str) and name, f"compiler-derived callable facts contain an invalid name at record {index}")
            candidate_external.append(name)
    candidate_external = sorted(set(candidate_external))
    require(candidate_external, "compiler-derived callable facts contain no candidate external callables")
    exports = load_static_exports(contract.static_exports)
    complement = sorted(set(candidate_external) - set(exports))
    expected_complement = {
        "kind": "candidate-external-callables-absent-from-static-c-abi-export-ratchet",
        "members": complement,
    }
    require(
        report.get("static_export_complement") == expected_complement,
        "checked compiler-derived static export complement is stale",
    )
    record_counts = Counter(str(record.get("classification")) for record in records)
    run_counts = Counter(str(run.get("status")) for run in profile_runs)
    incomplete_reasons: list[str] = []
    if run_counts.get("failed", 0):
        incomplete_reasons.append("one or more declared profile/header compiler records failed")
    if record_counts.get("missing", 0):
        incomplete_reasons.append("one or more pinned-musl callable names are absent from the candidate inventory")
    if complement:
        incomplete_reasons.append("candidate external callable names are absent from the static export ratchet")
    expected_fact_summary = {
        "callable_classification_counts": dict(sorted(record_counts.items())),
        "candidate_external_callable_count": len(candidate_external),
        "candidate_public_header_count": contract.candidate_public_header_count - len(scope_cut.headers),
        "complete": not incomplete_reasons,
        "incomplete_reasons": incomplete_reasons,
        "pinned_public_header_count": contract.pinned_public_header_count,
        "profile_run_counts": dict(sorted(run_counts.items())),
        "static_export_complement_count": len(complement),
    }
    require(
        {name: value for name, value in summary.items() if name != "callable_provider_counts"}
        == expected_fact_summary,
        "checked compiler-derived callable facts have a stale summary",
    )

    try:
        provider_partition = partition_candidate_callables(
            load_feature_archive_roster(contract.parity_ledger),
            candidate_callables=candidate_external,
            static_exports=exports,
        )
    except FeatureArchiveRosterError as error:
        raise InventoryError(f"feature archive provider roster is invalid: {error}") from error
    refreshed = copy.deepcopy(dict(report))
    refreshed["callable_provider_partition"] = provider_partition.as_report()
    refreshed_summary = dict(summary)
    refreshed_summary["callable_provider_counts"] = provider_partition.counts()
    refreshed["summary"] = refreshed_summary
    return refreshed


def build_report(
    *,
    compiler: str,
    project_include: Path,
    musl_include: Path,
    linux_uapi_include: Path,
    contract: InventoryContract | None = None,
    scope_cut: ScopeCutRecord | None = None,
) -> dict[str, Any]:
    contract = load_contract() if contract is None else contract
    scope_cut = scope_cut_record() if scope_cut is None else scope_cut
    require(project_include.is_dir() and not project_include.is_symlink(), f"project include root is unsafe: {project_include}")
    require_pinned_musl_include(musl_include)
    require_pinned_linux_uapi_include(linux_uapi_include)
    pinned_headers = load_headers(contract.public_headers)
    require(contract.pinned_public_header_count == len(pinned_headers), "pinned public header count contract changed")
    require(
        public_header_paths(musl_include) == pinned_headers,
        "pinned musl public header tree drifted from the frozen public-header inventory",
    )
    candidate_headers = candidate_header_paths(project_include, pinned_headers, scope_cut_headers=scope_cut.headers)
    require(
        contract.candidate_public_header_count == len(candidate_headers) + len(scope_cut.headers),
        "candidate public header count contract changed",
    )
    for header in candidate_headers:
        require((project_include / header).is_file(), f"project include root lacks listed public header {header}")
    exports = load_static_exports(contract.static_exports)
    resource_include = compiler_resource_include(compiler)

    candidate_records, candidate_runs = collect_tree(
        tree="candidate",
        compiler=compiler,
        profiles=contract.profiles,
        headers=candidate_headers,
        header_root=project_include,
        resource_include=resource_include,
        linux_uapi_include=linux_uapi_include,
        oracle_not_applicable=contract.oracle_not_applicable,
    )
    reference_records, reference_runs = collect_tree(
        tree="reference",
        compiler=compiler,
        profiles=contract.profiles,
        headers=pinned_headers,
        header_root=musl_include,
        resource_include=resource_include,
        linux_uapi_include=linux_uapi_include,
        oracle_not_applicable=contract.oracle_not_applicable,
    )
    records = canonical_records([*candidate_records, *reference_records, *missing_candidate_records(reference_records, candidate_records)])
    profile_runs = sorted(
        [*candidate_runs, *reference_runs],
        key=lambda record: (record["tree"], record["profile"], record["header"]),
    )

    candidate_external = sorted(
        {
            str(record["name"])
            for record in records
            if record.get("tree") == "candidate" and record.get("classification") == "external"
        }
    )
    static_export_set = set(exports)
    complement = sorted(set(candidate_external) - static_export_set)
    try:
        provider_partition = partition_candidate_callables(
            load_feature_archive_roster(contract.parity_ledger),
            candidate_callables=candidate_external,
            static_exports=exports,
        )
    except FeatureArchiveRosterError as error:
        raise InventoryError(f"feature archive provider roster is invalid: {error}") from error
    record_counts = Counter(str(record.get("classification")) for record in records)
    run_counts = Counter(str(record.get("status")) for record in profile_runs)
    incomplete_reasons: list[str] = []
    if run_counts.get("failed", 0):
        incomplete_reasons.append("one or more declared profile/header compiler records failed")
    if record_counts.get("missing", 0):
        incomplete_reasons.append("one or more pinned-musl callable names are absent from the candidate inventory")
    if complement:
        incomplete_reasons.append("candidate external callable names are absent from the static export ratchet")

    return {
        "schema": SCHEMA,
        "contract_schema": "crabc.x86_64-header-callable-inventory/v2",
        "target": TARGET,
        "platform": PLATFORM,
        "oracle": "Pinned native musl snapshot",
        "inputs": {
            "compiler": "clang JSON AST and preprocessor records",
            "linux_uapi_header_manifest_sha256": LINUX_UAPI_HEADER_MANIFEST_SHA256,
            "linux_uapi_source_sha256": LINUX_UAPI_SOURCE_SHA256,
            "linux_uapi_version": LINUX_UAPI_VERSION,
            "musl_source_sha256": MUSL_SOURCE_SHA256,
            "musl_version": MUSL_VERSION,
        },
        "scope": {
            "archive_extraction_required_for_external": True,
            "feature_archive_provider_accounting": True,
            "family_promotion": False,
            "header_text_parsing": False,
            "public_support": False,
        },
        "profiles": [
            {
                "defines": list(profile.defines),
                "id": profile.identifier,
                "language": profile.language,
                "standard": profile.standard,
            }
            for profile in contract.profiles
        ],
        "profile_runs": profile_runs,
        "callables": records,
        "static_export_complement": {
            "kind": "candidate-external-callables-absent-from-static-c-abi-export-ratchet",
            "members": complement,
        },
        "callable_provider_partition": provider_partition.as_report(),
        "summary": {
            "callable_classification_counts": dict(sorted(record_counts.items())),
            "callable_provider_counts": provider_partition.counts(),
            "candidate_external_callable_count": len(candidate_external),
            "complete": not incomplete_reasons,
            "incomplete_reasons": incomplete_reasons,
            "profile_run_counts": dict(sorted(run_counts.items())),
            "candidate_public_header_count": len(candidate_headers),
            "pinned_public_header_count": len(pinned_headers),
            "static_export_complement_count": len(complement),
        },
    }


def canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def check_output(path: Path, rendered: str) -> None:
    try:
        existing = path.read_text(encoding="utf-8")
    except OSError as error:
        raise InventoryError(f"checked inventory is missing: {path.relative_to(ROOT)} ({error})") from error
    require(existing == rendered, f"checked inventory is stale: regenerate {path.relative_to(ROOT)} with --write")


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default=os.environ.get("CRABC_X86_CALLABLE_CLANG", "clang"))
    parser.add_argument("--project-include", type=Path, default=ROOT / "include")
    parser.add_argument("--musl-include", type=Path, default=Path("/opt/musl-1.2.6/include"))
    parser.add_argument("--linux-uapi-include", type=Path, default=Path("/opt/linux-5.10-uapi/include"))
    parser.add_argument("--output", type=Path, help="write a generated inventory to this exact path")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="update the reviewed checked inventory from compiler collection")
    mode.add_argument("--check", action="store_true", help="require the checked inventory to match compiler output")
    mode.add_argument(
        "--refresh-provider-accounting",
        action="store_true",
        help="rebind only roster-dependent provider accounting; no compiler collection or qualification",
    )
    parsed = parser.parse_args(arguments)
    contract = load_contract()
    if parsed.refresh_provider_accounting:
        try:
            checked = json.loads(contract.generated_inventory.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise InventoryError(
                f"cannot load checked compiler-derived callable facts: {contract.generated_inventory.relative_to(ROOT)} ({error})"
            ) from error
        require(isinstance(checked, Mapping), "checked compiler-derived callable facts are not a JSON object")
        report = refresh_provider_accounting(checked, contract)
    else:
        report = build_report(
            compiler=parsed.compiler,
            project_include=parsed.project_include,
            musl_include=parsed.musl_include,
            linux_uapi_include=parsed.linux_uapi_include,
            contract=contract,
        )
    rendered = canonical_json(report)
    if parsed.output is not None:
        require(not parsed.output.is_symlink(), f"inventory output path is a symlink: {parsed.output}")
        parsed.output.write_text(rendered, encoding="utf-8")
    elif parsed.write or parsed.refresh_provider_accounting:
        require(not contract.generated_inventory.is_symlink(), "checked inventory path is a symlink")
        contract.generated_inventory.write_text(rendered, encoding="utf-8")
    elif parsed.check:
        check_output(contract.generated_inventory, rendered)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except InventoryError as error:
        raise SystemExit(f"x86 header callable inventory: ERROR: {error}") from error
