#!/usr/bin/env python3
"""Build the finite native x86 all-public-header declaration-form matrix.

This is a compiler-derived accounting layer for ``libc.headers-layouts``.  It
uses the same isolated direct-include profiles as the callable inventory, but
retains source-level function prototype/linkage spellings plus named typedef,
record, enum, variable, and macro-replacement facts. It deliberately records
differences instead of treating a raw type spelling difference as ABI parity
or ABI drift. Archive extraction, record-byte layouts, runtime behavior, and
family promotion remain separate obligations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
MODULE_DIRECTORY = ROOT / "compat" / "x86_64"
if str(MODULE_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(MODULE_DIRECTORY))

import header_callable_inventory as callable_inventory
import header_callable_extension_contract as callable_extension_contract


CONTRACT_PATH = MODULE_DIRECTORY / "header_abi_matrix.toml"
SCHEMA = "crabc.x86_64-header-abi-matrix-report/v2"
CONTRACT_SCHEMA = "crabc.x86_64-header-abi-matrix/v2"
TARGET = "x86_64-unknown-linux-musl"
PLATFORM = "Linux/x86-64 little-endian"
ORACLE = "Pinned musl 1.2.6"
FACT_KINDS = frozenset({"enum", "function", "macro", "record", "typedef", "variable"})
ANONYMOUS_TYPE_LOCATION = re.compile(
    r"\((?:unnamed|anonymous)(?: (?:struct|union|class|enum))? at "
    r"(?P<path>.+?):(?P<line>[0-9]+):(?P<column>[0-9]+)\)"
)
POLICY = {
    "compiler_ast_json": True,
    "compiler_preprocessor_records": True,
    "header_text_parsing": False,
    "direct_public_include_visibility": True,
    "callable_prototypes": True,
    "named_noncallable_declarations": True,
    "record_byte_layouts": False,
    "archive_linkage": False,
    "runtime": False,
    "family_promotion": False,
    "public_support": False,
    "reviewed_native_callable_extensions": True,
}
REPORT_SCOPE = {
    "compiler_derived": True,
    "direct_public_include_visibility": True,
    "callable_prototypes": True,
    "named_noncallable_declarations": True,
    "macro_replacement_forms": True,
    "record_byte_layouts": False,
    "archive_linkage": False,
    "runtime": False,
    "family_promotion": False,
    "public_support": False,
    "reviewed_native_callable_extensions": True,
}
WORK_PACKAGE_KEYS = {
    "target_family",
    "target_obligations",
    "blocker",
    "prerequisites",
    "dependent_work",
    "baseline_contract",
    "source_owners",
    "focused_evidence_command",
    "family_aggregate_command",
    "product_command",
    "negative_scope",
    "expected_transition",
    "evidence",
}
DEFAULT_COLLECTION_WORKERS = 4
MAX_COLLECTION_WORKERS = 8
DEFAULT_COMPILER_JOB_TIMEOUT_SECONDS = 120.0


class HeaderAbiMatrixError(ValueError):
    """The finite header ABI comparison contract is invalid."""


class CompilerCommandTimeout(HeaderAbiMatrixError):
    """One isolated compiler command exceeded the finite collection bound."""


class CompilerJobCancelled(HeaderAbiMatrixError):
    """The matrix stopped an in-flight compiler job during interruption."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise HeaderAbiMatrixError(message)


def signal_compiler_process_group(process: subprocess.Popen[str], signal_number: int) -> None:
    """Signal the isolated compiler session without touching unrelated jobs."""
    try:
        os.killpg(process.pid, signal_number)
    except ProcessLookupError:
        pass


def stop_and_reap_compiler_process(
    process: subprocess.Popen[str],
    signal_number: int,
) -> None:
    """End a compiler process group and reap its leader within a finite bound."""
    signal_compiler_process_group(process, signal_number)
    try:
        process.communicate(timeout=0.25)
    except subprocess.TimeoutExpired:
        signal_compiler_process_group(process, signal.SIGKILL)
        try:
            process.communicate(timeout=0.25)
        except subprocess.TimeoutExpired as error:
            raise HeaderAbiMatrixError("compiler process group did not exit after forced cancellation") from error


class CompilerJobControl:
    """Own the finite set of compiler process groups for one tree pass."""

    def __init__(self) -> None:
        self._cancelled = False
        self._lock = threading.Lock()
        self._processes: dict[int, subprocess.Popen[str]] = {}

    def register(self, process: subprocess.Popen[str]) -> bool:
        with self._lock:
            if self._cancelled:
                return False
            self._processes[process.pid] = process
            return True

    def unregister(self, process: subprocess.Popen[str]) -> None:
        with self._lock:
            self._processes.pop(process.pid, None)

    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancelled

    def cancel(self) -> None:
        """Kill all known process groups before waiting for worker shutdown."""
        with self._lock:
            self._cancelled = True
            processes = tuple(self._processes.values())
        for process in processes:
            signal_compiler_process_group(process, signal.SIGKILL)


@dataclass(frozen=True)
class MatrixContract:
    """Trusted finite inputs for one all-public-header comparison pass."""

    public_headers: Path
    callable_inventory: Path
    generated_report: Path
    callable_extension_contract: Path
    reviewed_callable_extensions: callable_extension_contract.CallableExtensionContract
    profiles: tuple[callable_inventory.Profile, ...]
    oracle_not_applicable: Mapping[tuple[str, str], str]
    work_package: Mapping[str, Any]


def repository_path(value: object, location: str) -> Path:
    require(isinstance(value, str) and value, f"{location} must be a nonempty path")
    relative = Path(value)
    require(not relative.is_absolute() and ".." not in relative.parts, f"{location} escapes the repository")
    result = ROOT / relative
    require(result.is_file() and not result.is_symlink(), f"{location} is not a regular repository file: {value}")
    return result


def repository_destination(value: object, location: str) -> Path:
    require(isinstance(value, str) and value, f"{location} must be a nonempty path")
    relative = Path(value)
    require(not relative.is_absolute() and ".." not in relative.parts, f"{location} escapes the repository")
    result = ROOT / relative
    parent = result.parent
    while parent != ROOT and not parent.exists():
        parent = parent.parent
    require(parent.is_dir() and not parent.is_symlink(), f"{location} parent is unsafe: {relative.parent}")
    return result


def string_list(value: object, location: str, *, allow_empty: bool = False) -> list[str]:
    require(isinstance(value, list), f"{location} must be an array")
    result: list[str] = []
    for index, item in enumerate(value):
        require(isinstance(item, str) and item, f"{location}[{index}] is invalid")
        result.append(item)
    require(allow_empty or bool(result), f"{location} must not be empty")
    require(len(result) == len(set(result)), f"{location} has duplicates")
    return result


def load_contract(path: Path = CONTRACT_PATH) -> MatrixContract:
    """Load the work package before invoking a compiler or writing a report."""
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise HeaderAbiMatrixError(f"cannot load {path.relative_to(ROOT)}: {error}") from error
    require(isinstance(raw, Mapping), "header ABI matrix contract must be a table")
    expected_keys = {
        "schema",
        "target",
        "platform",
        "oracle",
        "public_headers",
        "callable_inventory",
        "generated_report",
        "callable_extension_contract",
        "policy",
        "work_package",
        "oracle_not_applicable",
    }
    require(set(raw) == expected_keys, "header ABI matrix contract keys changed")
    require(raw["schema"] == CONTRACT_SCHEMA, "header ABI matrix contract schema changed")
    require(raw["target"] == TARGET, "header ABI matrix target changed")
    require(raw["platform"] == PLATFORM, "header ABI matrix platform changed")
    require(raw["oracle"] == ORACLE, "header ABI matrix oracle changed")
    require(raw["policy"] == POLICY, "header ABI matrix policy changed")

    public_headers = repository_path(raw["public_headers"], "public_headers")
    callable_records = repository_path(raw["callable_inventory"], "callable_inventory")
    generated_report = repository_destination(raw["generated_report"], "generated_report")
    callable_extension_contract_path = repository_path(
        raw["callable_extension_contract"], "callable_extension_contract"
    )
    try:
        reviewed_callable_extensions = callable_extension_contract.load_contract(
            callable_extension_contract_path
        )
    except callable_extension_contract.CallableExtensionContractError as error:
        raise HeaderAbiMatrixError(f"header ABI extension policy is invalid: {error}") from error
    require(
        callable_extension_contract_path == callable_extension_contract.CONTRACT_PATH,
        "header ABI matrix extension policy contract drifted",
    )
    inventory_contract = callable_inventory.load_contract()
    require(public_headers == inventory_contract.public_headers, "header ABI matrix public-header input drifted")
    require(callable_records == inventory_contract.generated_inventory, "header ABI matrix callable inventory drifted")
    require(
        tuple(profile.identifier for profile in inventory_contract.profiles)
        == reviewed_callable_extensions.profiles,
        "header ABI matrix extension policy profile roster drifted",
    )

    work_package = raw["work_package"]
    require(isinstance(work_package, Mapping), "header ABI matrix work package is invalid")
    require(set(work_package) == WORK_PACKAGE_KEYS, "header ABI matrix work package keys changed")
    require(work_package["target_family"] == "libc.headers-layouts", "header ABI matrix family drifted")
    require(
        string_list(work_package["target_obligations"], "work_package.target_obligations")
        == ["callable-prototype-layout", "noncallable-header-abi"],
        "header ABI matrix obligation order changed",
    )
    require(
        string_list(work_package["prerequisites"], "work_package.prerequisites")
        == ["oracle.musl-toolchain", "libc.errno-tls"],
        "header ABI matrix prerequisite order changed",
    )
    for field in (
        "blocker",
        "baseline_contract",
        "focused_evidence_command",
        "family_aggregate_command",
        "product_command",
        "negative_scope",
        "expected_transition",
    ):
        require(isinstance(work_package[field], str) and work_package[field], f"work_package.{field} is invalid")
    require(
        work_package["focused_evidence_command"] == "./scripts/dev-x86_64.sh header-abi-matrix",
        "header ABI matrix focused command drifted",
    )
    require(
        work_package["family_aggregate_command"]
        == "./scripts/dev-x86_64.sh campaign-family libc.headers-layouts",
        "header ABI matrix aggregate command drifted",
    )
    require(
        string_list(work_package["evidence"], "work_package.evidence")
        == ["generated-x86-prototype-layout-matrix"],
        "header ABI matrix evidence identifier drifted",
    )
    string_list(work_package["dependent_work"], "work_package.dependent_work")
    source_owners = set(string_list(work_package["source_owners"], "work_package.source_owners"))
    for owner in (
        "compat/x86_64/header_abi_matrix.toml",
        "compat/x86_64/header_abi_matrix.py",
        "compat/x86_64/run_header_abi_matrix.sh",
        "compat/x86_64/tests/test_header_abi_matrix.py",
        "compat/x86_64/header_callable_inventory.toml",
        "compat/x86_64/header_callable_inventory.py",
        "compat/x86_64/header_callable_inventory.json",
        "compat/x86_64/header_callable_extension_contract.toml",
        "compat/x86_64/header_callable_extension_contract.py",
        "compat/x86_64/tests/test_header_callable_extension_contract.py",
        "compat/x86_64/public_headers.txt",
        "compat/x86_64/headers-layouts-foundation.toml",
        "compat/x86_64/parity.toml",
        "compat/x86_64/validate_parity_ledger.py",
        "scripts/dev-x86_64.sh",
    ):
        require(owner in source_owners, f"header ABI matrix work package omits {owner}")

    raw_exceptions = raw["oracle_not_applicable"]
    require(isinstance(raw_exceptions, list), "header ABI matrix oracle exceptions are invalid")
    exceptions: dict[tuple[str, str], str] = {}
    for index, entry in enumerate(raw_exceptions):
        location = f"oracle_not_applicable[{index}]"
        require(isinstance(entry, Mapping) and set(entry) == {"header", "profile", "reason"}, f"{location} keys changed")
        header = entry["header"]
        profile = entry["profile"]
        reason = entry["reason"]
        require(isinstance(header, str) and header, f"{location}.header is invalid")
        require(isinstance(profile, str) and profile, f"{location}.profile is invalid")
        require(isinstance(reason, str) and reason, f"{location}.reason is invalid")
        key = (header, profile)
        require(key not in exceptions, f"{location} duplicates an oracle exception")
        exceptions[key] = reason
    require(
        tuple(exceptions)
        == (("aio.h", "c11-strict"),),
        "header ABI matrix oracle exception roster changed",
    )
    return MatrixContract(
        public_headers=public_headers,
        callable_inventory=callable_records,
        generated_report=generated_report,
        callable_extension_contract=callable_extension_contract_path,
        reviewed_callable_extensions=reviewed_callable_extensions,
        profiles=inventory_contract.profiles,
        oracle_not_applicable=exceptions,
        work_package=dict(work_package),
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def header_tree_digest(root: Path) -> str:
    """Hash the actual candidate include tree and reject non-physical inputs.

    The compiler can only be invalidated by files it can reach under the
    project include root.  A digest of the relevant physical tree binds those
    bytes without dragging feature-provider accounting into this compiler
    evidence.  Symlinks are rejected rather than resolved so a checked report
    cannot silently depend on a file outside the checkout.
    """
    require(root.is_dir() and not root.is_symlink(), f"candidate include root is unsafe: {root}")
    try:
        physical_root = root.resolve(strict=True)
    except OSError as error:
        raise HeaderAbiMatrixError(f"cannot resolve candidate include root {root}: {error}") from error
    require(
        physical_root == root,
        f"candidate include root must be a physical path without symlinked parents: {root}",
    )
    digest = hashlib.sha256()
    digest.update(b"crabc.x86_64-header-include-tree/v1\0")

    def visit(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda entry: entry.name)
        except OSError as error:
            raise HeaderAbiMatrixError(f"cannot read candidate include directory {directory}: {error}") from error
        for entry in entries:
            relative = entry.relative_to(root).as_posix()
            require(not entry.is_symlink(), f"candidate include tree contains a symlink: {relative}")
            try:
                physical_entry = entry.resolve(strict=True)
            except OSError as error:
                raise HeaderAbiMatrixError(f"cannot resolve candidate include entry {relative}: {error}") from error
            require(
                path_is_within(physical_entry, physical_root),
                f"candidate include tree escapes its physical root: {relative}",
            )
            if entry.is_dir():
                digest.update(b"directory\0")
                digest.update(relative.encode("utf-8"))
                digest.update(b"\0")
                visit(entry)
            elif entry.is_file():
                digest.update(b"file\0")
                digest.update(relative.encode("utf-8"))
                digest.update(b"\0")
                digest.update(sha256_file(entry).encode("ascii"))
                digest.update(b"\0")
            else:
                raise HeaderAbiMatrixError(f"candidate include tree contains a non-regular entry: {relative}")

    visit(root)
    return digest.hexdigest()


def profile_input_records(profiles: Sequence[callable_inventory.Profile]) -> list[dict[str, Any]]:
    """Render the exact compiler language/profile inputs in stable order."""
    records: list[dict[str, Any]] = []
    identifiers: set[str] = set()
    for profile in profiles:
        require(profile.identifier not in identifiers, f"compiler profile is duplicated: {profile.identifier}")
        identifiers.add(profile.identifier)
        records.append(
            {
                "defines": list(profile.defines),
                "id": profile.identifier,
                "language": profile.language,
                "standard": profile.standard,
            }
        )
    require(bool(records), "compiler profile input is empty")
    return records


def oracle_exception_records(
    oracle_not_applicable: Mapping[tuple[str, str], str],
) -> list[dict[str, str]]:
    """Render every explicit source-oracle exception as an input fact."""
    records: list[dict[str, str]] = []
    for (header, profile), reason in sorted(oracle_not_applicable.items()):
        require(
            isinstance(header, str)
            and header
            and isinstance(profile, str)
            and profile
            and isinstance(reason, str)
            and reason,
            "compiler oracle exception input is invalid",
        )
        records.append({"header": header, "profile": profile, "reason": reason})
    return records


def physical_x86_work_directory(name: str, *, architecture: str = "x86_64") -> Path:
    """Create one named physical x86 header-collector root below this checkout."""
    require(
        isinstance(name, str) and name and "/" not in name and "\\" not in name and name not in {".", ".."},
        "compiler collection work directory name is unsafe",
    )
    require(architecture in {"x86_64", "aarch64"}, "compiler collection architecture is unsafe")
    work_directory = ROOT / ".work" / architecture / name
    try:
        physical_checkout = ROOT.resolve(strict=True)
    except OSError as error:
        raise HeaderAbiMatrixError(f"cannot resolve checkout root {ROOT}: {error}") from error
    require(ROOT.is_dir() and not ROOT.is_symlink(), "checkout root is unsafe")
    current = ROOT
    for component in work_directory.relative_to(ROOT).parts:
        current = current / component
        if current.exists() or current.is_symlink():
            require(current.is_dir() and not current.is_symlink(), f"compiler collection work directory is unsafe: {current}")
        else:
            current.mkdir()
        try:
            physical_current = current.resolve(strict=True)
        except OSError as error:
            raise HeaderAbiMatrixError(f"cannot resolve compiler collection work directory {current}: {error}") from error
        require(
            path_is_within(physical_current, physical_checkout),
            f"compiler collection work directory escapes checkout: {current}",
        )
    return work_directory


def physical_collection_work_directory() -> Path:
    """Create the ABI declaration collector's physical scratch root."""
    return physical_x86_work_directory("header-abi-matrix")


def remove_successful_collection_workspace(workspace: Path, work_root: Path) -> None:
    """Remove only a fresh, physical successful-run directory we created."""
    require(workspace.parent == work_root, "compiler collection cleanup target is not a direct run directory")
    require(workspace.is_dir() and not workspace.is_symlink(), "compiler collection cleanup target is unsafe")
    physical_workspace = workspace.resolve(strict=True)
    physical_work_root = work_root.resolve(strict=True)
    require(
        path_is_within(physical_workspace, physical_work_root),
        "compiler collection cleanup target escapes work root",
    )
    shutil.rmtree(workspace)


def report_retained_collection_workspace(workspace: Path) -> None:
    """Surface an inspectable failure path without making matrix rows unstable."""
    print(
        f"x86 header ABI matrix: compiler scratch retained at {workspace.relative_to(ROOT)}",
        file=sys.stderr,
    )


def bounded_collection_workers(workers: int) -> int:
    require(
        type(workers) is int and 1 <= workers <= MAX_COLLECTION_WORKERS,
        f"compiler collection workers must be an integer from 1 through {MAX_COLLECTION_WORKERS}",
    )
    return workers


def run_compiler_command(
    command: Sequence[str],
    *,
    timeout_seconds: float,
    job_control: CompilerJobControl | None = None,
    temporary_directory: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run one compiler command in its own process group with finite cleanup."""
    require(
        isinstance(timeout_seconds, (int, float))
        and not isinstance(timeout_seconds, bool)
        and math.isfinite(float(timeout_seconds))
        and timeout_seconds > 0,
        "compiler job timeout must be positive",
    )
    if job_control is not None and job_control.is_cancelled():
        raise CompilerJobCancelled("compiler collection was cancelled before starting a job")
    environment = None
    if temporary_directory is not None:
        require(
            temporary_directory.is_dir() and not temporary_directory.is_symlink(),
            f"compiler job temporary directory is unsafe: {temporary_directory}",
        )
        try:
            physical_temporary_directory = temporary_directory.resolve(strict=True)
        except OSError as error:
            raise HeaderAbiMatrixError(
                f"cannot resolve compiler job temporary directory {temporary_directory}: {error}"
            ) from error
        require(
            physical_temporary_directory == temporary_directory,
            f"compiler job temporary directory must be physical: {temporary_directory}",
        )
        environment = os.environ.copy()
        environment["TMPDIR"] = str(temporary_directory)
    try:
        process = subprocess.Popen(
            list(command),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            env=environment,
        )
    except OSError as error:
        raise HeaderAbiMatrixError(f"cannot start compiler command: {error}") from error
    registered = False
    try:
        if job_control is not None:
            registered = job_control.register(process)
            if not registered:
                signal_compiler_process_group(process, signal.SIGKILL)
                raise CompilerJobCancelled("compiler collection was cancelled while starting a job")
        try:
            stdout, stderr = process.communicate(timeout=float(timeout_seconds))
        except subprocess.TimeoutExpired:
            stop_and_reap_compiler_process(process, signal.SIGTERM)
            raise CompilerCommandTimeout(f"compiler command timed out after {timeout_seconds:g} seconds")
        if job_control is not None and job_control.is_cancelled():
            raise CompilerJobCancelled("compiler collection was cancelled")
        return subprocess.CompletedProcess(list(command), process.returncode, stdout, stderr)
    except BaseException:
        stop_and_reap_compiler_process(process, signal.SIGKILL)
        raise
    finally:
        if job_control is not None and registered:
            job_control.unregister(process)


def signature_digest(signature: str) -> str:
    return hashlib.sha256(signature.encode("utf-8")).hexdigest()


def fact(kind: str, name: str, signature: str) -> dict[str, str]:
    """Make one stable, compiler-derived named declaration-form fact."""
    require(kind in FACT_KINDS, f"unsupported ABI fact kind: {kind}")
    require(name and "\n" not in name, "ABI fact name is invalid")
    require(signature and "\n" not in signature, "ABI fact signature is invalid")
    return {
        "kind": kind,
        "name": name,
        "signature": signature,
        "signature_sha256": signature_digest(signature),
    }


def source_header(
    node: Mapping[str, Any],
    header_root: Path,
    locations: Mapping[int, tuple[str | None, int | None]],
) -> str | None:
    return callable_inventory.source_path_for_location(
        node.get("loc"), header_root, locations
    )


def has_explicit_source_file(location: object) -> bool:
    """Distinguish an omitted compact-AST path from a known foreign source."""

    if not isinstance(location, Mapping):
        return False
    candidates: list[object] = [location]
    for key in ("spellingLoc", "expansionLoc"):
        nested = location.get(key)
        if isinstance(nested, Mapping):
            candidates.append(nested)
    return any(
        isinstance(candidate, Mapping)
        and isinstance(candidate.get("file"), str)
        and bool(candidate["file"])
        for candidate in candidates
    )


def is_compact_source_location(location: object) -> bool:
    """Recognize a source-coordinate record with its repeated file omitted."""

    return (
        isinstance(location, Mapping)
        and isinstance(location.get("offset"), int)
        and isinstance(location.get("col"), int)
        and isinstance(location.get("line"), int)
    )


def normalize_type_spelling(
    value: str,
    path_roots: Sequence[tuple[Path, str]],
    anonymous_type_identities: Mapping[str, str] | None = None,
) -> str:
    """Normalize anonymous-type provenance through structural AST identities.

    Clang spells anonymous member types with the declaration's file, line, and
    column. Coordinates only locate the corresponding anonymous AST node;
    `anonymous_type_identities` preserves that node's recursive structural
    owner, local ordinal, and shape. A blank line or comment therefore cannot
    create ABI debt, while distinct anonymous declarations, including nested
    and promoted members, remain distinct facts.
    """

    def replace(match: re.Match[str]) -> str:
        location = anonymous_type_location_key(
            match["path"], int(match["line"]), int(match["column"]), path_roots
        )
        if anonymous_type_identities is not None:
            identity = anonymous_type_identities.get(location)
            if identity is not None:
                return f"(anonymous {identity})"
        return f"(unnamed at {location})"

    return ANONYMOUS_TYPE_LOCATION.sub(replace, value)


def anonymous_type_location_key(
    source_path: str, line: int, column: int, path_roots: Sequence[tuple[Path, str]]
) -> str:
    """Render one compiler anonymous-type coordinate as a repository-local key."""

    source = Path(source_path)
    try:
        resolved_source = source.resolve()
    except OSError:
        resolved_source = source
    for root, label in ((root.resolve(), label) for root, label in path_roots):
        try:
            relative = resolved_source.relative_to(root).as_posix()
        except ValueError:
            continue
        return f"{label}/{relative}:{line}:{column}"
    # The compiler-provided path can only be an input outside the three
    # controlled roots. Preserve its basename and position without leaking a
    # machine-specific checkout prefix into the report.
    return f"external/{source.name}:{line}:{column}"


def anonymous_type_node_location_key(
    node: Mapping[str, Any], path_roots: Sequence[tuple[Path, str]]
) -> str | None:
    """Return the compiler coordinate that names one anonymous AST node."""

    location = node.get("loc")
    if not isinstance(location, Mapping):
        return None
    candidates: list[object] = [location]
    for field in ("spellingLoc", "expansionLoc"):
        nested = location.get(field)
        if isinstance(nested, Mapping):
            candidates.append(nested)
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            continue
        source_path = candidate.get("file")
        line = candidate.get("line")
        column = candidate.get("col")
        if (
            isinstance(source_path, str)
            and source_path
            and not source_path.startswith("<")
            and isinstance(line, int)
            and line > 0
            and isinstance(column, int)
            and column > 0
        ):
            return anonymous_type_location_key(source_path, line, column, path_roots)
    return None


@dataclass(frozen=True)
class AnonymousTypeNode:
    """One unnamed enum or record with a coordinate used only for AST lookup."""

    location_key: str
    structural_anchor: str
    node: Mapping[str, Any]


def anonymous_type_identities(
    ast: Mapping[str, Any], path_roots: Sequence[tuple[Path, str]]
) -> dict[str, str]:
    """Map compiler anonymous coordinates to stable owner/ordinal/shape facts.

    `qualType` refers to anonymous declarations by source coordinate. The map
    converts that incidental lookup key into a structural identity: public
    header, enclosing named declaration chain, anonymous kind, and local
    ordinal. Its rendered enum or record shape remains part of the identity.
    A record shape resolves nested anonymous member identities recursively, so
    a change below an otherwise stable outer anonymous record reaches every
    named declaration that exposes that record.
    """

    nodes: list[AnonymousTypeNode] = []
    seen_locations: set[str] = set()
    ordinals: Counter[tuple[str, tuple[str, ...], str]] = Counter()
    last_public_header: str | None = None

    def visit(
        node: Mapping[str, Any], owner: tuple[str, ...], current_header: str | None
    ) -> None:
        nonlocal last_public_header
        kind = node.get("kind")
        location_key = anonymous_type_node_location_key(node, path_roots)
        header = current_header
        if location_key is not None and location_key.startswith("public/"):
            header = location_key.rsplit(":", 2)[0]
            last_public_header = header
        elif is_compact_source_location(node.get("loc")):
            header = current_header or last_public_header
            location = node["loc"]
            assert isinstance(location, Mapping)
            line = location.get("line")
            column = location.get("col")
            if header is not None and isinstance(line, int) and isinstance(column, int):
                location_key = f"{header}:{line}:{column}"

        child_owner = owner
        name = node.get("name")
        if kind in {"RecordDecl", "CXXRecordDecl", "EnumDecl"} and isinstance(name, str) and name:
            child_owner = owner + (f"{kind}:{name}",)
        elif kind in {"RecordDecl", "CXXRecordDecl", "EnumDecl"} and not name:
            is_record = kind in {"RecordDecl", "CXXRecordDecl"}
            if (
                location_key is not None
                and location_key.startswith("public/")
                and (not is_record or node.get("completeDefinition") is True)
            ):
                if location_key not in seen_locations:
                    header_owner = header or location_key.rsplit(":", 2)[0]
                    ordinal_key = (header_owner, owner, str(kind))
                    ordinal = ordinals[ordinal_key]
                    ordinals[ordinal_key] += 1
                    anchor = "/".join(
                        (header_owner, *owner, f"{kind.lower()}#{ordinal}")
                    )
                    nodes.append(AnonymousTypeNode(location_key, anchor, node))
                    seen_locations.add(location_key)
                else:
                    anchor = next(
                        entry.structural_anchor
                        for entry in nodes
                        if entry.location_key == location_key
                    )
                child_owner = owner + (anchor.rsplit("/", 1)[-1],)

        children = node.get("inner")
        if isinstance(children, list):
            for child in children:
                if isinstance(child, Mapping):
                    visit(child, child_owner, header)

    visit(ast, ("translation-unit",), None)
    entries = {entry.location_key: entry for entry in nodes}
    completed: dict[str, str] = {}
    resolving: set[str] = set()

    class RecursiveAnonymousIdentities(dict[str, str]):
        """Resolve nested source-coordinate references on demand."""

        def get(self, key: str, default: str | None = None) -> str | None:
            if key not in entries:
                return default
            return resolve(key)

    identities = RecursiveAnonymousIdentities()

    def resolve(location_key: str) -> str:
        prior = completed.get(location_key)
        if prior is not None:
            return prior
        entry = entries[location_key]
        if location_key in resolving:
            # An anonymous type can only form a source-level cycle through a
            # reference. Its stable owner/ordinal remains the finite identity
            # fact at that edge; the surrounding record still records every
            # other reachable member shape.
            return f"{entry.structural_anchor}=<recursive>"
        resolving.add(location_key)
        try:
            kind = entry.node.get("kind")
            if kind == "EnumDecl":
                shape = enum_signature(entry.node)
            else:
                shape = record_signature(entry.node, path_roots, identities)
                require(shape is not None, "anonymous record shape is invalid")
            identity = f"{entry.structural_anchor}={shape}"
            completed[location_key] = identity
            return identity
        finally:
            resolving.remove(location_key)

    return {location_key: resolve(location_key) for location_key in entries}


def qualified_type(
    node: Mapping[str, Any],
    path_roots: Sequence[tuple[Path, str]] = (),
    anonymous_type_identities: Mapping[str, str] | None = None,
) -> str | None:
    type_info = node.get("type")
    if not isinstance(type_info, Mapping):
        return None
    value = type_info.get("qualType")
    if not isinstance(value, str) or not value:
        return None
    return normalize_type_spelling(value, path_roots, anonymous_type_identities)


def constant_expression_value(node: Mapping[str, Any]) -> str | None:
    """Return Clang's evaluated integer value from a declaration subtree."""

    direct = node.get("value")
    if isinstance(direct, str) and direct:
        return direct
    stack = [child for child in node.get("inner", []) if isinstance(child, Mapping)]
    while stack:
        child = stack.pop()
        value = child.get("value")
        if child.get("kind") in {"ConstantExpr", "IntegerLiteral"} and isinstance(value, str) and value:
            return value
        stack.extend(grandchild for grandchild in child.get("inner", []) if isinstance(grandchild, Mapping))
    return None


def field_signature(
    node: Mapping[str, Any],
    path_roots: Sequence[tuple[Path, str]] = (),
    anonymous_type_identities: Mapping[str, str] | None = None,
    anonymous_ordinal: int | None = None,
) -> str | None:
    name = node.get("name")
    type_name = qualified_type(node, path_roots, anonymous_type_identities)
    if type_name is None:
        return None
    if not isinstance(name, str) or not name:
        require(
            isinstance(anonymous_ordinal, int) and anonymous_ordinal >= 0,
            "unnamed record field ordinal is invalid",
        )
        # Clang represents a promoted anonymous record/union as an implicit,
        # unnamed FieldDecl. Retain every unnamed field, including a
        # zero-width bitfield, because omitting it would hide a structural
        # member or layout-affecting source fact.
        name = f"<anonymous-field#{anonymous_ordinal}>"
    bit_width = node.get("bitWidth")
    suffix = ""
    if isinstance(bit_width, Mapping):
        value = bit_width.get("value")
        if isinstance(value, str) and value:
            suffix = f":{value}"
    if node.get("isBitfield") is True:
        value = constant_expression_value(node)
        require(value is not None, f"compiler bitfield width is missing for {name}")
        suffix = f":{value}"
    return f"{name}:{type_name}{suffix}"


def record_signature(
    node: Mapping[str, Any],
    path_roots: Sequence[tuple[Path, str]] = (),
    anonymous_type_identities: Mapping[str, str] | None = None,
) -> str | None:
    tag = node.get("tagUsed")
    require(isinstance(tag, str) and tag in {"struct", "union"}, "record tag is invalid")
    if node.get("completeDefinition") is not True:
        return f"{tag};"
    fields: list[str] = []
    anonymous_ordinal = 0
    for child in node.get("inner", []):
        if not isinstance(child, Mapping) or child.get("kind") != "FieldDecl":
            continue
        name = child.get("name")
        field_ordinal: int | None = None
        if not isinstance(name, str) or not name:
            field_ordinal = anonymous_ordinal
            anonymous_ordinal += 1
        signature = field_signature(
            child,
            path_roots,
            anonymous_type_identities,
            field_ordinal,
        )
        if signature is not None:
            fields.append(signature)
    return f"{tag}" + "{" + ",".join(fields) + "}"


def enum_signature(node: Mapping[str, Any]) -> str:
    values: list[str] = []
    for child in node.get("inner", []):
        if not isinstance(child, Mapping) or child.get("kind") != "EnumConstantDecl":
            continue
        name = child.get("name")
        if not isinstance(name, str) or not name:
            continue
        value = constant_expression_value(child)
        rendered = value if value is not None else "<implicit>"
        values.append(f"{name}={rendered}")
    return "enum{" + ",".join(values) + "}"


def function_signature(
    node: Mapping[str, Any],
    path_roots: Sequence[tuple[Path, str]] = (),
    anonymous_type_identities: Mapping[str, str] | None = None,
) -> str | None:
    type_name = qualified_type(node, path_roots, anonymous_type_identities)
    if type_name is None:
        return None
    mangled = node.get("mangledName")
    if isinstance(mangled, str) and mangled:
        return f"{type_name}|mangled={mangled}"
    return type_name


def fact_priority(entry: Mapping[str, str]) -> tuple[int, str]:
    signature = entry["signature"]
    return (1 if entry["kind"] == "record" and "{" in signature else 0, signature)


def canonical_facts(records: Iterable[Mapping[str, str]]) -> list[dict[str, str]]:
    """Collapse repeated AST declarations without relying on compiler node IDs."""
    selected: dict[tuple[str, str], dict[str, str]] = {}
    for raw in records:
        entry = fact(str(raw["kind"]), str(raw["name"]), str(raw["signature"]))
        key = (entry["kind"], entry["name"])
        prior = selected.get(key)
        if prior is None or fact_priority(entry) > fact_priority(prior):
            selected[key] = entry
    return [selected[key] for key in sorted(selected)]


def discover_ast_facts(
    ast: Mapping[str, Any],
    header_root: Path,
    primary_header: str | None = None,
    path_roots: Sequence[tuple[Path, str]] | None = None,
) -> list[dict[str, str]]:
    """Extract named declarations visible through one isolated direct include.

    Global bare-location reconstruction resolves normal compact AST locations
    to their physical declaration source before this traversal. A deliberately
    narrow direct-include fallback remains for records whose location is still
    unresolved, preserving the direct consumer boundary without assigning an
    include-stack file as declaration provenance.
    """
    discovered: list[dict[str, str]] = []
    path_roots = ((header_root, "public"),) if path_roots is None else path_roots
    anonymous_identities = anonymous_type_identities(ast, path_roots)
    locations = callable_inventory.reconstruct_source_locations(ast)
    stack: list[tuple[Mapping[str, Any], bool]] = [(ast, False)]
    last_header_provenance: str | None = None
    while stack:
        node, inside_function = stack.pop()
        kind = node.get("kind")
        child_inside_function = inside_function or kind == "FunctionDecl"
        children = node.get("inner")
        if isinstance(children, list):
            stack.extend(
                (child, child_inside_function)
                for child in reversed(children)
                if isinstance(child, Mapping)
            )
        location = node.get("loc")
        physical_header = source_header(node, header_root, locations)
        if physical_header is not None:
            last_header_provenance = physical_header
        elif has_explicit_source_file(location):
            last_header_provenance = None
        if kind not in {
            "TypedefDecl",
            "RecordDecl",
            "CXXRecordDecl",
            "EnumDecl",
            "VarDecl",
            "FunctionDecl",
        }:
            continue
        if kind == "VarDecl" and inside_function:
            continue
        visible_header = physical_header
        if (
            visible_header is None
            and primary_header is not None
            and last_header_provenance is not None
            and is_compact_source_location(location)
        ):
            visible_header = last_header_provenance
        if visible_header is None:
            continue
        name = node.get("name")
        if not isinstance(name, str) or not name:
            continue
        if kind == "TypedefDecl":
            signature = qualified_type(node, path_roots, anonymous_identities)
            if signature is not None:
                discovered.append(fact("typedef", name, signature))
        elif kind in {"RecordDecl", "CXXRecordDecl"}:
            signature = record_signature(node, path_roots, anonymous_identities)
            if signature is not None:
                discovered.append(fact("record", name, signature))
        elif kind == "EnumDecl":
            discovered.append(fact("enum", name, enum_signature(node)))
        elif kind == "VarDecl":
            signature = qualified_type(node, path_roots, anonymous_identities)
            if signature is not None:
                discovered.append(fact("variable", name, signature))
        elif kind == "FunctionDecl":
            signature = function_signature(node, path_roots, anonymous_identities)
            if signature is not None:
                discovered.append(fact("function", name, signature))
    return canonical_facts(discovered)


def macro_definition(line: str) -> tuple[str, str] | None:
    """Parse a compiler-emitted -dD record, never an input header line."""
    prefix = "#define "
    if not line.startswith(prefix):
        return None
    definition = line[len(prefix) :]
    index = 0
    while index < len(definition) and (definition[index].isalnum() or definition[index] == "_"):
        index += 1
    name = definition[:index]
    if not name:
        return None
    form = "function-like" if index < len(definition) and definition[index] == "(" else "object-like"
    return (name, f"{form}:{definition[index:]}")


def macro_undefinition(line: str) -> str | None:
    """Read a compiler-emitted macro state removal."""

    prefix = "#undef "
    if not line.startswith(prefix):
        return None
    name = line[len(prefix) :].strip()
    if not name or any(not (character.isalnum() or character == "_") for character in name):
        return None
    return name


def discover_macro_facts(preprocessed: str, header_root: Path) -> list[dict[str, str]]:
    """Extract final active macro replacement forms with compiler provenance."""
    current_path: Path | None = None
    resolved_root = header_root.resolve()
    active: dict[str, dict[str, str]] = {}
    for raw_line in preprocessed.splitlines():
        marker = callable_inventory.preprocessor_marker_path(raw_line)
        if marker is not None:
            current_path = None
            if not marker.startswith("<"):
                try:
                    candidate = Path(marker).resolve()
                    candidate.relative_to(resolved_root)
                    current_path = candidate
                except (OSError, ValueError):
                    current_path = None
            continue
        undefined = macro_undefinition(raw_line)
        if undefined is not None:
            active.pop(undefined, None)
            continue
        macro = macro_definition(raw_line)
        if macro is not None:
            name, signature = macro
            if current_path is None:
                active.pop(name, None)
            else:
                active[name] = fact("macro", name, signature)
    return canonical_facts(active.values())


def compare_facts(
    candidate_facts: Iterable[Mapping[str, str]], reference_facts: Iterable[Mapping[str, str]]
) -> dict[str, Any]:
    """Compare compiler-emitted declaration forms without hiding their spelling."""
    candidate = {(str(fact["kind"]), str(fact["name"])): str(fact["signature"]) for fact in candidate_facts}
    reference = {(str(fact["kind"]), str(fact["name"])): str(fact["signature"]) for fact in reference_facts}
    candidate_only = [
        {"kind": kind, "name": name, "signature": candidate[(kind, name)]}
        for kind, name in sorted(set(candidate) - set(reference))
    ]
    reference_only = [
        {"kind": kind, "name": name, "signature": reference[(kind, name)]}
        for kind, name in sorted(set(reference) - set(candidate))
    ]
    incompatible = [
        {
            "candidate_signature": candidate[(kind, name)],
            "kind": kind,
            "name": name,
            "reference_signature": reference[(kind, name)],
        }
        for kind, name in sorted(set(candidate) & set(reference))
        if candidate[(kind, name)] != reference[(kind, name)]
    ]
    matched_count = sum(
        1
        for key in set(candidate) & set(reference)
        if candidate[key] == reference[key]
    )
    return {
        "candidate_only": candidate_only,
        "candidate_only_count": len(candidate_only),
        "incompatible": incompatible,
        "incompatible_count": len(incompatible),
        "matched_count": matched_count,
        "reference_only": reference_only,
        "reference_only_count": len(reference_only),
    }


def scope_cut_record() -> callable_inventory.ScopeCutRecord:
    try:
        return callable_inventory.scope_cut_record()
    except callable_inventory.InventoryError as error:
        raise HeaderAbiMatrixError(str(error)) from error


def split_scope_cut_facts(
    facts: Iterable[Mapping[str, str]], scope_cut: callable_inventory.ScopeCutRecord
) -> tuple[list[Mapping[str, str]], list[dict[str, str]]]:
    """Separate reference declarations a recorded scope cut removes from retained ones."""

    retained: list[Mapping[str, str]] = []
    cut: list[dict[str, str]] = []
    for entry in facts:
        if scope_cut.covers_fact(str(entry["kind"]), str(entry["name"])):
            cut.append({"kind": str(entry["kind"]), "name": str(entry["name"]), "signature": str(entry["signature"])})
        else:
            retained.append(entry)
    return retained, sorted(cut, key=lambda entry: (entry["kind"], entry["name"]))


def facts_summary(records: Sequence[Mapping[str, str]]) -> dict[str, Any]:
    return {
        "count": len(records),
        "kind_counts": dict(sorted(Counter(record["kind"] for record in records).items())),
    }


def compiler_profile(
    *,
    compiler: str,
    profile: callable_inventory.Profile,
    header: str,
    header_root: Path,
    resource_include: Path,
    linux_uapi_include: Path,
    work_dir: Path,
    timeout_seconds: float = DEFAULT_COMPILER_JOB_TIMEOUT_SECONDS,
    job_control: CompilerJobControl | None = None,
) -> tuple[str, str, list[dict[str, str]]]:
    temporary_directory = work_dir / "tmp"
    temporary_directory.mkdir(exist_ok=True)
    require(
        temporary_directory.is_dir() and not temporary_directory.is_symlink(),
        f"compiler job temporary directory is unsafe: {temporary_directory}",
    )
    source = work_dir / ("probe.cpp" if profile.language == "cxx" else "probe.c")
    source.write_text(f"#include <{header}>\n", encoding="utf-8")
    ast_result = run_compiler_command(
        callable_inventory.compiler_command(
            compiler,
            profile,
            header_root,
            resource_include,
            linux_uapi_include,
            source,
            ast=True,
            preprocess=False,
        ),
        timeout_seconds=timeout_seconds,
        job_control=job_control,
        temporary_directory=temporary_directory,
    )
    if ast_result.returncode != 0:
        diagnostic = next((line.strip() for line in ast_result.stderr.splitlines() if line.strip()), "compiler produced no diagnostic")
        return ("failed", diagnostic, [])
    try:
        ast = json.loads(ast_result.stdout)
    except json.JSONDecodeError as error:
        raise HeaderAbiMatrixError(f"compiler did not emit JSON AST for {header}:{profile.identifier}: {error}") from error
    require(isinstance(ast, Mapping), f"compiler AST root is invalid for {header}:{profile.identifier}")

    macro_result = run_compiler_command(
        callable_inventory.compiler_command(
            compiler,
            profile,
            header_root,
            resource_include,
            linux_uapi_include,
            source,
            ast=False,
            preprocess=True,
        ),
        timeout_seconds=timeout_seconds,
        job_control=job_control,
        temporary_directory=temporary_directory,
    )
    if macro_result.returncode != 0:
        diagnostic = next((line.strip() for line in macro_result.stderr.splitlines() if line.strip()), "compiler produced no diagnostic")
        return ("failed", diagnostic, [])
    return (
        "ok",
        "compiler AST and preprocessor declaration-form records",
        canonical_facts(
            [
                *discover_ast_facts(
                    ast,
                    header_root,
                    header,
                    (
                        (header_root, "public"),
                        (resource_include, "compiler-resource"),
                        (linux_uapi_include, "linux-uapi"),
                    ),
                ),
                *discover_macro_facts(macro_result.stdout, header_root),
            ]
        ),
    )


@dataclass(frozen=True)
class RawCompilerProfileResult:
    """One isolated compiler row with its uncollapsed AST and PP evidence.

    The declaration inventory owns persistence and interpretation of these
    artifacts.  This narrow adapter only preserves the ABI matrix's established
    compiler argv, timeout, process-group cancellation, and isolated TMPDIR
    behavior so the existing matrix continues to expose exactly its prior
    canonical-fact output by default.
    """

    ast_command: tuple[str, ...]
    ast_returncode: int
    ast_stderr: str
    ast_stdout: str
    detail: str
    preprocess_command: tuple[str, ...] | None
    preprocess_returncode: int | None
    preprocess_stderr: str | None
    preprocess_stdout: str | None
    source: Path
    status: str


def compiler_profile_raw_artifacts(
    *,
    compiler: str,
    profile: callable_inventory.Profile,
    header: str,
    header_root: Path,
    resource_include: Path,
    linux_uapi_include: Path,
    work_dir: Path,
    timeout_seconds: float = DEFAULT_COMPILER_JOB_TIMEOUT_SECONDS,
    job_control: CompilerJobControl | None = None,
) -> RawCompilerProfileResult:
    """Compile one direct include while retaining raw AST and PP outputs.

    This is deliberately parallel to :func:`compiler_profile`; callers that
    need raw provenance can retain it, while the established matrix remains
    free to collapse declaration forms as before.
    """
    temporary_directory = work_dir / "tmp"
    temporary_directory.mkdir(exist_ok=True)
    require(
        temporary_directory.is_dir() and not temporary_directory.is_symlink(),
        f"compiler job temporary directory is unsafe: {temporary_directory}",
    )
    source = work_dir / ("probe.cpp" if profile.language == "cxx" else "probe.c")
    source.write_text(f"#include <{header}>\n", encoding="utf-8")
    ast_command = tuple(
        callable_inventory.compiler_command(
            compiler,
            profile,
            header_root,
            resource_include,
            linux_uapi_include,
            source,
            ast=True,
            preprocess=False,
        )
    )
    ast_result = run_compiler_command(
        ast_command,
        timeout_seconds=timeout_seconds,
        job_control=job_control,
        temporary_directory=temporary_directory,
    )
    if ast_result.returncode != 0:
        diagnostic = next(
            (line.strip() for line in ast_result.stderr.splitlines() if line.strip()),
            "compiler produced no diagnostic",
        )
        return RawCompilerProfileResult(
            ast_command=ast_command,
            ast_returncode=ast_result.returncode,
            ast_stderr=ast_result.stderr,
            ast_stdout=ast_result.stdout,
            detail=diagnostic,
            preprocess_command=None,
            preprocess_returncode=None,
            preprocess_stderr=None,
            preprocess_stdout=None,
            source=source,
            status="failed",
        )
    try:
        ast = json.loads(ast_result.stdout)
    except json.JSONDecodeError as error:
        raise HeaderAbiMatrixError(
            f"compiler did not emit JSON AST for {header}:{profile.identifier}: {error}"
        ) from error
    require(isinstance(ast, Mapping), f"compiler AST root is invalid for {header}:{profile.identifier}")
    preprocess_command = tuple(
        callable_inventory.compiler_command(
            compiler,
            profile,
            header_root,
            resource_include,
            linux_uapi_include,
            source,
            ast=False,
            preprocess=True,
        )
    )
    macro_result = run_compiler_command(
        preprocess_command,
        timeout_seconds=timeout_seconds,
        job_control=job_control,
        temporary_directory=temporary_directory,
    )
    if macro_result.returncode != 0:
        diagnostic = next(
            (line.strip() for line in macro_result.stderr.splitlines() if line.strip()),
            "compiler produced no diagnostic",
        )
        return RawCompilerProfileResult(
            ast_command=ast_command,
            ast_returncode=ast_result.returncode,
            ast_stderr=ast_result.stderr,
            ast_stdout=ast_result.stdout,
            detail=diagnostic,
            preprocess_command=preprocess_command,
            preprocess_returncode=macro_result.returncode,
            preprocess_stderr=macro_result.stderr,
            preprocess_stdout=macro_result.stdout,
            source=source,
            status="failed",
        )
    return RawCompilerProfileResult(
        ast_command=ast_command,
        ast_returncode=ast_result.returncode,
        ast_stderr=ast_result.stderr,
        ast_stdout=ast_result.stdout,
        detail="compiler AST and preprocessor raw declaration records",
        preprocess_command=preprocess_command,
        preprocess_returncode=macro_result.returncode,
        preprocess_stderr=macro_result.stderr,
        preprocess_stdout=macro_result.stdout,
        source=source,
        status="ok",
    )


def collect_tree(
    *,
    tree: str,
    compiler: str,
    profiles: Sequence[callable_inventory.Profile],
    headers: Sequence[str],
    header_root: Path,
    resource_include: Path,
    linux_uapi_include: Path,
    oracle_not_applicable: Mapping[tuple[str, str], str],
    workers: int = DEFAULT_COLLECTION_WORKERS,
    timeout_seconds: float = DEFAULT_COMPILER_JOB_TIMEOUT_SECONDS,
) -> dict[tuple[str, str], dict[str, Any]]:
    """Collect independent profile/header rows with bounded isolated jobs.

    Workspaces are unique below the physical checkout ``.work`` root.  A
    failed compiler row keeps its source artifact for inspection; a clean pass
    removes only its fresh run directory.  Interruptions cancel every compiler
    process group before waiting for the executor to finish.
    """
    workers = bounded_collection_workers(workers)
    require(
        isinstance(timeout_seconds, (int, float))
        and not isinstance(timeout_seconds, bool)
        and math.isfinite(float(timeout_seconds))
        and timeout_seconds > 0,
        "compiler job timeout must be positive",
    )
    results: dict[tuple[str, str], dict[str, Any]] = {}
    work_root = physical_collection_work_directory()
    workspace = Path(tempfile.mkdtemp(prefix=f"{tree}-", dir=work_root))
    job_root = workspace / "jobs"
    job_root.mkdir()
    job_control = CompilerJobControl()
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="header-abi-clang")
    futures: dict[Any, tuple[tuple[str, str], Path]] = {}
    try:
        ordinal = 0
        for profile in profiles:
            for header in headers:
                key = (header, profile.identifier)
                if tree == "reference" and not (header_root / header).is_file():
                    results[key] = {
                        "detail": "header is a project-only extension and has no pinned-musl pathname",
                        "facts": [],
                        "status": "not-in-pinned-inventory",
                    }
                    continue
                job_digest = hashlib.sha256(f"{header}\0{profile.identifier}".encode("utf-8")).hexdigest()[:16]
                work_dir = job_root / f"{ordinal:04d}-{job_digest}"
                work_dir.mkdir()
                ordinal += 1
                future = executor.submit(
                    compiler_profile,
                    compiler=compiler,
                    profile=profile,
                    header=header,
                    header_root=header_root,
                    resource_include=resource_include,
                    linux_uapi_include=linux_uapi_include,
                    work_dir=work_dir,
                    timeout_seconds=float(timeout_seconds),
                    job_control=job_control,
                )
                futures[future] = (key, work_dir)
        for future in as_completed(futures):
            key, _work_dir = futures[future]
            status, detail, facts = future.result()
            if status == "failed" and tree == "reference" and key in oracle_not_applicable:
                status = "oracle-not-applicable"
                detail = oracle_not_applicable[key]
            results[key] = {"detail": detail, "facts": facts, "status": status}
    except KeyboardInterrupt:
        job_control.cancel()
        for future in futures:
            future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)
        report_retained_collection_workspace(workspace)
        raise
    except BaseException as error:
        job_control.cancel()
        for future in futures:
            future.cancel()
        executor.shutdown(wait=True, cancel_futures=True)
        report_retained_collection_workspace(workspace)
        raise HeaderAbiMatrixError(
            f"{tree} compiler collection failed: {error}"
        ) from error
    else:
        executor.shutdown(wait=True)

    failed = [record for record in results.values() if record["status"] == "failed"]
    if failed:
        report_retained_collection_workspace(workspace)
    else:
        remove_successful_collection_workspace(workspace, work_root)
    return results


def build_report(
    *,
    compiler: str,
    project_include: Path,
    musl_include: Path,
    linux_uapi_include: Path,
    contract: MatrixContract | None = None,
    workers: int = DEFAULT_COLLECTION_WORKERS,
    scope_cut: callable_inventory.ScopeCutRecord | None = None,
) -> dict[str, Any]:
    """Compile the finite profile cross-product and return its canonical report."""
    contract = load_contract() if contract is None else contract
    scope_cut = scope_cut_record() if scope_cut is None else scope_cut
    require(project_include.is_dir() and not project_include.is_symlink(), "project include root is unsafe")
    callable_inventory.require_pinned_musl_include(musl_include)
    callable_inventory.require_pinned_linux_uapi_include(linux_uapi_include)
    pinned_headers = callable_inventory.load_headers(contract.public_headers)
    require(callable_inventory.public_header_paths(musl_include) == pinned_headers, "pinned musl public header tree drifted")
    candidate_headers = callable_inventory.candidate_header_paths(
        project_include, pinned_headers, scope_cut_headers=scope_cut.headers
    )
    resource_include = callable_inventory.compiler_resource_include(compiler)
    candidate = collect_tree(
        tree="candidate",
        compiler=compiler,
        profiles=contract.profiles,
        headers=candidate_headers,
        header_root=project_include,
        resource_include=resource_include,
        linux_uapi_include=linux_uapi_include,
        oracle_not_applicable=contract.oracle_not_applicable,
        workers=workers,
    )
    reference = collect_tree(
        tree="reference",
        compiler=compiler,
        profiles=contract.profiles,
        headers=pinned_headers,
        header_root=musl_include,
        resource_include=resource_include,
        linux_uapi_include=linux_uapi_include,
        oracle_not_applicable=contract.oracle_not_applicable,
        workers=workers,
    )

    rows: list[dict[str, Any]] = []
    for header in sorted(set(candidate_headers) | scope_cut.headers):
        for profile in contract.profiles:
            key = (header, profile.identifier)
            if header in scope_cut.headers:
                reference_result = reference[key]
                require(
                    reference_result["status"] == "ok",
                    f"recorded scope-cut header has no comparable reference row: {header}:{profile.identifier}",
                )
                reference_facts = reference_result["facts"]
                rows.append(
                    {
                        "candidate": None,
                        "candidate_status": "scope-cut",
                        "comparison": "scope-cut",
                        "header": header,
                        "profile": profile.identifier,
                        "reference": facts_summary(reference_facts),
                        "reference_status": "ok",
                        "scope_cut": [
                            {"kind": entry["kind"], "name": entry["name"], "signature": entry["signature"]}
                            for entry in reference_facts
                        ],
                    }
                )
                continue
            candidate_result = candidate[key]
            require(candidate_result["status"] == "ok", f"candidate ABI matrix row failed: {header}:{profile.identifier}: {candidate_result['detail']}")
            candidate_facts = candidate_result["facts"]
            still_declared = sorted(
                f"{entry['kind']} {entry['name']}"
                for entry in candidate_facts
                if scope_cut.covers_fact(str(entry["kind"]), str(entry["name"]))
            )
            require(
                not still_declared,
                f"recorded scope-cut declarations are still declared by {header}:{profile.identifier}: {still_declared}",
            )
            row: dict[str, Any] = {
                "candidate": facts_summary(candidate_facts),
                "candidate_status": candidate_result["status"],
                "header": header,
                "profile": profile.identifier,
                "scope_cut": [],
            }
            if header not in pinned_headers:
                row.update(
                    {
                        "comparison": "candidate-only-reviewed-project-c-abi-extension",
                        "reference": None,
                        "reference_status": "not-in-pinned-inventory",
                    }
                )
            else:
                reference_result = reference[key]
                row["reference_status"] = reference_result["status"]
                if reference_result["status"] == "oracle-not-applicable":
                    row.update(
                        {
                            "comparison": "oracle-not-applicable",
                            "reference": None,
                        }
                    )
                else:
                    require(reference_result["status"] == "ok", f"reference ABI matrix row failed: {header}:{profile.identifier}: {reference_result['detail']}")
                    retained_reference, cut_facts = split_scope_cut_facts(reference_result["facts"], scope_cut)
                    row["scope_cut"] = cut_facts
                    comparison = compare_facts(candidate_facts, retained_reference)
                    reviewed_extension = reviewed_declaration_difference(
                        contract,
                        header=header,
                        profile=profile.identifier,
                        difference=comparison,
                    )
                    row.update(
                        {
                            "comparison": (
                                callable_extension_contract.REVIEWED_COMPARISON
                                if reviewed_extension is not None
                                else "matched"
                                if not comparison["candidate_only"]
                                and not comparison["reference_only"]
                                and not comparison["incompatible"]
                                else "mismatch"
                            ),
                            "difference": comparison,
                            "reference": facts_summary(reference_result["facts"]),
                        }
                    )
            rows.append(row)

    require_recorded_declarations_observed(rows, scope_cut)
    comparison_counts = Counter(row["comparison"] for row in rows)
    mismatch_rows = [row for row in rows if row["comparison"] == "mismatch"]
    reviewed_extension_rows = [
        row for row in rows if row["comparison"] == callable_extension_contract.REVIEWED_COMPARISON
    ]
    mismatch_fact_counts = Counter()
    for row in mismatch_rows:
        difference = row["difference"]
        assert isinstance(difference, Mapping)
        for key in ("candidate_only_count", "reference_only_count", "incompatible_count"):
            mismatch_fact_counts[key] += int(difference[key])
    incomplete_reasons = [
        f"{comparison_counts.get('mismatch', 0)} comparable header/profile rows have prototype or named declaration-form differences",
        f"{comparison_counts.get('oracle-not-applicable', 0)} pinned-musl header/profile rows are oracle-not-applicable",
        "record byte layouts, archive linkage, runtime behavior, family promotion, and public support remain outside this partial matrix",
    ]
    return {
        "schema": SCHEMA,
        "contract_schema": CONTRACT_SCHEMA,
        "target": TARGET,
        "platform": PLATFORM,
        "oracle": ORACLE,
        "inputs": {"compiler": compiler},
        "scope": dict(REPORT_SCOPE),
        "work_package": dict(contract.work_package),
        "profiles": [
            {
                "defines": list(profile.defines),
                "id": profile.identifier,
                "language": profile.language,
                "standard": profile.standard,
            }
            for profile in contract.profiles
        ],
        "reviewed_callable_extensions": [
            extension.as_report() for extension in contract.reviewed_callable_extensions.extensions
        ],
        "rows": rows,
        "summary": {
            "candidate_public_header_count": len(candidate_headers),
            "comparison_counts": dict(sorted(comparison_counts.items())),
            "complete": False,
            "incomplete_reasons": incomplete_reasons,
            "mismatch_fact_counts": dict(sorted(mismatch_fact_counts.items())),
            "mismatch_row_count": len(mismatch_rows),
            "pinned_public_header_count": len(pinned_headers),
            "profile_count": len(contract.profiles),
            "reviewed_native_callable_extension_fact_count": sum(
                int(row["difference"]["candidate_only_count"])
                for row in reviewed_extension_rows
            ),
            "reviewed_native_callable_extension_row_count": len(reviewed_extension_rows),
            "row_count": len(rows),
        },
    }


def canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def reviewed_declaration_difference(
    contract: MatrixContract,
    *,
    header: str,
    profile: str,
    difference: Mapping[str, Any],
) -> callable_extension_contract.CallableExtension | None:
    """Keep policy drift inside the ABI matrix's public error boundary."""

    try:
        return callable_extension_contract.review_declaration_difference(
            contract.reviewed_callable_extensions,
            header=header,
            profile=profile,
            difference=difference,
        )
    except callable_extension_contract.CallableExtensionContractError as error:
        raise HeaderAbiMatrixError(f"header ABI extension policy rejected row: {error}") from error


def require_recorded_declarations_observed(rows: Iterable[Mapping[str, Any]], scope_cut: callable_inventory.ScopeCutRecord) -> None:
    """Every recorded declaration cut must be a pinned-reference declaration some row removes."""

    observed = {
        (str(entry["kind"]), str(entry["name"]))
        for row in rows
        for entry in row["scope_cut"]
        if (str(entry["kind"]), str(entry["name"])) in scope_cut.declarations
    }
    missing = sorted(scope_cut.declarations - observed)
    require(not missing, f"recorded scope-cut declarations are not declared by the pinned reference: {missing}")


def validate_scope_cut_facts(value: object, location: str) -> list[Mapping[str, Any]]:
    require(isinstance(value, list), f"{location} must be an array")
    for entry in value:
        require(
            isinstance(entry, Mapping)
            and set(entry) == {"kind", "name", "signature"}
            and entry["kind"] in FACT_KINDS
            and all(isinstance(entry[key], str) and entry[key] for key in entry),
            f"{location} is not reviewable",
        )
    return value


def validate_checked_report(
    report: Mapping[str, Any],
    contract: MatrixContract,
    scope_cut: callable_inventory.ScopeCutRecord | None = None,
) -> None:
    """Reject stale or accidentally promoting checked output without compiling."""
    scope_cut = scope_cut_record() if scope_cut is None else scope_cut
    expected_keys = {
        "schema",
        "contract_schema",
        "target",
        "platform",
        "oracle",
        "inputs",
        "scope",
        "work_package",
        "profiles",
        "reviewed_callable_extensions",
        "rows",
        "summary",
    }
    require(set(report) == expected_keys, "checked header ABI matrix keys changed")
    require(report["schema"] == SCHEMA, "checked header ABI matrix schema changed")
    require(report["contract_schema"] == CONTRACT_SCHEMA, "checked header ABI matrix contract schema changed")
    require(report["target"] == TARGET and report["platform"] == PLATFORM and report["oracle"] == ORACLE, "checked header ABI matrix identity changed")
    scope = report["scope"]
    require(dict(scope) == REPORT_SCOPE if isinstance(scope, Mapping) else False, "checked header ABI matrix scope drifted")
    require(report["work_package"] == dict(contract.work_package), "checked header ABI matrix work package drifted")
    require(
        report["reviewed_callable_extensions"]
        == [extension.as_report() for extension in contract.reviewed_callable_extensions.extensions],
        "checked header ABI matrix reviewed extension roster drifted",
    )
    profiles = report["profiles"]
    expected_profiles = [
        {
            "defines": list(profile.defines),
            "id": profile.identifier,
            "language": profile.language,
            "standard": profile.standard,
        }
        for profile in contract.profiles
    ]
    require(profiles == expected_profiles, "checked header ABI matrix profile roster changed")
    rows = report["rows"]
    require(isinstance(rows, list) and len(rows) == 1330, "checked header ABI matrix row count changed")
    pinned_headers = callable_inventory.load_headers(contract.public_headers)
    candidate_headers = callable_inventory.candidate_header_paths(
        ROOT / "include", pinned_headers, scope_cut_headers=scope_cut.headers
    )
    expected_row_order = [
        (header, profile.identifier)
        for header in sorted(set(candidate_headers) | scope_cut.headers)
        for profile in contract.profiles
    ]
    observed_row_order = [(str(row.get("header", "")), str(row.get("profile", ""))) for row in rows if isinstance(row, Mapping)]
    require(observed_row_order == expected_row_order, "checked header ABI matrix row order changed")
    require(len(observed_row_order) == len(rows), "checked header ABI matrix contains a non-table row")
    comparison_counts = Counter()
    mismatch_fact_counts = Counter()
    reviewed_extension_fact_count = 0
    reviewed_extension_row_count = 0
    observed_oracle_not_applicable: set[tuple[str, str]] = set()
    for row in rows:
        assert isinstance(row, Mapping)
        header = row["header"]
        profile = row["profile"]
        comparison = row.get("comparison")
        require(isinstance(comparison, str), f"checked header ABI matrix comparison is invalid: {header}:{profile}")
        comparison_counts[comparison] += 1
        key = (header, profile)
        cut_facts = validate_scope_cut_facts(row.get("scope_cut"), f"checked header ABI matrix scope cut {header}:{profile}")
        if header in scope_cut.headers:
            reference = row.get("reference")
            require(
                comparison == "scope-cut"
                and row.get("candidate") is None
                and row.get("candidate_status") == "scope-cut"
                and row.get("reference_status") == "ok"
                and isinstance(reference, Mapping)
                and reference.get("count") == len(cut_facts)
                and "difference" not in row,
                f"checked header ABI matrix scope-cut row drifted: {header}:{profile}",
            )
            continue
        require(row.get("candidate_status") == "ok", f"checked header ABI matrix candidate row is not usable: {header}:{profile}")
        require(
            all(scope_cut.covers_fact(str(entry["kind"]), str(entry["name"])) for entry in cut_facts),
            f"checked header ABI matrix scope cut names an unrecorded declaration: {header}:{profile}",
        )
        if header not in pinned_headers:
            require(
                comparison == "candidate-only-reviewed-project-c-abi-extension"
                and row.get("reference") is None
                and row.get("reference_status") == "not-in-pinned-inventory",
                f"checked header ABI matrix project-only row drifted: {header}:{profile}",
            )
            continue
        if key in contract.oracle_not_applicable:
            require(
                comparison == "oracle-not-applicable"
                and row.get("reference") is None
                and row.get("reference_status") == "oracle-not-applicable",
                f"checked header ABI matrix oracle row drifted: {header}:{profile}",
            )
            observed_oracle_not_applicable.add(key)
            continue
        require(row.get("reference_status") == "ok", f"checked header ABI matrix reference row failed: {header}:{profile}")
        require(
            comparison in {"matched", "mismatch", callable_extension_contract.REVIEWED_COMPARISON},
            f"checked header ABI matrix comparison drifted: {header}:{profile}",
        )
        difference = row.get("difference")
        require(isinstance(difference, Mapping), f"checked header ABI matrix difference is invalid: {header}:{profile}")
        require(
            set(difference)
            == {
                "candidate_only",
                "candidate_only_count",
                "incompatible",
                "incompatible_count",
                "matched_count",
                "reference_only",
                "reference_only_count",
            },
            f"checked header ABI matrix difference keys drifted: {header}:{profile}",
        )
        for name, signature_key in (
            ("candidate_only", "signature"),
            ("reference_only", "signature"),
        ):
            entries = difference[name]
            count = difference[f"{name}_count"]
            require(
                isinstance(entries, list) and isinstance(count, int) and count == len(entries),
                f"checked header ABI matrix {name} count is invalid: {header}:{profile}",
            )
            for entry in entries:
                require(
                    isinstance(entry, Mapping)
                    and set(entry) == {"kind", "name", signature_key}
                    and all(isinstance(entry[key], str) and entry[key] for key in entry),
                    f"checked header ABI matrix {name} is not reviewable: {header}:{profile}",
                )
        incompatible_entries = difference["incompatible"]
        incompatible_count = difference["incompatible_count"]
        require(
            isinstance(incompatible_entries, list)
            and isinstance(incompatible_count, int)
            and incompatible_count == len(incompatible_entries),
            f"checked header ABI matrix incompatible count is invalid: {header}:{profile}",
        )
        for entry in incompatible_entries:
            require(
                isinstance(entry, Mapping)
                and set(entry)
                == {"candidate_signature", "kind", "name", "reference_signature"}
                and all(isinstance(entry[key], str) and entry[key] for key in entry),
                f"checked header ABI matrix incompatible fact is not reviewable: {header}:{profile}",
            )
        matched_count = difference["matched_count"]
        require(
            isinstance(matched_count, int) and matched_count >= 0,
            f"checked header ABI matrix matched count is invalid: {header}:{profile}",
        )
        reviewed_extension = reviewed_declaration_difference(
            contract,
            header=header,
            profile=profile,
            difference=difference,
        )
        if reviewed_extension is not None:
            require(
                comparison == callable_extension_contract.REVIEWED_COMPARISON,
                f"checked header ABI matrix reviewed extension comparison drifted: {header}:{profile}",
            )
            reviewed_extension_fact_count += int(difference["candidate_only_count"])
            reviewed_extension_row_count += 1
        else:
            require(
                comparison != callable_extension_contract.REVIEWED_COMPARISON,
                f"checked header ABI matrix has an unreviewed extension comparison: {header}:{profile}",
            )
        if reviewed_extension is None and comparison == "matched":
            require(
                difference["candidate_only_count"] == 0
                and difference["reference_only_count"] == 0
                and incompatible_count == 0,
                f"checked header ABI matrix matched row has differences: {header}:{profile}",
            )
        elif reviewed_extension is None:
            for name in ("candidate_only_count", "reference_only_count", "incompatible_count"):
                count = difference.get(name)
                require(isinstance(count, int) and count >= 0, f"checked header ABI matrix {name} is invalid: {header}:{profile}")
                mismatch_fact_counts[name] += count
    require(
        observed_oracle_not_applicable == set(contract.oracle_not_applicable),
        "checked header ABI matrix oracle exception coverage drifted",
    )
    require_recorded_declarations_observed(rows, scope_cut)
    summary = report["summary"]
    require(isinstance(summary, Mapping), "checked header ABI matrix summary is invalid")
    require(
        summary.get("candidate_public_header_count") == len(candidate_headers)
        and summary.get("pinned_public_header_count") == len(pinned_headers)
        and summary.get("profile_count") == len(contract.profiles)
        and summary.get("row_count") == len(rows),
        "checked header ABI matrix summary dimensions changed",
    )
    require(summary.get("comparison_counts") == dict(sorted(comparison_counts.items())), "checked header ABI matrix comparison summary changed")
    require(summary.get("mismatch_fact_counts") == dict(sorted(mismatch_fact_counts.items())), "checked header ABI matrix fact summary changed")
    require(summary.get("mismatch_row_count") == comparison_counts["mismatch"], "checked header ABI matrix mismatch row count changed")
    require(
        summary.get("reviewed_native_callable_extension_fact_count") == reviewed_extension_fact_count
        and summary.get("reviewed_native_callable_extension_row_count") == reviewed_extension_row_count,
        "checked header ABI matrix reviewed extension summary changed",
    )
    require(summary.get("complete") is False, "header ABI matrix must remain a partial report")
    inputs = report["inputs"]
    require(isinstance(inputs, Mapping), "checked header ABI matrix inputs are invalid")
    require(dict(inputs) == {"compiler": "clang"}, "checked header ABI matrix inputs drifted")


def check_output(path: Path, rendered: str) -> None:
    try:
        existing = path.read_text(encoding="utf-8")
    except OSError as error:
        raise HeaderAbiMatrixError(f"checked header ABI report is missing: {path.relative_to(ROOT)} ({error})") from error
    require(existing == rendered, f"checked header ABI report is stale: regenerate {path.relative_to(ROOT)} with --write")


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", default="clang")
    parser.add_argument("--project-include", type=Path, default=ROOT / "include")
    parser.add_argument("--musl-include", type=Path, default=Path("/opt/musl-1.2.6/include"))
    parser.add_argument("--linux-uapi-include", type=Path, default=Path("/opt/linux-5.10-uapi/include"))
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_COLLECTION_WORKERS,
        help=f"bounded concurrent compiler jobs (1 through {MAX_COLLECTION_WORKERS}; default: {DEFAULT_COLLECTION_WORKERS})",
    )
    parser.add_argument("--write", action="store_true", help="update the checked report")
    parser.add_argument("--check", action="store_true", help="require the checked report to match compiler output")
    parsed = parser.parse_args(arguments)
    require(not (parsed.write and parsed.check), "--write and --check cannot be combined")
    contract = load_contract()
    report = build_report(
        compiler=parsed.compiler,
        project_include=parsed.project_include,
        musl_include=parsed.musl_include,
        linux_uapi_include=parsed.linux_uapi_include,
        contract=contract,
        workers=parsed.workers,
    )
    rendered = canonical_json(report)
    if parsed.write:
        require(not contract.generated_report.is_symlink(), "checked header ABI report path is a symlink")
        contract.generated_report.parent.mkdir(parents=True, exist_ok=True)
        contract.generated_report.write_text(rendered, encoding="utf-8")
    elif parsed.check:
        check_output(contract.generated_report, rendered)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HeaderAbiMatrixError as error:
        raise SystemExit(f"x86 header ABI matrix: ERROR: {error}") from error
