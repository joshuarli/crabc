#!/usr/bin/env python3
"""Produce the native shared runtime, without ambient target inputs.

Tool attestation, header provenance and Cargo archive membership classification
are shared with the static producer. Final shared linkage is separate: every
member is explicit. The default links only the accepted pinned C mimalloc
object; explicit native shadow selection links no C allocator.
Neither selection completes the dynamic product.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import stat
import sys
import re
import tomllib

sys.dont_write_bytecode = True
# Qualification cases run with PYTHONSAFEPATH=1, which omits this script's
# directory from sys.path; name it so sibling imports still resolve.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_x86_64_owned_sysroot as common  # noqa: E402
from compat.x86_64 import dynamic_product_contract
from scripts.check_symbols import rust_bitmap_symbol

ROOT = common.ROOT
FORMAT = "crabc-x86-64-owned-dynamic-sysroot-v1"
LOADER_PROVENANCE_SCHEMA = "crabc.x86_64-owned-loader-provenance/v1"
LOADER_FEATURE = "x86_64-owned-dynamic-runtime"
LOADER_ARTIFACT = "lib/ld-crabc-x86_64.so.1"
LOADER_DEPENDENCY_ARTIFACT = "libldso.so"
# This is the checked byte-for-byte musl 1.2.6 `dynamic.list` input.  Musl
# configure adds it only to libc's shared link: public data remains available
# for copy relocations, and the listed allocation entrypoints deliberately
# remain interposable.  It is not a substitute for the source's explicit
# public versus hidden internal calls, and it must never be applied to the
# loader, application DSOs, or static archives.
SHARED_LIBC_DYNAMIC_LIST = ROOT / "libc/src/c_abi/x86_64/owned_dynamic.list"
# Musl's internal `src/include/errno.h` declares `___errno_location` hidden
# before `src/errno/__errno_location.c` forms its weak alias. GNU ld reduces
# that alias to LOCAL DEFAULT in musl's shared symbol table. The selected LLD
# retains HIDDEN instead, so this exact shared-link-only input localizes the
# one Rust/C allocator seam after objects have resolved it. It is distinct
# from musl's public dynamic-list and from the fixed C mimalloc list below.
SHARED_LIBC_ERRNO_PRIVATE_ALIASES = ROOT / "libc/src/c_abi/x86_64/owned_errno_private_aliases.list"
# This is an exact, reviewed local-symbol contract for the one C allocator
# member compiled from pinned upstream mimalloc v3.5.0: every definition that
# object leaves at default visibility. It is not a prefix rule and does not
# select a different object or backend.
SHARED_LIBC_MIMALLOC_HIDDEN_LIST = ROOT / "libc/src/c_abi/x86_64/owned_mimalloc_hidden.list"
COMPILER_HELPER_CONTRACT = ROOT / "builtins/x86_64-helper-contract.toml"
MUSL_1_2_6_DYNAMIC_LIST_SHA256 = "264ae3bf630a7f6d894a51f91f9acae45b89a5f639537353d03af1a04e9da0f9"
ERRNO_PRIVATE_ALIAS_LIST_SHA256 = "2e69ec5346002fa183b51dbbbef2f24744bd89093b5cfac6329337c1b3d240dd"
ERRNO_PRIVATE_ALIAS_MEMBERS = ("___errno_location",)
MIMALLOC_V3_HIDDEN_LIST_SHA256 = "645197d35ecab7d547f5ac0c9510a748d97d1a45e4b33dbdf68e39879aa77121"
MIMALLOC_V3_HIDDEN_LIST_COUNT = 437
MUSL_1_2_6_DYNAMIC_LIST_MEMBERS = (
    "environ", "__environ", "stdin", "stdout", "stderr",
    "malloc", "calloc", "realloc", "free", "memalign", "posix_memalign",
    "aligned_alloc", "malloc_usable_size",
    "timezone", "daylight", "tzname", "__timezone", "__daylight", "__tzname",
    "signgam", "__signgam", "optarg", "optind", "opterr", "optopt", "optreset",
    "__optreset", "getdate_err", "h_errno", "program_invocation_name",
    "program_invocation_short_name", "__progname", "__progname_full", "__stack_chk_guard",
)
MUSL_1_2_6_DYNAMIC_LIST_ALLOCATION_ENTRYPOINTS = (
    "malloc", "calloc", "realloc", "free", "memalign", "posix_memalign",
    "aligned_alloc", "malloc_usable_size",
)
MUSL_1_2_6_DYNAMIC_LIST_DATA_SYMBOLS = tuple(
    member for member in MUSL_1_2_6_DYNAMIC_LIST_MEMBERS
    if member not in MUSL_1_2_6_DYNAMIC_LIST_ALLOCATION_ENTRYPOINTS
)
sys.path.insert(0, str(ROOT / "compat/x86_64"))
import crabc_cc_owned_dynamic as installed_driver
import owned_static_sysroot_package as shared_package
import owned_dynamic_elf as elf_inspection
import owned_dynamic_qualification as qualification
import source_seal
import native_static_source_runtime_closure as source_runtime


def audit_shared_elf(path: Path, *, architecture: str = "x86_64") -> dict[str, str]:
    """Require a self-contained, position-independent abort-only runtime ELF."""
    dynamic = common.run(["/usr/bin/readelf", "-dW", str(path)]).decode()
    relocations = common.run(["/usr/bin/readelf", "-rW", str(path)]).decode()
    segments = common.run(["/usr/bin/readelf", "-lW", str(path)]).decode()
    if "(NEEDED)" in dynamic or "TEXTREL" in dynamic or "INTERP" in segments:
        raise common.BuildError(f"owned shared ELF has a foreign dependency/interpreter or text relocation: {path}")
    absolute_relocations = r"\bR_AARCH64_ABS(?:16|32)\b" if architecture == "aarch64" else r"\bR_X86_64_32S?\b"
    if re.search(absolute_relocations, relocations):
        raise common.BuildError(f"owned shared ELF retains an absolute 32-bit relocation: {path}")
    if "GNU_RELRO" not in segments or not re.search(r"GNU_STACK.* RW +", segments):
        raise common.BuildError(f"owned shared ELF lacks RELRO or non-executable stack: {path}")
    # Libc and the interpreter never own language exception machinery. Inspect
    # local definitions as well as dynamic exports and unresolved imports, so
    # symbol visibility cannot conceal a personality stub or runtime fallback.
    symbols = common.run(["/usr/bin/readelf", "-sW", str(path)]).decode()
    forbidden = []
    for line in symbols.splitlines():
        fields = line.split()
        if (len(fields) >= 8 and fields[3] not in {"FILE", "SECTION"}
                and source_runtime.FORBIDDEN_FINAL_SYMBOL.search(fields[7])):
            forbidden.append(fields[7])
    if forbidden:
        raise common.BuildError(f"owned abort runtime contains language exception symbols: {sorted(set(forbidden))}: {path}")
    # Unwinders reach an object's frames only through PT_GNU_EH_FRAME; this is
    # the same rule the installed driver applies to every application link.
    try:
        elf_inspection.require_unwind_table_header(elf_inspection.unwind_table_facts(path))
    except elf_inspection.InspectionError as error:
        raise common.BuildError(f"owned shared ELF unwind tables are unreachable: {path}: {error}") from error
    return {"dynamic": dynamic, "relocations": relocations, "segments": segments}


def _source_file_identity(path: Path, description: str) -> dict[str, object]:
    """Record one physical source input by checkout-relative identity."""

    try:
        details = path.lstat()
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise common.BuildError(f"{description} is missing or unsafe: {path}") from error
    source_root = ROOT.resolve()
    if (not stat.S_ISREG(details.st_mode) or path.is_symlink() or resolved != path
            or not resolved.is_relative_to(source_root)):
        raise common.BuildError(f"{description} is not a physical checkout file: {path}")
    return {
        "path": resolved.relative_to(source_root).as_posix(),
        "sha256": common.sha256_file(resolved),
        "mode": stat.S_IMODE(details.st_mode),
    }


def _normalized_loader_argument(argument: str, stage: Path) -> str:
    """Replace build-local prefixes without changing an arbitrary argument."""

    for option in ("--dynamic-list=", "--version-script=", "--emit=obj=", "--emit=dep-info="):
        if argument.startswith(option):
            return option + _normalized_loader_argument(argument.removeprefix(option), stage)
    for physical, replacement in ((stage.resolve(), "$BUILD"), (ROOT.resolve(), "$SOURCE")):
        spelling = str(physical)
        if argument == spelling:
            return replacement
        if argument.startswith(spelling + os.sep):
            return replacement + argument[len(spelling):]
    return argument


def shared_libc_dynamic_list() -> dict[str, object]:
    """Read only the pinned musl shared-libc interposition exception list.

    `--dynamic-list` has a deliberately narrow meaning here.  The ordinary
    exported functions bind locally within `libc.so`; listed data remains
    interposable for copy relocations, while the allocation family remains
    interposable as musl's explicit function exception.  The input is exact so
    a future change cannot silently widen either category.
    """

    identity = _source_file_identity(SHARED_LIBC_DYNAMIC_LIST, "native libc shared dynamic-list")
    if identity["sha256"] != MUSL_1_2_6_DYNAMIC_LIST_SHA256:
        raise common.BuildError("native libc shared dynamic-list differs from pinned musl 1.2.6")
    try:
        text = SHARED_LIBC_DYNAMIC_LIST.read_text(encoding="utf-8")
    except OSError as error:
        raise common.BuildError("native libc shared dynamic-list cannot be read") from error
    if re.fullmatch(r"\s*\{\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*;\s*)*\}\s*;\s*", text) is None:
        raise common.BuildError("native libc shared dynamic-list has unsupported syntax")
    members = tuple(re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*;", text))
    if members != MUSL_1_2_6_DYNAMIC_LIST_MEMBERS:
        raise common.BuildError("native libc shared dynamic-list member/order contract differs")
    return {
        "source": identity,
        "data_symbols": list(MUSL_1_2_6_DYNAMIC_LIST_DATA_SYMBOLS),
        "allocation_entrypoints": list(MUSL_1_2_6_DYNAMIC_LIST_ALLOCATION_ENTRYPOINTS),
    }


def shared_libc_mimalloc_hidden_exports(stage: Path, *, architecture: str = "x86_64") -> dict[str, object]:
    """Materialize the exact local-only list for this one shared libc link.

    The pinned mimalloc v3.5.0 member retains all of these global
    definitions in `libc.a`.  Its upstream header and implementation spellings
    are not installed crabc headers, and this version script changes only their
    physical visibility in `libc.so`.  Keep the source list exact: a glob or
    prefix would silently capture a later contract.
    """

    identity = _source_file_identity(
        SHARED_LIBC_MIMALLOC_HIDDEN_LIST, "native libc mimalloc hidden-export list"
    )
    if identity["sha256"] != MIMALLOC_V3_HIDDEN_LIST_SHA256:
        raise common.BuildError("native libc mimalloc hidden-export list differs from its reviewed contract")
    try:
        members = tuple(SHARED_LIBC_MIMALLOC_HIDDEN_LIST.read_text(encoding="utf-8").splitlines())
    except OSError as error:
        raise common.BuildError("native libc mimalloc hidden-export list cannot be read") from error
    if (len(members) != MIMALLOC_V3_HIDDEN_LIST_COUNT or not members
            or any(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", member) is None for member in members)
            or members != tuple(sorted(set(members)))):
        raise common.BuildError("native libc mimalloc hidden-export list member/order contract differs")
    if architecture == "aarch64":
        members = tuple(sorted((*members, *common.AARCH64_MIMALLOC_EXTRA_HIDDEN)))
    elif architecture != "x86_64":
        raise common.BuildError("unknown allocator architecture")
    script = stage / "libc-mimalloc-hidden.exports"
    script.write_text("{\n  local:\n" + "".join(f"    {member};\n" for member in members) + "};\n",
                      encoding="utf-8")
    script.chmod(0o600)
    return {
        "source": identity,
        "member_count": len(members),
        "members": list(members),
        "linker_script_sha256": common.sha256_file(script),
        "linker_policy": "exact-local-symbols",
    }


def load_validated_compiler_helper_contract() -> dict[str, object]:
    try:
        value = tomllib.loads(COMPILER_HELPER_CONTRACT.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise common.BuildError("native compiler-helper contract cannot be read") from error
    import compiler_helper_evidence as helper_evidence
    try:
        contract = helper_evidence.validate_contract(value, root=ROOT)
    except helper_evidence.CompilerHelperEvidenceError as error:
        raise common.BuildError("native compiler-helper shared-libc placement differs from its producer contract") from error
    return contract


def shared_libc_compiler_helper_archive_policy() -> dict[str, object]:
    """Bind libc.so's private copy to the archive's exact producer contract.

    The installed static-builtins and dynamic-builtins roles remain ordinary
    GLOBAL DEFAULT providers. This applies only to the same archive member
    included while linking libc.so for internal compiler-generated calls. The
    archive builder rejects any extra external definition, so LLD's exact
    archive-name exclusion cannot capture another runtime owner as a wildcard.
    """

    identity = _source_file_identity(COMPILER_HELPER_CONTRACT, "native compiler-helper contract")
    contract = load_validated_compiler_helper_contract()
    archive = contract["archive"]
    return {
        "source": identity,
        "archive": archive["name"],
        "member": archive["member"],
        **contract["shared_libc"],
    }


def shared_libc_compiler_helper_root_arguments() -> list[str]:
    contract = load_validated_compiler_helper_contract()
    return [f"--undefined={row['name']}" for row in contract["helpers"]]


def shared_libc_errno_private_aliases(stage: Path) -> dict[str, object]:
    """Materialize the exact LLD localization input for the errno weak alias.

    The archive keeps musl's weak hidden alias so the C allocator object can
    resolve it. The shared link must first resolve that same object edge, then
    reduce only this alias to LOCAL DEFAULT. Do not put it in musl's public
    dynamic-list or the mimalloc version script: those lists have separate
    provenance and interposition contracts.
    """

    identity = _source_file_identity(
        SHARED_LIBC_ERRNO_PRIVATE_ALIASES, "native libc errno private-alias list"
    )
    if identity["sha256"] != ERRNO_PRIVATE_ALIAS_LIST_SHA256:
        raise common.BuildError("native libc errno private-alias list differs from its reviewed contract")
    try:
        members = tuple(SHARED_LIBC_ERRNO_PRIVATE_ALIASES.read_text(encoding="utf-8").splitlines())
    except OSError as error:
        raise common.BuildError("native libc errno private-alias list cannot be read") from error
    if members != ERRNO_PRIVATE_ALIAS_MEMBERS:
        raise common.BuildError("native libc errno private-alias roster differs")
    script = stage / "libc-errno-private.exports"
    script.write_text("{\n  local:\n" + "".join(f"    {member};\n" for member in members) + "};\n",
                      encoding="utf-8")
    script.chmod(0o600)
    return {
        "source": identity,
        "member_count": len(members),
        "members": list(members),
        "linker_script_sha256": common.sha256_file(script),
        "linker_policy": "exact-local-symbols",
    }


def shared_libc_rust_private_symbols(stage: Path) -> Path:
    script = stage / "libc-rust-private.exports"
    script.write_text("{ local: _R*; _ZN*; };\n", encoding="utf-8")
    return script


def shared_libc_link_command(
    linker: Path,
    dynamic_list: Path,
    mimalloc_hidden_exports: Path | None,
    errno_private_aliases: Path,
    rust_private_symbols: Path,
    objects: Path,
    selected: tuple[str, ...],
    builtins: Path,
    library: Path,
) -> list[str]:
    """Return the one musl-shaped shared-libc link, with no global policy leak."""

    helper_policy = shared_libc_compiler_helper_archive_policy()
    if builtins.name != helper_policy["archive"]:
        raise common.BuildError("shared libc must consume the exact compiler-helper archive name")

    return [
        str(linker), "-shared", "--hash-style=sysv", "--eh-frame-hdr", "-soname", "libc.so",
        f"--dynamic-list={dynamic_list}",
        *([f"--version-script={mimalloc_hidden_exports}"] if mimalloc_hidden_exports is not None else []),
        f"--version-script={errno_private_aliases}",
        f"--version-script={rust_private_symbols}",
        helper_policy["linker_option"],
        "--gc-sections", *shared_libc_compiler_helper_root_arguments(),
        *(["--undefined=mi_bitmap_popcount"] if mimalloc_hidden_exports is not None else []),
        "-z", "relro", "-z", "now", "-z", "noexecstack", "-z", "text",
        "-z", "pack-relative-relocs",
        *(str(objects / item) for item in selected),
        "--whole-archive", str(builtins), "--no-whole-archive",
        "-o", str(library / "libc.so"),
    ]


def loader_dependency_provenance(dependencies: Path, artifact: Path, *, object_dependencies: bool = False) -> list[dict[str, object]]:
    """Translate Cargo's one compiler dep-info rule into selected source inputs.

    Cargo emits this file beside the final cdylib.  It is the compiler's
    actual source closure for this artifact, rather than a guessed walk of
    ``ldso/src`` or a collection of source markers.
    """

    try:
        details = dependencies.lstat()
        text = dependencies.read_text(encoding="utf-8")
    except OSError as error:
        raise common.BuildError(f"loader compiler dependency trace is missing: {dependencies}") from error
    if not stat.S_ISREG(details.st_mode) or dependencies.is_symlink():
        raise common.BuildError("loader compiler dependency trace is not a regular file")
    lines = [line for line in text.replace("\\\n", " ").splitlines() if line.strip()]
    if object_dependencies:
        rules = []
        for line in lines:
            target, separator, sources = line.partition(":")
            if not separator or ":" in sources:
                raise common.BuildError("loader object dependency trace has an invalid rule")
            rules.append((shlex.split(target), shlex.split(sources), line))
        primary = [rule for rule in rules if rule[0] == [str(artifact)]]
        if len(primary) != 1 or not primary[0][1]:
            raise common.BuildError("loader object dependency trace does not bind its object")
        for targets, sources, line in rules:
            if line == primary[0][2]:
                continue
            if targets == [str(dependencies)] and sources == primary[0][1]:
                continue
            if len(targets) == 1 and targets[0] in primary[0][1] and not sources:
                continue
            raise common.BuildError("loader object dependency trace has an unrelated rule")
        lines = [primary[0][2]]
    if len(lines) != 1:
        raise common.BuildError("loader compiler dependency trace must contain one rule")
    target, separator, inputs = lines[0].partition(":")
    if not separator or ":" in inputs:
        raise common.BuildError("loader compiler dependency trace has an invalid rule")
    try:
        targets = shlex.split(target)
        sources = shlex.split(inputs)
    except ValueError as error:
        raise common.BuildError("loader compiler dependency trace cannot be parsed") from error
    if len(targets) != 1 or not sources:
        raise common.BuildError("loader compiler dependency trace has an incomplete rule")
    target_path = Path(targets[0])
    try:
        target_details = target_path.lstat()
        resolved_target = target_path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise common.BuildError("loader compiler dependency target is missing or unsafe") from error
    if (not target_path.is_absolute() or not stat.S_ISREG(target_details.st_mode)
            or target_path.is_symlink() or resolved_target != target_path):
        raise common.BuildError("loader compiler dependency target is not a physical artifact")
    try:
        expected_target = artifact.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise common.BuildError(f"loader artifact is missing or unsafe: {artifact}") from error
    if resolved_target != expected_target:
        raise common.BuildError("loader compiler dependency target does not bind the installed artifact")

    records: list[dict[str, object]] = []
    seen: set[str] = set()
    for spelling in sources:
        path = Path(spelling)
        if not path.is_absolute():
            raise common.BuildError("loader compiler dependency source is not absolute")
        record = _source_file_identity(path, "loader compiler dependency source")
        name = record["path"]
        if not isinstance(name, str) or not name.startswith("ldso/"):
            raise common.BuildError("loader compiler dependency source is outside ldso")
        if name in seen:
            raise common.BuildError("loader compiler dependency trace has duplicate sources")
        seen.add(name)
        records.append(record)
    records.sort(key=lambda record: str(record["path"]))
    required = {"ldso/src/lib.rs"} if object_dependencies else {"ldso/build.rs", "ldso/src/lib.rs"}
    if not required <= seen:
        raise common.BuildError("loader compiler dependency trace lacks build.rs or lib.rs")
    return records


def merged_loader_dependency_provenance(dependencies: Path, loader_object: Path) -> list[dict[str, object]]:
    """Bind the merged loader object's retained Cargo dep-info source closure."""

    try:
        text = dependencies.read_text(encoding="utf-8")
        details = dependencies.lstat()
    except OSError as error:
        raise common.BuildError(f"merged loader dependency trace is missing: {dependencies}") from error
    if not stat.S_ISREG(details.st_mode) or dependencies.is_symlink():
        raise common.BuildError("merged loader dependency trace is not a regular file")
    object_details = loader_object.lstat()
    if (not stat.S_ISREG(object_details.st_mode) or loader_object.is_symlink()
            or loader_object.resolve(strict=True) != loader_object):
        raise common.BuildError("merged loader object is not a physical artifact")
    rules = []
    for line in text.replace("\\\n", " ").splitlines():
        if not line.strip():
            continue
        target, separator, inputs = line.partition(":")
        if not separator or ":" in inputs:
            raise common.BuildError("merged loader dependency trace has an invalid rule")
        rules.append((shlex.split(target), shlex.split(inputs)))
    source_sets = {tuple(inputs) for _targets, inputs in rules if inputs}
    if len(source_sets) != 1:
        raise common.BuildError("merged loader dependency trace does not retain one source closure")
    sources = list(source_sets.pop())
    records = []
    seen = set()
    for spelling in sources:
        path = Path(spelling)
        if not path.is_absolute():
            path = ROOT / path
        record = _source_file_identity(path, "merged loader compiler dependency source")
        name = record["path"]
        if not isinstance(name, str) or not name.startswith("ldso/"):
            raise common.BuildError("merged loader compiler dependency source is outside ldso")
        if name in seen:
            raise common.BuildError("merged loader compiler dependency trace has duplicate sources")
        seen.add(name)
        records.append(record)
    if "ldso/src/lib.rs" not in seen:
        raise common.BuildError("merged loader dependency trace lacks ldso/src/lib.rs")
    records.sort(key=lambda record: str(record["path"]))
    return records


def loader_provenance(
    stage: Path,
    command: list[str],
    rustflags: str,
    compiler_artifact: Path,
    installed_artifact: Path,
    hardening_profile: common.NativeRuntimeProfile = common.NativeRuntimeProfile.COMPATIBILITY,
    *, merged: bool = False, dependencies_override: Path | None = None,
    merged_link_command: list[str] | None = None, architecture: str = "x86_64",
) -> dict[str, object]:
    """Bind the installed loader to Cargo's selected source closure and config."""

    interpreter_name = (Path(hardening_profile.interpreter).name if architecture == "x86_64" else
                        "ld-crabc-aarch64-hardened.so.1" if hardening_profile is common.NativeRuntimeProfile.HARDENED else "ld-crabc-aarch64.so.1")
    if (not isinstance(hardening_profile, common.NativeRuntimeProfile)
            or rustflags != loader_rustflags(hardening_profile, architecture=architecture)
            or installed_artifact.name != interpreter_name):
        raise common.BuildError("loader profile, flags and interpreter path differ")
    dependencies = dependencies_override or (stage / "loader" / common.TARGET / "release" / "libldso.d")
    expected_dependency_artifact = dependencies.with_name(LOADER_DEPENDENCY_ARTIFACT)
    if not merged and compiler_artifact != expected_dependency_artifact:
        raise common.BuildError("loader artifact does not have the expected Cargo dependency location")
    try:
        compiler_details = compiler_artifact.lstat()
        installed_details = installed_artifact.lstat()
    except OSError as error:
        raise common.BuildError("loader compiler or installed artifact is missing") from error
    if (not stat.S_ISREG(compiler_details.st_mode) or compiler_artifact.is_symlink()
            or not stat.S_ISREG(installed_details.st_mode) or installed_artifact.is_symlink()
            or (not merged and common.sha256_file(compiler_artifact) != common.sha256_file(installed_artifact))):
        raise common.BuildError("installed loader differs from its compiler artifact")
    configuration = [
        _source_file_identity(ROOT / "scripts/build_x86_64_owned_dynamic_sysroot.py", "loader producer"),
        _source_file_identity(ROOT / "scripts/build_x86_64_owned_sysroot.py", "shared producer configuration"),
        _source_file_identity(ROOT / "Cargo.toml", "workspace Cargo configuration"),
        _source_file_identity(ROOT / "Cargo.lock", "workspace Cargo lock"),
        _source_file_identity(ROOT / "rust-toolchain.toml", "pinned Rust toolchain configuration"),
        _source_file_identity(ROOT / ".cargo/config.toml", "workspace Cargo configuration"),
        _source_file_identity(ROOT / "ldso/Cargo.toml", "loader Cargo configuration"),
        _source_file_identity(ROOT / "ldso/build.rs", "loader build configuration"),
        _source_file_identity(ROOT / "compat/x86_64/dynamic_product_contract.py", "loader compiler policy"),
    ]
    installed = {
        "path": "lib/" + interpreter_name,
        "sha256": common.sha256_file(installed_artifact),
        "mode": stat.S_IMODE(installed_details.st_mode),
    }
    if merged:
        compiler_dependencies = merged_loader_dependency_provenance(dependencies, compiler_artifact)
        if merged_link_command is None:
            raise common.BuildError("merged loader link command is missing")
        compiler_object = {
            "path": "$BUILD/" + compiler_artifact.relative_to(stage).as_posix(),
            "sha256": common.sha256_file(compiler_artifact),
            "size": compiler_details.st_size,
        }
        merged_link = {
            "argv": [_normalized_loader_argument(argument, stage) for argument in merged_link_command],
            "output_sha256": installed["sha256"],
        }
    else:
        compiler_dependencies = loader_dependency_provenance(dependencies, compiler_artifact)
        compiler_object = None
        merged_link = None
    return {
        "schema": LOADER_PROVENANCE_SCHEMA,
        "target": common.native_arch(architecture)["target_triple"],
        "artifact": installed,
        "cargo": {
            "argv": [_normalized_loader_argument(argument, stage) for argument in command],
            "rustflags": rustflags,
        },
        "compiler_object": compiler_object,
        "compiler_dependencies": compiler_dependencies,
        "merged_link": merged_link,
        "configuration": configuration,
    }


def loader_rustflags(profile: common.NativeRuntimeProfile, *, architecture: str = "x86_64") -> str:
    if not isinstance(profile, common.NativeRuntimeProfile):
        raise common.BuildError("unknown dynamic hardening profile")
    if architecture == "aarch64":
        flags = "-Ztls-model=initial-exec -Ctarget-feature=-outline-atomics"
        return flags + " --cfg crabc_hardened" if profile is common.NativeRuntimeProfile.HARDENED else flags
    if architecture != "x86_64":
        raise common.BuildError("unknown loader architecture")
    flags = dynamic_product_contract.LOADER_RUSTFLAGS
    return flags + " --cfg crabc_hardened" if profile is common.NativeRuntimeProfile.HARDENED else flags


ALLOCATOR_BACKENDS = common.STATIC_ALLOCATOR_BACKENDS


def dynamic_allocator_feature(allocator_backend: str, lifecycle_test_audit: bool) -> str:
    try:
        allocator_backend = common.parse_allocator_backend(allocator_backend)
    except common.BuildError as error:
        raise common.BuildError("unknown dynamic allocator backend") from error
    selected = common.backend_selection(allocator_backend, lifecycle_test_audit)
    features = {common.AllocatorBackend.ACCEPTED_C: "x86-owned-dynamic-runtime",
                common.AllocatorBackend.NATIVE_SHADOW: "x86-owned-dynamic-native-shadow",
                common.AllocatorBackend.BITMAP: "x86-owned-dynamic-bitmap"}
    if selected not in features:
        raise common.BuildError("unknown dynamic allocator backend")
    return features[selected]


def validate_bitmap_symbols(definitions: set[str], imports: set[str]) -> None:
    symbols = definitions | imports
    if any(name.startswith(("mi_", "_mi_")) or "crabc_mimalloc" in name for name in symbols):
        raise common.BuildError("bitmap shared libc contains mimalloc symbols")
    if not any(rust_bitmap_symbol(name) for name in definitions):
        raise common.BuildError("bitmap allocator absent from shared libc")


def validate_native_allocator_symbols(definitions, imports, loader_symbols) -> None:
    """No selected C allocator implementation or loader/libc heap crossing."""
    c_symbols = sorted(symbol for symbol in definitions | imports
                       if symbol.startswith(("mi_", "_mi_")))
    allocator_edges = {"malloc", "calloc", "realloc", "reallocarray", "free",
                       "aligned_alloc", "memalign", "posix_memalign", "malloc_usable_size",
                       "__libc_malloc", "__libc_calloc", "__libc_realloc", "__libc_free"}
    if c_symbols or loader_symbols & allocator_edges:
        raise common.BuildError(f"native allocator ownership violated: C={c_symbols}, loader={sorted(loader_symbols & allocator_edges)}")


def native_allocator_elf_audit_required(allocator_backend: str) -> bool:
    """The production and qualification names select the same native ELF contract."""

    return common.parse_allocator_backend(allocator_backend) in common.NATIVE_ALLOCATOR_BACKENDS


def elf_symbols(nm: str, artifact: Path, selector: str) -> set[str]:
    # The installed loader can be stripped of its ordinary symbol table.
    # Inspect dynamic symbols too, while retaining private libc fini entries.
    return {line.split()[-1]
            for table in ([], ["--dynamic"])
            for line in common.run([nm, *table, selector, str(artifact)]).decode().splitlines()
            if len(line.split()) >= 2 and not line.endswith(":")}


def elf_imports(nm: str, artifact: Path) -> set[str]:
    return {line.split()[-1]
            for line in common.run([nm, "--dynamic", "--undefined-only", str(artifact)]).decode().splitlines()
            if len(line.split()) >= 2 and not line.endswith(":")}


def build(output: Path, *, allocator_backend: str = common.DEFAULT_ALLOCATOR_BACKEND, lifecycle_test_audit: bool = False, profile: str = "release", hardening_profile: common.NativeRuntimeProfile = common.NativeRuntimeProfile.COMPATIBILITY) -> None:
    try:
        allocator_backend = common.parse_allocator_backend(allocator_backend)
    except common.BuildError as error:
        raise common.BuildError("unknown dynamic allocator backend") from error
    common.assert_native_target()
    if not isinstance(hardening_profile, common.NativeRuntimeProfile):
        raise common.BuildError("unknown dynamic hardening profile")
    if allocator_backend not in ALLOCATOR_BACKENDS:
        raise common.BuildError("unknown dynamic allocator backend")
    source_before_build = source_seal.product_source_digest(ROOT)
    output = common.validate_output_path(output)
    if not output.is_relative_to(ROOT / ".work"):
        raise common.BuildError("dynamic output must remain below checkout .work")
    if output.exists() or output.is_symlink():
        raise common.BuildError("dynamic output already exists; choose a fresh owned output")
    stage = output.parent / (output.name + ".build")
    if stage.exists() or stage.is_symlink():
        raise common.BuildError("dynamic build state already exists; choose a fresh owned output")
    stage.mkdir(parents=True, mode=0o700)
    staged_output = stage / "installed"
    build_staged_payload(staged_output, stage, allocator_backend=allocator_backend, lifecycle_test_audit=lifecycle_test_audit, profile=profile, hardening_profile=hardening_profile)
    if source_seal.product_source_digest(ROOT) != source_before_build:
        raise common.BuildError("source changed during dynamic product build")
    try:
        installed_driver.validate(staged_output)
        shared_package.publish_noreplace(staged_output, output, "dynamic sysroot output")
    except (installed_driver.shared.DriverError, shared_package.PackageError) as error:
        raise common.BuildError(str(error)) from error


def build_staged_payload(output: Path, stage: Path, *, allocator_backend: str = common.DEFAULT_ALLOCATOR_BACKEND, lifecycle_test_audit: bool = False, profile: str = "release", hardening_profile: common.NativeRuntimeProfile = common.NativeRuntimeProfile.COMPATIBILITY) -> None:
    """Build the complete candidate privately; only build() may publish it.

    Failure retains diagnostic/build state under the dedicated .build owner,
    never a partially populated public output. The final manifest must pass
    the installed driver's exact validation before atomic no-replace rename.
    """
    allocator_backend = common.parse_allocator_backend(allocator_backend)
    if profile == "debug":
        if allocator_backend == common.AllocatorBackend.BITMAP:
            raise common.BuildError("bitmap allocator supports release builds only")
        build_debug_payload(output, stage, allocator_backend=allocator_backend, lifecycle_test_audit=lifecycle_test_audit, hardening_profile=hardening_profile)
        return
    if profile != "release":
        raise common.BuildError("unknown owned runtime build profile")
    recorded_backend = allocator_backend
    allocator_backend = common.backend_selection(allocator_backend, lifecycle_test_audit)
    environment = common.deterministic_environment()
    environment["CARGO_BUILD_JOBS"] = common.PRODUCER_CARGO_JOBS
    tools = common.resolve_pinned_producer_tools()
    rustup = tools["rustup"]["path"]
    ar = common.producer_tool_path(tools, "llvm-ar")
    nm = common.producer_tool_path(tools, "llvm-nm")
    objdump = common.producer_tool_path(tools, "llvm-objdump")
    rust_sysroot = common.pinned_rustc_sysroot(Path(rustup))
    linker = common.native_build_tools.MOLD
    shared_dynamic_list = shared_libc_dynamic_list()
    accepted_c = allocator_backend == common.AllocatorBackend.ACCEPTED_C
    shared_mimalloc_hidden_exports = (shared_libc_mimalloc_hidden_exports(stage)
        if accepted_c else {"status": f"not-selected-{allocator_backend}"})
    shared_compiler_helper_policy = shared_libc_compiler_helper_archive_policy()
    shared_errno_private_aliases = shared_libc_errno_private_aliases(stage)
    rust_private_symbols = shared_libc_rust_private_symbols(stage)
    run = common.run
    c_flags = common.c_allocator_target_flags()
    cargo = [rustup, "run", common.PINNED_TOOLCHAIN, "cargo"]
    features = [dynamic_allocator_feature(recorded_backend, lifecycle_test_audit)]
    if lifecycle_test_audit:
        features.append("x86-owned-allocator-lifecycle-test-audit")
    dependency_graph = common.allocator_dependency_graph(cargo, ",".join(features), allocator_backend, environment)
    libc_command = [*cargo, "rustc", "--locked", "-p", "crabc-libc", "--lib", "--release", "--no-default-features",
         "--features", ",".join(features), "--target", common.TARGET,
         "--target-dir", str(stage / "cargo"), *common.TARGET_TLS_CONFIG,
         "--", "--cfg", "crabc_owned_static_sysroot",
         *([] if allocator_backend == common.AllocatorBackend.BITMAP else ["--cfg", common.MIMALLOC_LIFECYCLE_RUST_CFG]),
         "-C", "relocation-model=pic", "-C", "panic=abort", "-Ztls-model=initial-exec",
         # C requires distinct functions to have distinct addresses; rustc's
         # identical-function merging would alias exports musl keeps apart.
         "-Zmerge-functions=disabled",
         "--remap-path-prefix", f"{ROOT}=/crabc"]
    # The linkage feature selects the general dlfcn bridge. The historical
    # static cfg remains for other shared source-owner visibility choices.
    run(libc_command, environment=environment)
    raw = stage / "cargo" / common.TARGET / "release/libc.a"
    if allocator_backend == common.AllocatorBackend.BITMAP:
        common.validate_bitmap_archive(nm, raw)
    allocator_object, accepted_allocator = (common.compile_c_allocator(stage / "c-allocator", c_flags,
                                                                        profile="release")
                                            if accepted_c else (None, None))
    if allocator_object is not None:
        common.require_reviewed_hidden_list(allocator_object)
    allocator_lifecycle = (common.owned_mimalloc_lifecycle_profile(
        c_flags, libc_command, allocator_object, raw, llvm_nm=nm, llvm_objdump=objdump,
    ) if allocator_object is not None else {
        "initialization": "owned_dynamic_runtime::prepare-before-constructors",
        "process_done": "libc-fini-array-at-loader-graph-position-before-stdio-flush",
        "post_done_backing": "source-default-release-retained",
        "loader_allocator_pointer_transfer": False,
    } if allocator_backend == common.AllocatorBackend.NATIVE_SHADOW else {
        "initialization": "owned_dynamic_runtime::prepare-before-constructors",
        "loader_allocator_pointer_transfer": False,
    })
    members = tuple(run([ar, "t", str(raw)]).decode().splitlines())
    selected, excluded = common.classify_libc_members(members)
    if allocator_backend == common.AllocatorBackend.BITMAP and any("mimalloc" in member.lower() for member in selected):
        raise common.BuildError("bitmap shared libc selected a mimalloc object")
    objects = stage / "objects"
    objects.mkdir()
    run([ar, "x", str(raw), *selected], cwd=objects)
    if allocator_object is not None:
        common.copy_artifact(allocator_object, objects / common.C_ALLOCATOR_MEMBER)
        selected = (*selected, common.C_ALLOCATOR_MEMBER)
    builtins = stage / "libcrabc-builtins.a"
    run([sys.executable, str(ROOT / "builtins/build_x86_64.py"), "--output", str(builtins),
         "--provenance", str(stage / "builtins.json"), "--verify-reproducible"])
    output.mkdir()
    library = output / "usr/lib"
    library.mkdir(parents=True)
    headers = common.install_header_tree(output / "usr/include")
    libc_shared_link_command = shared_libc_link_command(
        linker, SHARED_LIBC_DYNAMIC_LIST, (stage / "libc-mimalloc-hidden.exports" if accepted_c else None),
        stage / "libc-errno-private.exports",
        rust_private_symbols,
        objects, selected, builtins, library
    )
    crt = stage / "crt"
    run([sys.executable, str(ROOT / "crt/build_x86_64.py"), "--owned-dynamic-sysroot",
         "--hardening-profile", hardening_profile.value, "--out-dir", str(crt), "--llvm-objdump", objdump])
    # This explicit CRT mode selects the authenticated dynamic-PIE Scrt1.o.
    # Its crt1.o, crti.o and crtn.o are byte-identical to the static
    # product's: one crt1.o serves static ET_EXEC and dynamic non-PIE.
    for name in ("crt1.o", "Scrt1.o", "crti.o", "crtn.o"):
        common.copy_artifact(crt / name, library / name)
    # Main-resident attachment preserves the established main-only weak wire.
    # It also carries the CRT's owned-handoff slot reader, which the combined
    # crt1.o must not import itself because static executables link it too.
    attachment_parts = stage / "dynamic-attachment"
    attachment_parts.mkdir()
    handoff_reader_command = [*common.native_build_tools.compile_command(rust_sysroot / "bin/rustc"), "--edition=2021",
                              "--crate-name", "crabc_owned_crt_handoff_attachment", "--crate-type", "lib",
                              "--emit", "obj", "-C", "opt-level=2", "-C", "panic=abort",
                              "-C", "relocation-model=pic", "--remap-path-prefix", f"{ROOT}=/crabc",
                              str(ROOT / "crt/src/x86_64_owned_crt_handoff_attachment.rs"),
                              "-o", str(attachment_parts / "crt-handoff-reader.o")]
    run(handoff_reader_command)
    run([*common.native_build_tools.compile_command(rust_sysroot / "bin/rustc"), "--edition=2021",
         "--crate-name", "crabc_dynamic_attachment", "--crate-type", "lib", "--emit=obj",
         "-C", "opt-level=2", "-C", "panic=abort", "-C", "relocation-model=pic",
         "--remap-path-prefix", f"{ROOT}=/crabc",
         str(ROOT / "libc/src/c_abi/x86_64/owned_dynamic_attachment.rs"),
         "-o", str(attachment_parts / "libc-attachment.o")])
    run([str(linker), "-r", str(attachment_parts / "libc-attachment.o"),
         str(attachment_parts / "crt-handoff-reader.o"), "-o", str(library / "crabc-dynamic-attach.o")])
    (library / "crabc-dynamic-attach.o").chmod(0o644)
    common.copy_artifact(builtins, library / builtins.name)
    loader_env = common.deterministic_environment()
    loader_env["CARGO_BUILD_JOBS"] = common.PRODUCER_CARGO_JOBS
    loader_env["RUSTFLAGS"] = loader_rustflags(hardening_profile)
    # Every process touches nearly all interpreter text, so it is optimized
    # for size: opt-level s cuts it from 135 to 81 KiB (54 KiB of PSS per
    # process) for about 2% more fork+exec CPU and 8% slower dlsym.
    loader_object = stage / "ldso.o"
    loader_dependencies = loader_object.with_suffix(".d")
    loader_command = [*cargo, "rustc", "--locked", "-p", "crabc-ldso", "--profile", "dist",
                      "--config", 'profile.dist.opt-level="s"', "--target", common.TARGET,
                      "--target-dir", str(stage / "loader"), "--no-default-features", "--features",
                      LOADER_FEATURE, "--", f"--emit=obj={loader_object}", f"--emit=dep-info={loader_dependencies}"]
    run(loader_command, environment=loader_env)
    if not loader_object.is_file():
        raise common.BuildError("Cargo did not emit the merged loader object")
    localized_loader = stage / "ldso-localized.o"
    localized_loader.write_bytes(loader_object.read_bytes())
    run(["/usr/bin/objcopy", "--localize-symbol=memcpy", "--localize-symbol=memset",
         "--localize-symbol=memmove", "--localize-symbol=memcmp", "--localize-symbol=bcmp",
         "--localize-symbol=__tls_get_addr", "--localize-symbol=_dl_debug_state",
         str(localized_loader)])
    private_loader_exports = stage / "merged-private.exports"
    private_loader_exports.write_text("{\n  local:\n    __crabc_x86_64_*;\n};\n", encoding="utf-8")
    # The one merged link: libc's exact objects and the loader's relocatable
    # object in one ET_DYN with _start as the entry. The loader's duplicates
    # are localized above; libc keeps its 1661 exported names.
    insert_at = libc_shared_link_command.index("--whole-archive")
    libc_shared_link_command[insert_at:insert_at] = [
        str(localized_loader), "-e", "_start", f"--version-script={private_loader_exports}"]
    run(libc_shared_link_command)
    (library / "libc.so").chmod(0o755)
    undefined = elf_imports(nm, library / "libc.so")
    allowed = {"__crabc_x86_64_initial_tls_allocate", "__crabc_x86_64_initial_tls_release",
               "__crabc_x86_64_resolve_initial_tls", "__crabc_x86_64_reset_current_tls_v1",
               "__crabc_x86_64_reset_current_tls_v2",
               "__crabc_x86_64_loader_conventional_startup_v1",
               "__crabc_x86_64_runtime_publish_initial_tid",
               "__crabc_x86_64_runtime_fork_prepare", "__crabc_x86_64_runtime_fork_complete",
               "__crabc_x86_64_runtime_open", "__crabc_x86_64_runtime_symbol",
               "__crabc_x86_64_runtime_close", "__crabc_x86_64_runtime_address",
               "__crabc_x86_64_runtime_information", "__crabc_x86_64_runtime_iterate"}
    unexpected = sorted(undefined - allowed)
    if unexpected:
        raise common.BuildError(f"shared libc has unexpected unresolved symbols: {unexpected}")
    interpreter = output / hardening_profile.interpreter.lstrip("/")
    interpreter.parent.mkdir(parents=True, exist_ok=True)
    os.link(library / "libc.so", interpreter)
    interpreter.chmod(0o755)
    loader_artifact = localized_loader
    if allocator_backend == common.AllocatorBackend.BITMAP:
        validate_bitmap_symbols(elf_symbols(nm, library / "libc.so", "--defined-only"),
                                elf_imports(nm, library / "libc.so"))
    if native_allocator_elf_audit_required(recorded_backend):
        native_definitions = elf_symbols(nm, library / "libc.so", "--defined-only")
        native_imports = elf_imports(nm, library / "libc.so")
        loader_imports = set()
        loader_definitions = set()
        validate_native_allocator_symbols(native_definitions, native_imports, loader_imports | loader_definitions)
        if "__crabc_x86_native_mimalloc_process_finalizer" not in native_definitions:
            raise common.BuildError("native shared libc lost its private ELF process finalizer")
        common.write_json(stage / "native-allocator-symbols.json", {
            "definitions": sorted(native_definitions), "imports": sorted(native_imports),
            "loader_imports": sorted(loader_imports), "loader_definitions": sorted(loader_definitions),
        })
    libc_elf = audit_shared_elf(library / "libc.so")
    loader_elf = audit_shared_elf(interpreter)
    for alias, target in hardening_profile.aliases.items():
        (output / alias).symlink_to(target)
    metadata = output / "share/crabc"
    metadata.mkdir(parents=True)
    if native_allocator_elf_audit_required(recorded_backend):
        common.copy_artifact(stage / "native-allocator-symbols.json", metadata / "native-allocator-symbols.json")
    common.copy_artifact(crt / "objects.json", metadata / "crt.provenance.json")
    common.copy_artifact(crt / "commands.json", metadata / "crt.commands.json")
    common.copy_artifact(stage / "builtins.json", metadata / "builtins.provenance.json")
    common.write_json(metadata / "producer-tools.json", tools)
    common.write_json(metadata / "libc-shared.elf.json", libc_elf)
    common.write_json(metadata / "loader.elf.json", loader_elf)
    common.write_json(
        metadata / "loader.provenance.json",
        loader_provenance(stage, loader_command, loader_env["RUSTFLAGS"], loader_artifact, interpreter,
                          hardening_profile, merged=True,
                          dependencies_override=loader_dependencies,
                          merged_link_command=libc_shared_link_command),
    )
    for source, name in ((ROOT / "compat/x86_64/crabc_cc_owned_dynamic.py", "bin/crabc-cc-dynamic"),
                         (ROOT / "compat/x86_64/crabc_cc_static.py", "share/crabc/crabc_cc_static.py"),
                         (ROOT / "compat/x86_64/native_runtime_profile.py", "share/crabc/native_runtime_profile.py"),
                         (ROOT / "compat/x86_64/owned_dynamic_receipt.py", "share/crabc/owned_dynamic_receipt.py"),
                         (ROOT / "compat/x86_64/owned_dynamic_elf.py", "share/crabc/owned_dynamic_elf.py")):
        common.copy_artifact(source, output / name)
    (output / "bin/crabc-cc-dynamic").chmod(0o755)
    provenance = {"selected_members": {item: common.sha256_file(objects / item) for item in selected},
                  "excluded_members": list(excluded),
                  "allocator_backend": recorded_backend.value,
                  "allocator_lifecycle_test_audit": lifecycle_test_audit,
                  "accepted_allocator": accepted_allocator,
                  "pinned_c_evidence": (accepted_allocator if recorded_backend == common.EVIDENCE_ALLOCATOR_BACKEND
                                        else None),
                  "native_allocator": (_source_file_identity(ROOT / "crabc-mimalloc/UPSTREAM.md", "fixed native allocator provenance") if allocator_backend == common.AllocatorBackend.NATIVE_SHADOW else _source_file_identity(ROOT / "crabc-allocator/PROVENANCE.md", "bitmap allocator provenance") if allocator_backend == common.AllocatorBackend.BITMAP else None),
                  "dependency_graph": dependency_graph,
                  "excluded_c_allocator": None,
                  "allocator_flags": ([flag.replace(str(ROOT), "$SOURCE") for flag in c_flags] if accepted_c else []),
                  "allocator_lifecycle_profile": allocator_lifecycle,
                  "libc_command": [arg.replace(str(stage), "$BUILD").replace(str(ROOT), "$SOURCE") for arg in libc_command],
                  "libc_shared_link_command": [_normalized_loader_argument(arg, stage) for arg in libc_shared_link_command],
                  "shared_dynamic_list": shared_dynamic_list,
                  "shared_mimalloc_hidden_exports": shared_mimalloc_hidden_exports,
                  "shared_compiler_helper_archive": shared_compiler_helper_policy,
                  "shared_errno_private_aliases": shared_errno_private_aliases,
                  "loader_imports": sorted(allowed)}
    common.write_json(metadata / "libc-shared.provenance.json", provenance)
    payload_files = {path.relative_to(output).as_posix(): common.sha256_file(path)
                     for path in sorted(output.rglob("*")) if path.is_file() and not path.is_symlink()}
    common.write_json(metadata / "dynamic-product-state.json", {
        "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
        "status": "materialized-unqualified", "source_sha256": source_seal.product_source_digest(ROOT),
        "allocator_backend": recorded_backend.value, "allocator_lifecycle_test_audit": lifecycle_test_audit,
        "allocator_promoted": False,
        "contracts": qualification.contract_digests(), "payload_files": payload_files,
        "runtime_v1_published": False, "campaign_complete": False, "public_support": False,
        "modes": (["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"]
                  if hardening_profile is common.NativeRuntimeProfile.COMPATIBILITY else ["dynamic-pie", "dynamic-shared-object"]),
        "runtime_profile": qualification.MATERIALIZATION_PROFILE,
        "qualification": qualification.MATERIALIZATION_QUALIFICATION})
    write_product_manifest(output, metadata, hardening_profile=hardening_profile)


def build_debug_payload(output: Path, stage: Path, *, allocator_backend: str, lifecycle_test_audit: bool, hardening_profile: common.NativeRuntimeProfile = common.NativeRuntimeProfile.COMPATIBILITY) -> None:
    """Link opt0 source-built runtime objects without using installed Rust runtimes."""
    allocator_backend = common.parse_allocator_backend(allocator_backend)
    inputs = common.build_debug_runtime_inputs(stage, allocator_backend=allocator_backend,
                                               lifecycle_test_audit=lifecycle_test_audit, dynamic=True, hardening_profile=hardening_profile)
    helper_policy = shared_libc_compiler_helper_archive_policy()
    tools = inputs["producer_tools"]
    ar = common.producer_tool_path(tools, "llvm-ar")
    nm = common.producer_tool_path(tools, "llvm-nm")
    rustup = tools["rustup"]["path"]
    sysroot = common.pinned_rustc_sysroot(Path(rustup))
    linker = common.native_build_tools.MOLD
    run = common.run
    objects = inputs["source_objects"]
    builtins = inputs["builtins"]
    if builtins.name != helper_policy["archive"]:
        raise common.BuildError("debug libc must consume the exact compiler-helper archive name")
    core = inputs["source_core"]
    compiler = inputs["source_compiler_builtins"]
    selected = [row["name"] for row in inputs["libc_provenance"]["selected_members"]]
    core_members = set(run([ar, "t", str(core)]).decode().splitlines())
    private_core = stage / "libcrabc-source-core.a"
    run([ar, "rcsD", str(private_core), *(str(objects / name) for name in selected if name in core_members)])
    selected = [name for name in selected if name not in core_members]
    output.mkdir()
    library = output / "usr/lib"
    library.mkdir(parents=True)
    headers = common.install_header_tree(output / "usr/include")
    accepted_c = common.backend_selection(allocator_backend, lifecycle_test_audit) == common.AllocatorBackend.ACCEPTED_C
    dynamic_list = shared_libc_dynamic_list()
    errno_policy = shared_libc_errno_private_aliases(stage)
    allocator_policy = shared_libc_mimalloc_hidden_exports(stage) if accepted_c else {"status": "not-selected-native-shadow"}
    rust_private = stage / "libc-rust-private.exports"
    rust_private.write_text("{ local: _R*; _ZN*; };\n")
    libc_command = [str(linker), "-shared", "--hash-style=sysv", "--eh-frame-hdr", "-soname", "libc.so",
                    f"--dynamic-list={SHARED_LIBC_DYNAMIC_LIST}",
                    f"--version-script={rust_private}",
                    f"--version-script={stage / 'libc-errno-private.exports'}",
                    *([f"--version-script={stage / 'libc-mimalloc-hidden.exports'}"] if accepted_c else []),
                    f"{helper_policy['linker_option']},{private_core.name}", "--gc-sections",
                    *shared_libc_compiler_helper_root_arguments(),
                    "-z", "relro", "-z", "now", "-z", "noexecstack", "-z", "text",
                    "-z", "pack-relative-relocs",
                    *(str(objects / name) for name in selected), str(private_core),
                    "--whole-archive", str(builtins), "--no-whole-archive",
                    "-o", str(library / "libc.so")]
    crt = inputs["crt_root"]
    for name in ("crt1.o", "Scrt1.o", "crti.o", "crtn.o"):
        common.copy_artifact(crt / name, library / name)
    common.copy_artifact(builtins, library / builtins.name)
    base = [*common.native_build_tools.compile_command(sysroot / "bin/rustc"), "--edition=2021", "--crate-type=lib",
            "--target", common.TARGET, "-Zunstable-options", "-Cpanic=immediate-abort", "-Copt-level=0",
            "-Cforce-unwind-tables=no", "-Cdebuginfo=0", "-Coverflow-checks=off", "-Cdebug-assertions=off",
            "-Crelocation-model=pic", "--remap-path-prefix", f"{ROOT}=/crabc",
            "--extern", f"noprelude:core={core.with_suffix('.rmeta')}",
            "--extern", f"noprelude:compiler_builtins={compiler.with_suffix('.rmeta')}",
            "-L", f"dependency={core.parent}"]
    attachment_parts = stage / "dynamic-attachment"
    attachment_parts.mkdir()
    attachment_commands = []
    for source, name in ((ROOT / "libc/src/c_abi/x86_64/owned_dynamic_attachment.rs", "libc-attachment"),
                         (ROOT / "crt/src/x86_64_owned_crt_handoff_attachment.rs", "crt-handoff-reader")):
        command = [*base, "--emit=obj", "--crate-name", name.replace("-", "_"), str(source),
                   "-o", str(attachment_parts / (name + ".o"))]
        run(command)
        attachment_commands.append(command)
    parts = list(attachment_parts.glob("*.o"))
    # CRT and helper calls must bind to the same freshly compiled core. Pull
    # exactly their unresolved core providers into the main-resident role;
    # section collection keeps unrelated core helpers outside the closure.
    dependencies = set()
    definitions = elf_symbols(nm, private_core, "--defined-only")
    for artifact in [*parts, *(crt / name for name in ("crt1.o", "Scrt1.o", "crti.o", "crtn.o")), builtins]:
        dependencies.update(elf_symbols(nm, artifact, "--undefined-only") & definitions)
    support = stage / "main-core-support.o"
    support_command = ["/usr/bin/ld.bfd", "-r", "--gc-sections", *(f"--undefined={name}" for name in sorted(dependencies)),
                       str(private_core), "-o", str(support)]
    run(support_command)
    attachment_command = [str(linker), "-r", *(str(part) for part in parts), str(support),
                          "-o", str(library / "crabc-dynamic-attach.o")]
    run(attachment_command)
    loader_object = stage / "loader.o"
    loader_dependencies = stage / "loader.d"
    cfgs = [f'feature="{LOADER_FEATURE}"']
    cfgs.extend(("crabc_general_initial_graph", "crabc_general_initial_lifecycle",
                 "crabc_general_initial_tls_materialization_v1", "crabc_general_loader_libc_tls_runtime_v1",
                 "crabc_dynamic_main_thread_runtime_v1"))
    if hardening_profile is common.NativeRuntimeProfile.HARDENED:
        cfgs.append("crabc_hardened")
    loader_command = [*base, "--crate-name", "crabc_owned_debug_loader", f"--emit=obj,dep-info={loader_dependencies}",
                      *(argument for cfg in cfgs for argument in ("--cfg", cfg)),
                      str(ROOT / "ldso/src/lib.rs"), "-o", str(loader_object)]
    run(loader_command)
    localized_loader = stage / "debug-loader-localized.o"
    common.copy_artifact(loader_object, localized_loader)
    run(["/usr/bin/objcopy", "--localize-symbol=memcpy", "--localize-symbol=memset",
         "--localize-symbol=memmove", "--localize-symbol=memcmp", "--localize-symbol=bcmp",
         "--localize-symbol=__tls_get_addr", "--localize-symbol=_dl_debug_state",
         str(localized_loader)])
    private_exports = stage / "debug-merged-private.exports"
    private_exports.write_text("{\n  local:\n    __crabc_x86_64_*;\n};\n", encoding="utf-8")
    insert_at = libc_command.index("-o")
    libc_command[insert_at:insert_at] = [
        str(localized_loader), "-e", "_start", "--no-undefined",
        f"--version-script={private_exports}",
    ]
    run(libc_command)
    (library / "libc.so").chmod(0o755)
    imports = elf_imports(nm, library / "libc.so")
    if imports:
        raise common.BuildError(f"debug shared libc has unresolved symbols: {sorted(imports)}")
    loader_artifact = hardening_profile.interpreter.lstrip("/")
    interpreter = output / loader_artifact
    interpreter.parent.mkdir(parents=True, exist_ok=True)
    os.link(library / "libc.so", interpreter)
    interpreter.chmod(0o755)
    interpreter_details = interpreter.lstat()
    if not stat.S_ISREG(interpreter_details.st_mode) or interpreter_details.st_ino != (library / "libc.so").lstat().st_ino:
        raise common.BuildError("debug installed interpreter is not the merged libc inode")
    for alias, target in hardening_profile.aliases.items():
        (output / alias).symlink_to(target)
    metadata = output / "share/crabc"
    metadata.mkdir(parents=True)
    common.write_json(metadata / "headers.provenance.json", headers)
    for source, name in ((crt / "objects.json", "crt.provenance.json"), (crt / "commands.json", "crt.commands.json"),
                         (inputs["builtins_provenance"], "builtins.provenance.json")):
        common.copy_artifact(source, metadata / name)
    common.write_json(metadata / "producer-tools.json", tools)
    common.write_json(metadata / "libc-shared.elf.json", audit_shared_elf(library / "libc.so", architecture="x86_64"))
    common.write_json(metadata / "loader.elf.json", audit_shared_elf(interpreter, architecture="x86_64"))
    common.write_json(metadata / "libc-shared.provenance.json", {**inputs["libc_provenance"],
        "shared_dynamic_list": dynamic_list, "shared_errno_private_aliases": errno_policy,
        "shared_mimalloc_hidden_exports": allocator_policy,
        "shared_compiler_helper_archive": helper_policy,
        "libc_shared_link_command": libc_command,
        "main_source_core_dependencies": sorted(dependencies), "main_source_core_link_command": support_command,
        "attachment_compile_commands": attachment_commands, "attachment_link_command": attachment_command})
    common.write_json(metadata / "loader.provenance.json", {"build_profile": "debug", "target": common.TARGET,
        "compiler_command": loader_command, "link_command": libc_command,
        "merged_link": {"argv": libc_command, "output_sha256": common.sha256_file(interpreter)},
        "compiler_object": {"path": "$BUILD/debug-loader-localized.o",
                            "sha256": common.sha256_file(localized_loader),
                            "size": localized_loader.lstat().st_size},
        "compiler_dependencies": loader_dependency_provenance(loader_dependencies, loader_object, object_dependencies=True),
        "feature_configuration": _source_file_identity(ROOT / "ldso/build.rs", "loader feature configuration"),
        "source_core_archive_sha256": common.sha256_file(core), "source_helper_archive_sha256": common.sha256_file(builtins),
        "artifact": {"path": loader_artifact, "sha256": common.sha256_file(interpreter)}})
    for source, name in ((ROOT / "compat/x86_64/crabc_cc_owned_dynamic.py", "bin/crabc-cc-dynamic"),
                         (ROOT / "compat/x86_64/crabc_cc_static.py", "share/crabc/crabc_cc_static.py"),
                         (ROOT / "compat/x86_64/native_runtime_profile.py", "share/crabc/native_runtime_profile.py"),
                         (ROOT / "compat/x86_64/owned_dynamic_receipt.py", "share/crabc/owned_dynamic_receipt.py"),
                         (ROOT / "compat/x86_64/owned_dynamic_elf.py", "share/crabc/owned_dynamic_elf.py")):
        common.copy_artifact(source, output / name)
    (output / "bin/crabc-cc-dynamic").chmod(0o755)
    common.write_json(metadata / "dynamic-product-state.json", {"build_profile": "debug", "allocator_backend": allocator_backend.value,
        "allocator_lifecycle_test_audit": lifecycle_test_audit, "status": "materialized-unqualified"})
    write_product_manifest(output, metadata, profile="debug", hardening_profile=hardening_profile)


def write_product_manifest(output: Path, metadata: Path, *, profile: str = "release", hardening_profile: common.NativeRuntimeProfile = common.NativeRuntimeProfile.COMPATIBILITY) -> None:
    """Seal installed payload bytes together with their selected Rust toolchain."""
    files = {path.relative_to(output).as_posix(): common.sha256_file(path)
             for path in sorted(output.rglob("*")) if path.is_file() and not path.is_symlink()}
    manifest = {"schema": 1, "format": FORMAT,
        "target": common.TARGET, "toolchain": common.PINNED_TOOLCHAIN, "files": files, "build_profile": profile,
        "hardening_profile": hardening_profile.value,
        "symlinks": hardening_profile.aliases}
    if profile == "debug":
        # Debug state describes only the unqualified backend selection. Bind
        # its installed payload to source content in the manifest; build()
        # also requires this fingerprint to match the one taken before build.
        manifest["source_sha256"] = source_seal.product_source_digest(ROOT)
    common.write_json(metadata / "manifest.json", manifest)


def build_aarch64(output: Path, *, allocator_backend: str, lifecycle_test_audit: bool,
                  profile: str, hardening_profile: common.NativeRuntimeProfile) -> None:
    allocator_backend = common.parse_allocator_backend(allocator_backend)
    import platform
    import shutil
    import tempfile
    if platform.system() != "Linux" or platform.machine() not in {"aarch64", "arm64"}:
        raise common.BuildError("aarch64 dynamic sysroot requires native Linux/aarch64")
    if allocator_backend not in (common.AllocatorBackend.ACCEPTED_C, common.AllocatorBackend.BITMAP) or lifecycle_test_audit or profile != "release":
        raise common.BuildError("aarch64 supports accepted C or bitmap release builds without lifecycle audit")
    output = common.validate_output_path(output)
    arch = common.native_arch("aarch64")
    work = ROOT / ".work" / arch["work_name"]
    if not output.is_relative_to(work):
        raise common.BuildError("aarch64 output must be under .work/aarch64")
    if output.exists() or output.is_symlink():
        raise common.BuildError("dynamic output already exists; choose a fresh owned output")
    output.parent.mkdir(parents=True, exist_ok=True)
    target = arch["target_triple"]
    source_before_build = source_seal.product_source_digest(ROOT)
    rustup = str(common.pinned_rustup())
    rust_sysroot = common.pinned_rustc_sysroot(Path(rustup))
    tools = rust_sysroot / "lib/rustlib" / target / "bin"
    environment = common.deterministic_environment()
    environment.update({"CARGO_HOME": str(work / "cargo"), "TMPDIR": str(work / "tmp"), "CARGO_BUILD_JOBS": common.PRODUCER_CARGO_JOBS,
                        arch["linker_variable"]: arch["linker"]})
    with tempfile.TemporaryDirectory(prefix="owned-dynamic-build-", dir=output.parent) as temporary:
        stage = Path(temporary)
        cargo = [rustup, "run", common.PINNED_TOOLCHAIN, "cargo"]
        loader_flags = loader_rustflags(hardening_profile, architecture="aarch64")
        flags = ["--config", f'target.{target}.rustflags=[{", ".join(json.dumps(flag) for flag in loader_flags.split())}]']
        feature = dynamic_allocator_feature(allocator_backend, lifecycle_test_audit)
        libc_rustflags = (["-C", "link-dead-code"] if allocator_backend == common.AllocatorBackend.BITMAP else []) + loader_flags.split()
        libc_flags = ["--config", f'target.{target}.rustflags=[{", ".join(json.dumps(flag) for flag in libc_rustflags)}]']
        libc_command = [*cargo, "rustc", "--locked", "-p", "crabc-libc", "--lib", "--release", "--no-default-features", "--features", feature, "--target", target, "--target-dir", str(stage / "cargo"), *common.STATIC_ARCHIVE_PROFILE, *libc_flags, "--", "--cfg", "crabc_owned_static_sysroot", *([] if allocator_backend == common.AllocatorBackend.BITMAP else ["--cfg", common.MIMALLOC_LIFECYCLE_RUST_CFG]), "-C", "relocation-model=pic", "-C", "panic=abort", "-Ztls-model=initial-exec", "-Zmerge-functions=disabled"]
        common.run(libc_command, environment=environment)
        crt = stage / "crt"
        common.run([sys.executable, str(ROOT / "crt/build_x86_64.py"), "--architecture", "aarch64", "--owned-dynamic-sysroot", "--hardening-profile", hardening_profile.value, "--out-dir", str(crt)], environment=environment)
        builtins = stage / "libcrabc-builtins.a"
        common.run([sys.executable, str(ROOT / "builtins/build.py"), "--output", str(builtins), "--llvm-ar", str(tools / "llvm-ar"), "--llvm-nm", str(tools / "llvm-nm"), "--llvm-readelf", "/usr/bin/readelf", "--ld-lld", "/usr/bin/mold", "--provenance", str(stage / "builtins.json"), "--verify-reproducible"], environment=environment)
        allocator, accepted_allocator = (common.compile_c_allocator(stage / "c-allocator", common.c_allocator_target_flags(), profile="release", architecture="aarch64")
                                         if allocator_backend == common.AllocatorBackend.ACCEPTED_C else (None, None))
        raw = stage / "cargo" / target / "release/libc.a"
        if allocator_backend == common.AllocatorBackend.BITMAP:
            common.validate_bitmap_archive(str(tools / "llvm-nm"), raw)
        ar = str(tools / "llvm-ar")
        members = common.run([ar, "t", str(raw)], environment=environment).decode().splitlines()
        selected, excluded = common.classify_libc_members(members, architecture="aarch64")
        if allocator_backend == common.AllocatorBackend.BITMAP and any("mimalloc" in name.lower() for name in selected):
            raise common.BuildError("bitmap shared libc selected a mimalloc object")
        objects = stage / "objects"
        objects.mkdir()
        common.run([ar, "x", str(raw), *selected], cwd=objects, environment=environment)
        loader_object = stage / "ldso.o"
        loader_dependencies = loader_object.with_suffix(".d")
        loader_command = [*cargo, "rustc", "--locked", "-p", "crabc-ldso", "--profile", "dist",
                          "--target", target, "--target-dir", str(stage / "loader"),
                          "--no-default-features", "--features", LOADER_FEATURE, *flags, "--",
                          f"--emit=obj={loader_object}", f"--emit=dep-info={loader_dependencies}",
                          *(["--cfg", "crabc_hardened"] if hardening_profile is common.NativeRuntimeProfile.HARDENED else [])]
        common.run(loader_command, environment=environment)
        if not loader_object.is_file():
            raise common.BuildError("Cargo did not emit the merged loader object")
        loader = stage / "loader-local.o"
        shutil.copyfile(loader_object, loader)
        common.run(["/usr/bin/objcopy", *["--localize-symbol=" + name for name in ("memcpy", "memset", "memmove", "memcmp", "bcmp", "__tls_get_addr", "_dl_debug_state")], str(loader)], environment=environment)
        installed = stage / "installed"
        library = installed / "usr/lib"
        library.mkdir(parents=True)
        private = stage / "private.exports"
        private.write_text("{ local: __crabc_x86_64_*; x86_64_initial_graph_run; _R*; _ZN*; };\n")
        if allocator is not None:
            common.require_reviewed_hidden_list(allocator, architecture="aarch64")
        mimalloc_policy = (shared_libc_mimalloc_hidden_exports(stage, architecture="aarch64")
                           if allocator is not None else {"status": "not-selected-bitmap"})
        errno_policy = shared_libc_errno_private_aliases(stage)
        from compat.x86_64 import compiler_helper_evidence
        helper_policy = compiler_helper_evidence.SHARED_LIBC_METADATA
        libc_link_command = ["/usr/bin/mold", "-shared", "--no-undefined", "--hash-style=sysv", "--eh-frame-hdr", "-soname", "libc.so", f"--dynamic-list={SHARED_LIBC_DYNAMIC_LIST}", f"--version-script={private}", *([f"--version-script={stage / 'libc-mimalloc-hidden.exports'}"] if allocator is not None else []), f"--version-script={stage / 'libc-errno-private.exports'}", helper_policy["linker_option"], "-z", "relro", "-z", "now", "-z", "noexecstack", "-z", "text", "-z", "pack-relative-relocs", "-e", "_start", *(str(objects / name) for name in selected), *([str(allocator)] if allocator is not None else []), str(loader), "--whole-archive", str(builtins), "--no-whole-archive", "-o", str(library / "libc.so")]
        common.run(libc_link_command, environment=environment)
        unexpected = sorted(elf_imports(str(tools / "llvm-nm"), library / "libc.so"))
        if unexpected:
            raise common.BuildError(f"shared libc has unexpected unresolved symbols: {unexpected}")
        if allocator_backend == common.AllocatorBackend.BITMAP:
            validate_bitmap_symbols(elf_symbols(str(tools / "llvm-nm"), library / "libc.so", "--defined-only"), set(unexpected))
        (library / "libc.so").chmod(0o755)
        for name in ("crt1.o", "Scrt1.o", "crti.o", "crtn.o"):
            common.copy_artifact(crt / name, library / name)
        common.copy_artifact(builtins, library / builtins.name)
        attachment_parts = stage / "dynamic-attachment"
        attachment_parts.mkdir()
        attachment_objects = []
        for source, name in ((ROOT / "libc/src/c_abi/x86_64/owned_dynamic_attachment.rs", "libc-attachment"),
                             (ROOT / "crt/src/x86_64_owned_crt_handoff_attachment.rs", "crt-handoff-reader")):
            obj = attachment_parts / (name + ".o")
            common.run([*common.native_build_tools.compile_command(rust_sysroot / "bin/rustc"),
                        "--edition=2021", "--crate-name", name.replace("-", "_"), "--crate-type", "lib",
                        "--emit=obj", "--target", target, "-C", "opt-level=2", "-C", "panic=abort",
                        "-C", "relocation-model=pic", "--remap-path-prefix", f"{ROOT}=/crabc",
                        str(source), "-o", str(obj)], environment=environment)
            attachment_objects.append(obj)
        common.run(["/usr/bin/mold", "-r", *(str(obj) for obj in attachment_objects),
                    "-o", str(library / "crabc-dynamic-attach.o")], environment=environment)
        header_provenance = common.install_header_tree(installed / "usr/include")
        interpreter = installed / ("lib/ld-crabc-aarch64-hardened.so.1" if hardening_profile is common.NativeRuntimeProfile.HARDENED else "lib/ld-crabc-aarch64.so.1")
        interpreter.parent.mkdir()
        os.link(library / "libc.so", interpreter)
        aliases = hardening_profile.aliases_for_architecture("aarch64")
        common.copy_artifact(ROOT / "compat/x86_64/crabc_cc_aarch64_dynamic.py", installed / "bin/crabc-cc-dynamic")
        (installed / "bin/crabc-cc-dynamic").chmod(0o755)
        common.copy_artifact(common.STATIC_DRIVER_SOURCE, installed / "share/crabc/crabc_cc_static.py")
        common.copy_artifact(common.NATIVE_PROFILE_SOURCE, installed / common.NATIVE_PROFILE_PATH)
        common.copy_artifact(crt / "objects.json", installed / "share/crabc/crt.provenance.json")
        common.copy_artifact(crt / "commands.json", installed / "share/crabc/crt.commands.json")
        common.copy_artifact(stage / "builtins.json", installed / "share/crabc/builtins.provenance.json")
        for module in ("owned_dynamic_receipt.py", "owned_dynamic_elf.py", "crabc_cc_owned_dynamic.py"):
            common.copy_artifact(ROOT / "compat/x86_64" / module, installed / "share/crabc" / module)
        metadata = installed / "share/crabc"
        common.write_json(metadata / "libc-shared.provenance.json", {
            "selected_members": {name: common.sha256_file(objects / name) for name in selected},
            "excluded_members": list(excluded),
            "allocator_backend": allocator_backend.value, "allocator_lifecycle_test_audit": lifecycle_test_audit,
            "accepted_allocator": accepted_allocator, "pinned_c_evidence": accepted_allocator,
            "native_allocator": (_source_file_identity(ROOT / "crabc-allocator/PROVENANCE.md", "bitmap allocator provenance") if allocator_backend == common.AllocatorBackend.BITMAP else None),
            "dependency_graph": common.allocator_dependency_graph(cargo, feature, allocator_backend, environment, target=target),
            "excluded_c_allocator": None, "allocator_flags": common.c_allocator_target_flags() if allocator is not None else [],
            "allocator_lifecycle_profile": (common.owned_mimalloc_lifecycle_profile(
                common.c_allocator_target_flags(), libc_command, allocator, raw,
                llvm_nm=str(tools / "llvm-nm"), llvm_objdump=str(tools / "llvm-objdump")) if allocator is not None else {
                    "initialization": "owned_dynamic_runtime::prepare-before-constructors",
                    "loader_allocator_pointer_transfer": False}),
            "libc_command": [_normalized_loader_argument(arg, stage) for arg in libc_command],
            "libc_shared_link_command": [_normalized_loader_argument(arg, stage) for arg in libc_link_command],
            "shared_dynamic_list": shared_libc_dynamic_list(),
            "shared_mimalloc_hidden_exports": mimalloc_policy,
            "shared_compiler_helper_archive": {"source": _source_file_identity(ROOT / "builtins/build.py", "native compiler-helper producer"),
                "archive": builtins.name, "members": common.run([ar, "t", str(builtins)], environment=environment).decode().splitlines(),
                **helper_policy, "linker_arguments": ["--whole-archive", builtins.name, "--no-whole-archive"]},
            "shared_errno_private_aliases": errno_policy,
            "loader_imports": sorted(line.split()[-1] for line in common.run(
                [str(tools / "llvm-nm"), "--undefined-only", str(loader)], environment=environment).decode().splitlines()
                if len(line.split()) >= 2)})
        common.write_json(metadata / "headers.provenance.json", header_provenance)
        common.write_json(metadata / "libc-shared.elf.json", audit_shared_elf(library / "libc.so", architecture="aarch64"))
        common.write_json(metadata / "loader.elf.json", audit_shared_elf(interpreter, architecture="aarch64"))
        common.write_json(metadata / "producer-tools.json", common.resolve_pinned_producer_tools("aarch64"))
        common.write_json(metadata / "loader.provenance.json",
                          loader_provenance(stage, loader_command, loader_flags, loader, interpreter,
                                            hardening_profile, merged=True, dependencies_override=loader_dependencies,
                                            merged_link_command=libc_link_command, architecture="aarch64"))
        if source_seal.product_source_digest(ROOT) != source_before_build:
            raise common.BuildError("aarch64 dynamic product source changed during build")
        payload_files = common.regular_file_hashes(installed)
        common.write_json(metadata / "dynamic-product-state.json", {
            "schema": "crabc.x86_64-owned-dynamic-materialization/v1",
            "status": "materialized-unqualified", "source_sha256": source_before_build,
            "allocator_backend": allocator_backend.value, "allocator_lifecycle_test_audit": lifecycle_test_audit,
            "allocator_promoted": False, "contracts": qualification.contract_digests(), "payload_files": payload_files,
            "runtime_v1_published": False, "campaign_complete": False, "public_support": False,
            "modes": (["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"]
                      if hardening_profile is common.NativeRuntimeProfile.COMPATIBILITY else ["dynamic-pie", "dynamic-shared-object"]),
            "runtime_profile": qualification.MATERIALIZATION_PROFILE,
            "qualification": qualification.MATERIALIZATION_QUALIFICATION})
        manifest = {"schema": 1, "format": "crabc-aarch64-owned-dynamic-sysroot-v1", "target": target,
                    "toolchain": common.PINNED_TOOLCHAIN, "build_profile": profile,
                    "hardening_profile": hardening_profile.value, "symlinks": aliases,
                    "files": common.regular_file_hashes(installed)}
        common.write_json(installed / "share/crabc/manifest.json", manifest)
        for alias, target_path in aliases.items():
            (installed / alias).symlink_to(target_path)
        try:
            installed_driver.validate(installed)
        except installed_driver.shared.DriverError as error:
            raise common.BuildError(str(error)) from error
        try:
            shared_package.publish_noreplace(installed, output, "dynamic sysroot output")
        except shared_package.PackageError as error:
            raise common.BuildError(str(error)) from error


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allocator-backend", choices=[backend.value for backend in ALLOCATOR_BACKENDS], default=common.DEFAULT_ALLOCATOR_BACKEND)
    parser.add_argument("--allocator-lifecycle-test-audit", action="store_true")
    parser.add_argument("--profile", choices=("release", "debug"), default="release")
    parser.add_argument("--hardening-profile", type=common.NativeRuntimeProfile, choices=tuple(common.NativeRuntimeProfile), default=common.NativeRuntimeProfile.COMPATIBILITY)
    args = parser.parse_args()
    args.allocator_backend = common.AllocatorBackend(args.allocator_backend)
    try:
        builder = build_aarch64 if args.architecture == "aarch64" else build
        builder(args.output, allocator_backend=args.allocator_backend, lifecycle_test_audit=args.allocator_lifecycle_test_audit, profile=args.profile, hardening_profile=args.hardening_profile)
    except (common.BuildError, OSError) as error:
        print(f"owned dynamic sysroot: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
