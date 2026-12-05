#!/usr/bin/env python3
"""Execute and validate source-bound evidence for three owned dynamic products.

Build metadata never qualifies a runtime. Each registered subprocess owns one
case record; finishing validates the complete case/product matrix, installed
payloads, ordinary-driver receipts, base observations and reproducible archives.
Publication is a separate explicit operation after review, and conveys no family
completion or platform promotion. All generated state remains below .work.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager
from contextvars import ContextVar
import copy
import ctypes
import hashlib
import importlib.util
import json
import multiprocessing
import os
import re
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib

import owned_dynamic_elf as elf_inspection
import owned_dynamic_receipt as receipt_contract
import retained_file_digest
import source_seal
from native_arch import native_arch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from compat.allocator.mallocng_prototype import source as mallocng
SCHEMA = "crabc.x86_64-owned-dynamic-qualification/v1"
PRODUCTS = ("installed", "second", "extracted")
ARCH = native_arch()
CASE_VALIDATION_WORKER_LIMIT = 8
PUBLICATION = ROOT / ".work" / ARCH["work_name"] / "owned-dynamic-qualification.json"
MATERIALIZATION_ALLOCATOR_BACKEND = "accepted-c"
# Materialized products can record only a backend selected by the owned builder.
MATERIALIZATION_ALLOCATOR_BACKENDS = frozenset({
    "accepted-c", "native-shadow", "pinned-c-evidence", "native", "mallocng",
})
MATERIALIZATION_ALLOCATOR_LIFECYCLE_TEST_AUDIT = False
MATERIALIZATION_ALLOCATOR_PROMOTED = False
MATERIALIZATION_STATE_FIELDS = frozenset({
    "schema", "status", "source_sha256", "contracts", "payload_files",
    "allocator_backend", "allocator_lifecycle_test_audit", "allocator_promoted",
    "runtime_v1_published", "campaign_complete", "public_support", "modes",
    "runtime_profile", "qualification",
})
# The finite roster is the executable coverage map. A leaf may cover multiple
# behaviors, but no omitted product, alternate mode or required leaf is implied.
CASES = {
    "cycle": ("run_general_dynamic_cycle.sh", None),
    "cli": ("run_general_dynamic_cli.sh", None),
    "elf-scope-alias": ("run_general_dynamic_elf_scope.sh", None),
    "dlopen-pie": ("run_general_dynamic_dlopen.sh", "--dynamic-pie"),
    "dlopen-non-pie": ("run_general_dynamic_dlopen.sh", "--dynamic-non-pie"),
    "lazy-pie": ("run_general_dynamic_lazy.sh", "--dynamic-pie"),
    "lazy-non-pie": ("run_general_dynamic_lazy.sh", "--dynamic-non-pie"),
    "constructor-exit": ("run_general_dynamic_constructor_exit.sh", None),
    "crt-dynamic-startup": ("run_owned_crt_dynamic_startup.sh", None),
    "pthread-signal": ("run_general_dynamic_pthread_signal.sh", None),
    "pthread-exit": ("run_general_dynamic_pthread_exit.sh", None),
    "fork": ("run_general_dynamic_fork.sh", None),
    "signal-handler-fork": ("run_owned_signal_handler_fork.sh", None),
    "atfork-registry": ("run_owned_atfork_registry.sh", None),
    "posix-timers": ("run_owned_posix_timers.sh", None),
    "pthread-scheduling": ("run_owned_pthread_scheduling.sh", None),
    "pthread-cpuclock": ("run_owned_pthread_cpuclock.sh", None),
    "signal-helpers": ("run_owned_signal_helpers.sh", None),
    "signal-full": ("run_owned_posix_signals.sh", None),
    "fcntl": ("run_owned_fcntl.sh", None),
    "named-ipc": ("run_owned_named_ipc.sh", None),
    "message-queues": ("run_owned_message_queues.sh", None),
    "pthread-getattr": ("run_owned_pthread_getattr.sh", None),
    "pthread-join-cancel": ("run_owned_pthread_join_cancel.sh", None),
    "pthread-cond-cancel": ("run_owned_pthread_cond_cancel.sh", None),
    "pthread-cond-timed": ("run_owned_pthread_cond_timed.sh", None),
    "pthread-mutex": ("run_owned_pthread_mutex.sh", None),
    "io-cancellation": ("run_owned_dynamic_io_cancellation.sh", None),
    "system-cancellation": ("run_owned_system_cancellation.sh", None),
    "spawn": ("run_owned_dynamic_spawn.sh", None),
    "linux-control": ("run_owned_linux_control.sh", None),
    "kernel-residual": ("run_owned_kernel_residual.sh", None),
    "vm-mechanisms": ("run_owned_vm_mechanisms.sh", None),
    "group": ("run_owned_group.sh", None),
    "assert": ("run_owned_assert.sh", None),
    "quick-exit": ("run_owned_quick_exit.sh", None),
    "legacy-time": ("run_owned_legacy_time.sh", None),
    "environment-lifecycle": ("run_owned_environment_lifecycle.sh", None),
    "syslog": ("run_owned_syslog.sh", None),
    "credentials-profile": ("run_owned_credentials_profile.sh", None),
    "pthread-spin": ("run_owned_pthread_spin.sh", None),
    "process-trio": ("run_owned_process_trio.sh", None),
    "underscore-fork": ("run_owned_underscore_fork.sh", None),
    "process-control": ("run_owned_process_control.sh", None),
    "filesystem-mechanisms": ("run_owned_filesystem_mechanisms.sh", None),
    "error-reporting": ("run_owned_error_reporting.sh", None),
    "c-allocation-interposition": ("run_owned_c_allocation_interposition.sh", None),
    "stdio-allocator-interposition": ("run_owned_stdio_allocator_interposition.sh", None),
    "mimalloc-startup-errno": ("run_owned_mimalloc_startup_errno.sh", None),
    "pty": ("run_owned_pty.sh", None),
    "passwd": ("run_owned_passwd.sh", None),
    "account-files": ("run_owned_account_files.sh", None),
    "utmpx": ("run_owned_utmpx.sh", None),
    "aio": ("run_owned_aio.sh", None),
    "locale": ("run_owned_locale.sh", None),
    "stdio": ("run_owned_stdio.sh", None),
    "numeric-calendar": ("run_owned_numeric_calendar.sh", None),
    "math-fenv-all-entry": ("run_owned_math_fenv_all_entry.sh", None),
    "rand": ("run_owned_rand.sh", None),
    "pattern": ("run_owned_pattern.sh", None),
    "regex": ("run_owned_regex.sh", None),
    "wordexp": ("run_owned_wordexp.sh", None),
    "wide-calendar": ("run_owned_wcsftime.sh", None),
    "monetary": ("run_owned_strfmon.sh", None),
    "fmtmsg": ("run_owned_fmtmsg.sh", None),
    "classic-netdb": ("run_owned_classic_netdb.sh", None),
    "posix-filesystem": ("run_owned_posix_filesystem.sh", None),
    "unix-mechanisms": ("run_owned_unix_mechanisms.sh", None),
    "posix-composition": ("run_owned_posix_composition.sh", None),
    "resolver-cancellation": ("run_owned_resolver_cancellation.sh", None),
    "loader-synthetic": ("run_owned_loader_synthetic.sh", None),
    "ldso-initial-graph": ("run_owned_ldso_initial_graph_cases.sh", None),
    "ldso-general-initial-tls": ("run_owned_ldso_initial_tls_cases.sh", None),
    "ldso-general-loader-lifecycle": ("run_owned_ldso_lifecycle_cases.sh", None),
    "ldso-loader-libc-tls-runtime-v1": ("run_owned_ldso_runtime_v1_cases.sh", None),
    "package-corpus": ("run_owned_package_corpus.sh", None),
    "cross-dso": ("run_owned_dynamic_cross_dso.sh", None),
}
MALLOCNG_CASE = "allocator-startup-errno"
MALLOCNG_CASES = {MALLOCNG_CASE if name == "mimalloc-startup-errno" else name:
                  ("run_owned_allocator_startup_errno.sh", None) if name == "mimalloc-startup-errno" else value
                  for name, value in CASES.items()}
ALL_CASES = {**CASES, MALLOCNG_CASE: MALLOCNG_CASES[MALLOCNG_CASE]}


def product_cases(product: Path) -> dict[str, tuple[str, str | None]]:
    if ARCH["work_name"] == "aarch64":
        return CASES
    state = read(product / "share/crabc/dynamic-product-state.json")
    backend = state.get("allocator_backend")
    require(isinstance(backend, str) and (backend in MATERIALIZATION_ALLOCATOR_BACKENDS or backend == "mallocng"),
            "unsupported allocator backend for coverage cases")
    return MALLOCNG_CASES if backend == "mallocng" else CASES


# Both native corpus components consume the caller's exact installed product
# and the complete frozen roster. Their private network has no interfaces up;
# unlike DNS fixtures these applications need no live loopback service.
LOADER_CORPUS_CASES = frozenset({"loader-synthetic", "package-corpus"})
# These finite DNS leaves alone require private live loopback. The legacy
# classic helper remains its fixed entry; new resolver work uses the shared
# resolver namespace helper with an exact leaf/environment binding.
DNS_CASES = {
    "classic-netdb": ("classic_netdb_namespace.py", "CRABC_CLASSIC_NETDB_PARENT_NETNS"),
    "resolver-cancellation": ("resolver_namespace.py", "CRABC_RESOLVER_CANCELLATION_PARENT_NETNS"),
}
MATERIALIZATION_PROFILE = "retained dlclose mappings; default NOW with declared lazy imports; runtime GD growth; new runtime IE rejected"
MATERIALIZATION_QUALIFICATION = "separate live three-product receipt and review required"
CONTRACTS = ("compat/x86_64/dynamic-product.toml", "compat/x86_64/loader-libc-tls-runtime-v1.toml")

ORACLE_FILES = {
    "runtime": Path("/opt/musl-1.2.6/lib/libc.so"),
    "compiler_wrapper": Path(ARCH["oracle"]),
    "specs": Path("/opt/musl-1.2.6/lib/musl-gcc.specs"),
    "source_manifest": Path("/opt/musl-1.2.6/.crabc-oracle"),
    "specs_manifest": Path("/opt/musl-1.2.6/.crabc-musl-gcc-specs.sha256"),
}


class QualificationError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise QualificationError(message)


def digest(path: Path | str, hardlinks: retained_file_digest.FileDigests | None = None,
           metadata: os.stat_result | None = None) -> str:
    try:
        return retained_file_digest.sha256(path, hardlinks, metadata)
    except OSError as error:
        raise QualificationError(f"missing or unsafe evidence: {path}") from error


def contract_digests() -> dict[str, str]:
    # A matching byte hash cannot substitute for valid semantic contracts.
    import dynamic_product_contract as product_contract
    import validate_loader_libc_tls_runtime_v1 as tls_contract
    product_contract.validate_contract_and_state(
        product_contract.load_toml(product_contract.CONTRACT_PATH),
        json.loads(product_contract.STATE_PATH.read_text()))
    tls_contract.validate_contract(tls_contract.load_toml(tls_contract.CONTRACT_PATH))
    return {name: digest(ROOT / name) for name in CONTRACTS}


def evidence_path(path: Path) -> Path:
    path = path.absolute()
    require(path.resolve() == path and path.is_relative_to(ROOT / ".work"), "evidence must be a physical checkout .work path")
    return path


def relative(path: Path) -> str:
    return evidence_path(path).relative_to(ROOT).as_posix()


def write_new(path: Path, value: dict) -> None:
    evidence_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")


def read(path: Path) -> dict:
    digest(path)
    value = json.loads(path.read_text())
    require(isinstance(value, dict), "evidence record must be an object")
    return value


def abi_allocator_state(state: dict) -> bool:
    """Check the allocator selection represented by a manifest-bound ABI inventory."""
    backend = state.get("allocator_backend")
    if backend not in (MATERIALIZATION_ALLOCATOR_BACKEND, mallocng.BACKEND):
        return False
    files = state.get("payload_files")
    if not isinstance(files, dict):
        return False
    if backend == MATERIALIZATION_ALLOCATOR_BACKEND:
        return mallocng.COPYRIGHT not in files
    return ARCH["arch"] == "x86_64" and mallocng.COPYRIGHT in files


def product_identity(product: Path) -> str:
    manifest, state, provenance = _materialization_product(product)
    return _product_identity_from_state(product, manifest, state, provenance, source_seal.product_source_digest(ROOT))


def _product_identity(product: Path, source_identity: str) -> str:
    manifest, state, provenance = _materialization_product(product)
    return _product_identity_from_state(product, manifest, state, provenance, source_identity)


def _materialization_product(product: Path) -> tuple[dict, dict | None, dict | None]:
    import crabc_cc_owned_dynamic as driver
    manifest = read(product / "share/crabc/manifest.json")
    if manifest.get("format") == "crabc-aarch64-owned-sysroot-v1":
        try:
            record = driver.validate_installation(product)
        except driver.shared.DriverError as error:
            raise QualificationError(f"installed combined product invalid: {error}") from error
        placements = record["products"]["dynamic"]["placements"]
        manifest = read(product / record["products"]["dynamic"]["manifest"])
        state = read(product / placements["share/crabc/dynamic-product-state.json"])
        provenance = read(product / placements["share/crabc/libc-shared.provenance.json"])
    else:
        try:
            manifest = driver.validate_installation(product)
        except driver.shared.DriverError as error:
            raise QualificationError(f"installed product invalid: {error}") from error
        if manifest.get("format") == driver.COMBINED_FORMAT:
            manifest = read(product / driver.COMBINED_PRODUCT_MANIFEST)
        state = read(product / "share/crabc/dynamic-product-state.json")
        provenance = read(product / "share/crabc/libc-shared.provenance.json")
    if manifest.get("format") == "crabc-aarch64-owned-dynamic-sysroot-v1":
        import owned_posix_product_evidence as products
        try:
            products._validate_dynamic_product(product)
        except products.ProductEvidenceError as error:
            raise QualificationError(f"installed product source-pinned validation failed: {error}") from error
    require(set(state) == MATERIALIZATION_STATE_FIELDS, "materialization fields drifted")
    require(state.get("schema") == "crabc.x86_64-owned-dynamic-materialization/v1", "wrong materialization schema")
    require(state.get("payload_files") == {name: value for name, value in manifest["files"].items()
            if name != "share/crabc/dynamic-product-state.json"}, "materialization payload binding drifted")
    require(state.get("status") == "materialized-unqualified", "builder state must remain unqualified")
    return manifest, state, provenance


def _product_identity_from_state(product: Path, manifest: dict, state: dict | None, provenance: dict | None,
                                 source_identity: str) -> str:
    require(state is not None and provenance is not None, "materialization evidence is missing")
    require(state.get("source_sha256") == source_identity, "installed product source is stale")
    require(state.get("contracts") == contract_digests(), "installed product contracts are stale")
    allocator_backend = state.get("allocator_backend")
    require(
        type(allocator_backend) is str and allocator_backend in MATERIALIZATION_ALLOCATOR_BACKENDS
        and allocator_backend == provenance.get("allocator_backend")
        and state.get("allocator_lifecycle_test_audit") is MATERIALIZATION_ALLOCATOR_LIFECYCLE_TEST_AUDIT
        and state.get("allocator_promoted") is MATERIALIZATION_ALLOCATOR_PROMOTED,
        "materialization allocator provenance drifted",
    )
    if "mallocng" in (allocator_backend, manifest.get("allocator_backend")):
        require(allocator_backend == manifest.get("allocator_backend"), "mallocng manifest and state disagree")
        files = manifest.get("files")
        require(isinstance(files, dict), "mallocng manifest files are malformed")
        try:
            mallocng.validate_dynamic_product_identity(ROOT, manifest, files, state, provenance, ARCH["arch"])
        except ValueError as error:
            raise QualificationError(f"installed mallocng product validation failed: {error}") from error
    require(state.get("runtime_v1_published") is False and state.get("public_support") is False
            and state.get("campaign_complete") is False,
            "builder cannot publish runtime or public support")
    require(state["modes"] == ["dynamic-pie", "dynamic-non-pie", "dynamic-shared-object"]
            and state["runtime_profile"] == MATERIALIZATION_PROFILE
            and state["qualification"] == MATERIALIZATION_QUALIFICATION, "materialization profile drifted")
    return digest(product / "share/crabc/manifest.json")


def capture_oracle(work: Path) -> dict:
    destination = work / "qualification-oracle"
    destination.mkdir()
    for name, path in ORACLE_FILES.items():
        digest(path)
        with (destination / name).open("xb") as output:
            output.write(path.read_bytes())
    files = {name: digest(destination / name) for name in ORACLE_FILES}
    return {"version": "musl-1.2.6", "runtime_sha256": files["runtime"],
            "compiler_wrapper_sha256": files["compiler_wrapper"],
            "pins_sha256": digest(ROOT / "compat/upstreams.toml"), "files": files}


def validate_oracle(work: Path, oracle: dict) -> dict[str, str]:
    """Validate retained observed binaries and pinned source/specs provenance.

    The runtime hash identifies observed executable bytes, not a claimed
    reproducible-build hash of upstream musl. Source provenance is supplied by
    the pinned image build and the executed source/specs/version/mapping probe.
    """
    require(set(oracle) == {"version", "runtime_sha256", "compiler_wrapper_sha256", "pins_sha256", "files"}, "oracle identity missing")
    require(oracle["version"] == "musl-1.2.6" and oracle["pins_sha256"] == digest(ROOT / "compat/upstreams.toml"), "oracle pin identity drifted")
    files = oracle["files"]
    require(isinstance(files, dict) and set(files) == set(ORACLE_FILES), "oracle observed file roster drifted")
    directory = work / "qualification-oracle"
    require({path.name for path in directory.iterdir()} == set(files), "oracle retained file roster drifted")
    for name, expected in files.items():
        require(digest(directory / name) == expected, "oracle retained file identity differs")
    require(oracle["runtime_sha256"] == files["runtime"]
            and oracle["compiler_wrapper_sha256"] == files["compiler_wrapper"], "oracle identity differs from retained bytes")
    require(files["compiler_wrapper"] == digest(ROOT / f"docker/{ARCH['arch']}-musl-oracle-gcc"), "oracle compiler wrapper differs from pinned source")
    pins = tomllib.loads((ROOT / "compat/upstreams.toml").read_text())["musl_native"]
    expected_manifest = ("format=crabc-pinned-musl-oracle-v1\n"
                         f"version={pins['version']}\nsource_sha256={pins['sha256']}\n"
                         f"fallback_revision={pins['fallback_revision']}\narchitecture={ARCH['arch']}\n")
    require((directory / "source_manifest").read_text() == expected_manifest, "oracle source verification manifest drifted")
    require((directory / "specs_manifest").read_text() == f"{files['specs']}  /opt/musl-1.2.6/lib/musl-gcc.specs\n", "oracle specs verification manifest drifted")
    return {relative(directory / name): value for name, value in files.items()}


def require_live_oracle(work: Path, oracle: dict) -> None:
    validate_oracle(work, oracle)
    require({name: digest(path) for name, path in ORACLE_FILES.items()} == oracle["files"],
            "live oracle files differ from the validated preparation")


def prepare(work: Path) -> None:
    """Run the pinned oracle and nearest source/driver judges with kept logs."""
    work = evidence_path(work)
    # This is the evidence parent, not a runtime fixture root. Make even a
    # failed preparation log reachable from the host without recursive changes.
    os.chmod(work, stat.S_IMODE(work.stat().st_mode) | 0o555, follow_symlinks=False)
    source = source_seal.product_source_digest(ROOT)
    oracle = capture_oracle(work)
    require_live_oracle(work, oracle)
    commands = [
        ["python3", "-B", "-m", "unittest", "discover", "-s", str(ROOT / "compat/x86_64"), "-p", "test_owned_dynamic_driver.py"],
        ["python3", "-B", "-m", "unittest", "discover", "-s", str(ROOT / "crt/tests"), "-p", "test_x86_64_dynamic_modes.py"],
        ["rustc", "--edition=2021", "--test", "--cfg", "crabc_general_initial_graph",
         "--cfg", "crabc_general_initial_tls_materialization_v1", "--cfg", "crabc_general_loader_libc_tls_runtime_v1",
         "--cfg", "crabc_general_initial_lifecycle", "--cfg", "crabc_dynamic_main_thread_runtime_v1",
         "--cfg", 'feature="x86_64-owned-dynamic-runtime"',
         str(ROOT / "ldso/src/lib.rs"), "-o", str(work / "loader-tests")],
        [str(work / "loader-tests")],
        ["bash", str(ROOT / "compat/x86_64/run_musl_oracle.sh")],
    ]
    checks = ["installed-driver", "owned-crt", "owned-loader-source", "pinned-musl-oracle"]
    if ARCH["arch"] == "aarch64":
        import owned_posix_product_evidence as products
        tools = Path(products.source_native_compiler_tool_records()["rustc"]["sysroot"]) / "lib/rustlib" / ARCH["target_triple"] / "bin"
        native_product = work / "installed"
        combined = read(native_product / "share/crabc/manifest.json").get("format") == "crabc-aarch64-owned-sysroot-v1"
        if combined:
            native_product = work / "native-dynamic"
        commands[0] = ["env", f"CRABC_AARCH64_DYNAMIC_SYSROOT={native_product}",
                       "python3", "-B", "-m", "unittest", "discover", "-s",
                       str(ROOT / "compat/x86_64/tests"), "-p", "test_aarch64_dynamic_non_pie.py"]
        commands.insert(1, ["env", f"PYTHONPATH={ROOT / 'compat/x86_64'}",
                            "python3", "-B", "-m", "unittest", "-v", "test_owned_dynamic_shared"])
        commands.insert(3, ["env", f"PATH={tools}:{os.environ.get('PATH', '')}",
                            "python3", "-B", "-m", "unittest", "-v", "crt.tests.test_build"])
        checks = ["installed-driver-aarch64", "installed-driver-shared", "owned-crt", "owned-crt-aarch64", "owned-loader-source", "pinned-musl-oracle"]
        if combined:
            commands.insert(0, ["python3", "-B", str(ROOT / "scripts/build_x86_64_owned_dynamic_sysroot.py"),
                                "--architecture", "aarch64", "--output", str(native_product)])
    log = work / "qualification-prepare.log"
    with log.open("xb") as output:
        os.fchmod(output.fileno(), stat.S_IMODE(os.fstat(output.fileno()).st_mode) | 0o444)
        for command in commands:
            completed = subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.STDOUT)
            require(completed.returncode == 0, f"qualification preparation failed: {command[0]}; {log}")
    print(log.read_text(errors="replace"), end="", flush=True)
    require(source == source_seal.product_source_digest(ROOT), "source changed during qualification preparation")
    require_live_oracle(work, oracle)
    write_new(work / "qualification-prepare.json", {
        "schema": SCHEMA, "source_sha256": source, "log": relative(log), "log_sha256": digest(log),
        "oracle": oracle,
        "checks": checks,
        "exit_status": 0,
    })


def preparation_evidence(work: Path, source: str) -> dict[str, str]:
    path = work / "qualification-prepare.json"
    record = read(path)
    require(set(record) == {"schema", "source_sha256", "log", "log_sha256", "oracle", "checks", "exit_status"}, "preparation fields drifted")
    require(record["schema"] == SCHEMA and record["source_sha256"] == source and record["exit_status"] == 0,
            "missing or stale preparation evidence")
    checks = ["installed-driver", "owned-crt", "owned-loader-source", "pinned-musl-oracle"]
    if ARCH["arch"] == "aarch64":
        checks = ["installed-driver-aarch64", "installed-driver-shared", "owned-crt", "owned-crt-aarch64", "owned-loader-source", "pinned-musl-oracle"]
    require(record["checks"] == checks, "preparation checks incomplete")
    oracle_files = validate_oracle(work, record["oracle"])
    log = evidence_path(ROOT / record["log"])
    require(log == work / "qualification-prepare.log" and digest(log) == record["log_sha256"], "preparation log is stale")
    return {relative(path): digest(path), relative(log): digest(log), **oracle_files}


def leaf_evidence_directories(log: Path, source_mount: str, *, failed: bool = False) -> set[Path]:
    """Find only the exact retained roots declared by a completed leaf.

    Paths in logs use the producer's container mount; record them relative to
    the checkout so host-side validation does not depend on /workspace.
    Symlinks and special fixture nodes are described without following them.
    A receipt.json printed after its physical directory is part of that root,
    rather than a second root. Its bytes are sealed by the directory snapshot.
    A failed leaf may also print a diagnostic such as "<label> evidence:
    <reason>". Its failure is the result, so for it only lines naming an
    existing root are retained and every other line is left to its log.
    """
    require(isinstance(source_mount, str) and Path(source_mount).is_absolute(), "invalid evidence source mount")
    prefix = source_mount.rstrip("/") + "/"
    directories = set()
    for name in re.findall(r"evidence: ([^\n]+)", log.read_text(errors="replace")):
        try:
            require(name.startswith(prefix), "leaf evidence escapes its source mount")
            path = evidence_path(ROOT / name[len(prefix):])
            if path.name == "receipt.json" and path.parent in directories:
                require(path.is_file() and not path.is_symlink(), "leaf evidence receipt missing")
                continue
            require(path.is_dir() and not path.is_symlink(), "leaf evidence directory missing")
        except QualificationError:
            if failed:
                continue
            raise
        directories.add(path)
    return directories


def make_retained_evidence_readable(root: Path) -> None:
    """After execution, add directory read/traverse and regular-file read bits.

    This mutates only the exact admitted evidence tree. Symlinks are described
    but never followed and special nodes stay unchanged. Regular-file execute
    and write bits and directory write bits stay intact. Runtime permissions have already
    been tested before this retention policy runs. A node that already has its
    bits is left untouched, so its change time still dates its last write.
    """
    root = evidence_path(root)
    require(root.is_dir() and not root.is_symlink(), "retained evidence root must be a physical directory")
    pending = [root]
    while pending:
        path = pending.pop()
        require(path.is_relative_to(root), "retained evidence escapes its exact root")
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            if stat.S_IMODE(mode) & 0o555 != 0o555:
                os.chmod(path, stat.S_IMODE(mode) | 0o555, follow_symlinks=False)
            pending.extend(path.iterdir())
        elif stat.S_ISREG(mode) and stat.S_IMODE(mode) & 0o444 != 0o444:
            os.chmod(path, stat.S_IMODE(mode) | 0o444, follow_symlinks=False)


def artifact_snapshot(log: Path, source_mount: str, *, contents: bool = True,
                      digests: retained_file_digest.FileDigests | None = None) -> dict:
    """Seal post-execution evidence, including derived ELF and link receipts.

    Without contents the snapshot keeps every entry's type, mode and link
    target but omits file digests.
    """
    directories = leaf_evidence_directories(log, source_mount)
    require(directories, "leaf did not identify retained artifact evidence")
    result = {}
    hardlinks = digests if digests is not None else retained_file_digest.FileDigests(hardlinks_only=True)
    for directory in sorted(directories):
        entries = {}
        pending = [(os.fspath(directory), "")]
        while pending:
            current, parent = pending.pop()
            with os.scandir(current) as children:
                for child in children:
                    name = child.name if not parent else f"{parent}/{child.name}"
                    metadata = child.stat(follow_symlinks=False)
                    mode = metadata.st_mode
                    entry = {"mode": stat.S_IMODE(mode), "type": stat.S_IFMT(mode)}
                    if stat.S_ISREG(mode) and contents:
                        entry["sha256"] = digest(child.path, hardlinks, metadata)
                    elif stat.S_ISLNK(mode):
                        entry["target"] = os.readlink(child.path)
                    entries[name] = entry
                    if stat.S_ISDIR(mode):
                        pending.append((child.path, name))
        # Path ordering compares components, not the slash-joined names.
        result[relative(directory)] = {
            name: entries[name] for name in sorted(entries, key=lambda name: tuple(name.split("/")))
        }
    return result


def execution_root_digests(case: str, artifacts: dict) -> dict[str, dict[str, str]]:
    """Name each top-level execution-root copy and the digest of its sealed tree.

    Namespace and native corpus cases keep every root for their own readers.
    """
    if case in DNS_CASES or case in LOADER_CORPUS_CASES:
        return {}
    result: dict[str, dict[str, str]] = {}
    for directory, entries in artifacts.items():
        for name, entry in entries.items():
            if "/" in name or not name.endswith("-root") or entry["type"] != stat.S_IFDIR:
                continue
            tree = {path: value for path, value in entries.items() if path == name or path.startswith(name + "/")}
            result.setdefault(directory, {})[name] = hashlib.sha256(
                json.dumps(tree, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return result


def prune_execution_roots(artifacts: dict, pruned: dict[str, dict[str, str]]) -> dict:
    """Delete validated execution-root copies; return the evidence that remains."""
    for directory, roots in pruned.items():
        for name in roots:
            try:
                shutil.rmtree(evidence_path(ROOT / directory / name))
            except OSError as error:
                raise QualificationError(f"cannot prune validated execution root {directory}/{name}: {error}") from error
    return {directory: {name: entry for name, entry in entries.items()
                        if name.split("/", 1)[0] not in pruned.get(directory, {})}
            for directory, entries in artifacts.items()}


def validate_pruned_roots(record: dict, case: str) -> None:
    if "pruned" not in record:
        return
    pruned = record["pruned"]
    require(isinstance(pruned, dict) and pruned and case not in DNS_CASES and case not in LOADER_CORPUS_CASES
            and set(pruned) <= set(record["artifacts"]), "pruned execution root record is malformed")
    for directory, roots in pruned.items():
        require(isinstance(roots, dict) and roots, "pruned execution root record is malformed")
        for name, tree in roots.items():
            require(isinstance(name, str) and name.endswith("-root") and "/" not in name
                    and isinstance(tree, str) and re.fullmatch(r"[0-9a-f]{64}", tree) is not None,
                    "pruned execution root record is malformed")
            require(not any(entry.split("/", 1)[0] == name for entry in record["artifacts"][directory]),
                    "pruned execution root is also recorded as retained evidence")
            path = ROOT / directory / name
            require(not path.exists() and not path.is_symlink(), f"pruned execution root is present: {directory}/{name}")


def retained_case_scratch(work: Path) -> Path | None:
    """Select the cohort's physical scratch only when its runner reserved it."""

    marker = work / "qualification-scratch/retained-case-evidence"
    if not marker.exists() and not marker.is_symlink():
        return None
    require(marker.is_file() and not marker.is_symlink() and marker.read_bytes() == b"retained\n",
            "retained case evidence marker differs")
    scratch = evidence_path(work / "qualification-scratch/tmp")
    require(scratch.is_dir() and not scratch.is_symlink(), "retained case scratch is missing")
    return scratch


def case_command(work: Path, product: str, case: str, source_mount: str | None = None) -> list[str]:
    mount = Path(source_mount) if source_mount is not None else ROOT
    script, _ = ALL_CASES[case]
    product_argument = str(mount / work.relative_to(ROOT) / product)
    if case in LOADER_CORPUS_CASES:
        scratch = retained_case_scratch(work)
        if scratch is not None:
            scratch_argument = str(mount / scratch.relative_to(ROOT))
            if case == "loader-synthetic":
                return ["unshare", "--net", "--", "python3", "-B", str(mount / "compat/ldso/run_x86.py"),
                        "--dynamic-sysroot", product_argument, "--evidence-parent", scratch_argument]
            return ["unshare", "--net", "--", "python3", "-B", str(mount / "compat/corpus/run_x86.py"),
                    "--dynamic-sysroot", product_argument, "--work", scratch_argument]
    leaf = ["bash", str(mount / "compat/x86_64" / script),
            *(["--dynamic-sysroot"] if case == "package-corpus" else []), product_argument]
    if case in LOADER_CORPUS_CASES:
        return ["unshare", "--net", "--", *leaf]
    if case not in DNS_CASES:
        return leaf
    return ["unshare", "--user", "--map-root-user", "--net", "python3", "-B",
            str(mount / "compat/x86_64" / DNS_CASES[case][0]), *leaf[1:]]


def dns_namespace_environment(work: Path, product: str, case: str, environment: dict[str, str]) -> Path:
    # Namespace root cannot override permissions on an outer-user-namespace
    # host-owned TMPDIR. Create only this case's scratch before unshare, owned
    # by the invoking container uid; preserve the shared directory and modes.
    temporary = evidence_path(work / "qualification-scratch" / product / case)
    temporary.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    temporary.mkdir(mode=0o700)
    environment["TMPDIR"] = str(temporary)
    environment[DNS_CASES[case][1]] = os.readlink("/proc/self/ns/net")
    return temporary


def validate_dns_isolation(log: Path, source_mount: str, temporary: Path) -> None:
    directories = leaf_evidence_directories(log, source_mount)
    require(len(directories) == 1 and next(iter(directories)).parent == temporary,
            "DNS evidence escaped its exact namespace temporary directory")
    proofs = [read(directory / "network-isolation.json") for directory in directories
              if (directory / "network-isolation.json").is_file()]
    require(len(proofs) == 1, "DNS case requires one retained namespace proof")
    proof = proofs[0]
    require(proof.get("interfaces") == ["lo"] and proof.get("loopback_up") is True
            and proof.get("isolation") == "user-net-namespace"
            and isinstance(proof.get("parent_network_namespace"), str)
            and isinstance(proof.get("network_namespace"), str)
            and proof["network_namespace"] != proof["parent_network_namespace"],
            "DNS namespace proof does not establish isolated live loopback")


def validate_loader_corpus_case(work: Path, product: str, case: str, log: Path,
                               source_mount: str, manifest: str, *,
                               digests: retained_file_digest.FileDigests | None = None) -> None:
    """Require full native corpus evidence for the exact supplied product.

    A successful subprocess and a sealed artifact tree do not establish that
    every frozen workload ran. The component reader reconstructs the native
    roster and observations again during collection and retained validation.
    """
    import owned_loader_corpus_evidence as native

    require(case in LOADER_CORPUS_CASES, "unknown native loader or corpus case")
    directories = leaf_evidence_directories(log, source_mount)
    require(len(directories) == 1, "native loader or corpus case requires one evidence root")
    supplied = evidence_path(work / product)
    require(digest(supplied / "share/crabc/manifest.json") == manifest,
            "native loader or corpus product differs from the selected manifest")
    report = next(iter(directories)) / "report.json"
    digest(report)
    oracle = read(work / "qualification-prepare.json").get("oracle")
    oracle_keys = ("runtime_sha256", "compiler_wrapper_sha256")
    require(isinstance(oracle, dict) and all(isinstance(oracle.get(key), str)
            and re.fullmatch(r"[0-9a-f]{64}", oracle[key]) for key in oracle_keys),
            "native loader or corpus case lacks the independent prepared oracle")
    expected_oracle = {key: oracle[key] for key in oracle_keys}
    validate = native.validate_loader_report if case == "loader-synthetic" else native.validate_corpus_report
    try:
        validate(report, supplied, root=ROOT, expected_oracle=expected_oracle, digests=digests)
    except native.LoaderCorpusEvidenceError as error:
        raise QualificationError(f"{case} evidence rejected: {error}") from error


def current_products(work: Path) -> tuple[str, dict[str, str]]:
    work = evidence_path(work)
    source = source_seal.product_source_digest(ROOT)
    manifests = {}
    for product in PRODUCTS:
        product_path = evidence_path(work / product)
        manifests[product] = _product_identity(product_path, source)
    require(len(set(manifests.values())) == 1, "three product manifests differ")
    validate_product_archives(work)
    require(source == source_seal.product_source_digest(ROOT), "source changed during product validation")
    return source, manifests


def validated_resume_state(work: Path, *, contents: bool = True) -> tuple[str, dict[str, str], tuple[tuple[str, str], ...]]:
    work = evidence_path(work)
    source, manifests = current_products(work)
    preparation_evidence(work, source)

    missing = []
    for product in PRODUCTS:
        directory = work / "qualification-cases" / product
        for path in (directory.parent, directory):
            if path.exists() or path.is_symlink():
                require(path.is_dir() and not path.is_symlink() and path.resolve() == path,
                        f"invalid product case directory: {product}")
        names = {path.name for path in directory.iterdir()} if directory.is_dir() else set()
        cases = product_cases(work / product)
        expected_names = {case + suffix for case in cases for suffix in (".json", ".log")}
        require(names <= expected_names, f"unknown product case checkpoint: {product}")
        for case in cases:
            record_path = directory / (case + ".json")
            log_path = directory / (case + ".log")
            require(not record_path.is_symlink() and not log_path.is_symlink(),
                    f"invalid case checkpoint: {product}/{case}")
            record_exists, log_exists = record_path.exists(), log_path.exists()
            require(record_exists == log_exists, f"incomplete case checkpoint: {product}/{case}")
            if not record_exists:
                missing.append((product, case))
                continue
            try:
                validate_case(read(record_path), product, case, source, manifests[product], contents=contents)
            except QualificationError as error:
                raise QualificationError(f"invalid case checkpoint {product}/{case}: {error}") from error
    receipt_path = work / "qualification.json"
    if receipt_path.exists() or receipt_path.is_symlink():
        require(receipt_path.is_file() and not receipt_path.is_symlink(),
                "invalid dynamic product qualification receipt")
        require(not missing, "qualification receipt exists with missing cases")
        validate_receipt(receipt_path)
    require(source == source_seal.product_source_digest(ROOT), "source changed during resume validation")
    return source, manifests, tuple(missing)


def validate_product_archives(work: Path) -> None:
    for archive, product in (("runtime.tar", "installed"), ("second-runtime.tar", "second")):
        archive_path = evidence_path(work / archive)
        require(archive_path.is_file() and not archive_path.is_symlink(),
                f"missing or unsafe product archive: {archive_path}")
        validate_archive(archive_path, work / product)
    require(digest(evidence_path(work / "runtime.tar")) == digest(evidence_path(work / "second-runtime.tar")),
            "independent product archives differ")


def next_missing_case(work: Path) -> tuple[str, str] | None:
    _source, _manifests, missing = validated_resume_state(work)
    return missing[0] if missing else None


def _run_case(work: Path, product: str, case: str, source: str, manifest: str,
              *, resume: bool = False) -> None:
    if ARCH["arch"] == "aarch64" and case == "package-corpus":
        path = ROOT / "compat/corpus/run_x86.py"
        spec = importlib.util.spec_from_file_location("dynamic_package_corpus_input", path)
        require(spec is not None and spec.loader is not None, f"cannot load package corpus reader: {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
            corpus = module.load_manifest()
            module.input_identity(corpus, ROOT / ".work/aarch64/owned-package-corpus-input/apks", module.DEFAULT_INDEX)
        except Exception as error:
            raise QualificationError(f"package corpus input does not match its manifest: {error}") from error
        finally:
            sys.modules.pop(spec.name, None)
    oracle = read(work / "qualification-prepare.json")["oracle"]
    require_live_oracle(work, oracle)
    if resume:
        require(source == source_seal.product_source_digest(ROOT) and _product_identity(work / product, source) == manifest,
                "source or installed product changed before coverage case")

    script, mode = ALL_CASES[case]
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith(("CRABC_GENERAL_DYNAMIC_", "LD_"))
                   and key != "CRABC_ALLOCATOR_STARTUP_CASE"}
    if mode:
        environment["CRABC_GENERAL_DYNAMIC_ENTRY_MODE"] = mode
    destination = work / "qualification-cases" / product
    destination.mkdir(parents=True, exist_ok=True)
    log = destination / (case + ".log")
    command = case_command(work, product, case)
    with log.open("xb") as output:
        if case in DNS_CASES:
            temporary = dns_namespace_environment(work, product, case, environment)
        completed = subprocess.run(command, cwd=ROOT, env=environment, stdout=output, stderr=subprocess.STDOUT)
    print(log.read_text(errors="replace"), end="", flush=True)
    if case in DNS_CASES:
        make_retained_evidence_readable(temporary)
    else:
        for directory in leaf_evidence_directories(log, str(ROOT), failed=completed.returncode != 0):
            make_retained_evidence_readable(directory)
    require(completed.returncode == 0, f"coverage case failed: {product}/{case}; {log}")
    require_live_oracle(work, oracle)
    source_after = source_seal.product_source_digest(ROOT)
    require(source_after == source and _product_identity(work / product, source_after) == manifest,
            "source or installed product changed during coverage case")
    digests = retained_file_digest.FileDigests(hardlinks_only=False)
    if case in LOADER_CORPUS_CASES:
        validate_loader_corpus_case(work, product, case, log, str(ROOT), manifest, digests=digests)
    isolation = {}
    if case in DNS_CASES:
        validate_dns_isolation(log, str(ROOT), temporary)
        isolation["isolation_command"] = command
        isolation["isolation_temporary"] = str(temporary)
    elif case in LOADER_CORPUS_CASES:
        isolation["isolation_command"] = command
    artifacts = artifact_snapshot(log, str(ROOT), digests=digests)
    pruned = execution_root_digests(case, artifacts)
    if pruned:
        artifacts = prune_execution_roots(artifacts, pruned)
    write_new(destination / (case + ".json"), {
        **isolation, **({"pruned": pruned} if pruned else {}),
        "schema": SCHEMA, "product": product, "case": case, "script": script,
        "entry_mode": mode, "source_sha256": source, "manifest_sha256": manifest,
        "log": relative(log), "log_sha256": digest(log), "exit_status": 0,
        "source_mount": str(ROOT), "artifacts": artifacts,
    })


def run_case(work: Path, product: str, case: str) -> None:
    require(product in PRODUCTS and case in ALL_CASES, "unknown product or coverage case")
    work = evidence_path(work)
    require(case in product_cases(work / product), "case does not match product allocator backend")
    destination = work / "qualification-cases" / product
    record_path, log_path = destination / (case + ".json"), destination / (case + ".log")
    for path in (destination.parent, destination):
        if path.exists() or path.is_symlink():
            require(path.is_dir() and not path.is_symlink() and path.resolve() == path,
                    f"invalid product case directory: {product}")
    require(not record_path.is_symlink() and not log_path.is_symlink(),
            f"invalid case checkpoint: {product}/{case}")
    record_exists, log_exists = record_path.exists(), log_path.exists()
    require(record_exists == log_exists, f"incomplete case checkpoint: {product}/{case}")
    require(not record_exists, f"case is already complete: {product}/{case}")
    source = source_seal.product_source_digest(ROOT)
    manifest = _product_identity(evidence_path(work / product), source)
    _run_case(work, product, case, source, manifest)


def run_resumed_case(work: Path, product: str, case: str) -> None:
    require(product in PRODUCTS and case in ALL_CASES, "unknown product or coverage case")
    work = evidence_path(work)
    require(case in product_cases(work / product), "case does not match product allocator backend")
    source, manifests, missing = validated_resume_state(work)
    require((product, case) in missing, f"case is already complete: {product}/{case}")
    _run_case(work, product, case, source, manifests[product], resume=True)


def run_next_case(work: Path) -> tuple[str, str]:
    work = evidence_path(work)
    source, manifests, missing = validated_resume_state(work)
    require(bool(missing), "no missing dynamic product cases")
    product, case = missing[0]
    print(f"running next dynamic product case: {product}/{case}", flush=True)
    _run_case(work, product, case, source, manifests[product], resume=True)
    return product, case


def without_digests(artifacts: dict) -> dict:
    return {directory: {name: {key: value for key, value in entry.items() if key != "sha256"}
                        for name, entry in entries.items()}
            for directory, entries in artifacts.items()}


def validate_case(record: dict, product: str, case: str, source: str, manifest: str,
                  *, contents: bool = True, digests: retained_file_digest.FileDigests | None = None) -> None:
    """Validate one case; without contents, check its record and artifact shape only.

    The leaf snapshot and the native loader/corpus reader walk the same
    retained files; one ``digests`` table hashes each stable file once.
    """
    script, mode = ALL_CASES[case]
    expected = {"schema": SCHEMA, "product": product, "case": case, "script": script,
                "entry_mode": mode, "source_sha256": source, "manifest_sha256": manifest,
                "exit_status": 0}
    if case in DNS_CASES:
        work = (ROOT / record.get("log", "")).parents[2]
        expected["isolation_command"] = case_command(work, product, case, record.get("source_mount"))
        temporary = work / "qualification-scratch" / product / case
        expected["isolation_temporary"] = str(Path(record["source_mount"]) / temporary.relative_to(ROOT))
    elif case in LOADER_CORPUS_CASES:
        work = (ROOT / record.get("log", "")).parents[2]
        expected["isolation_command"] = case_command(work, product, case, record.get("source_mount"))
    require(set(record) - {"pruned"} == set(expected) | {"log", "log_sha256", "source_mount", "artifacts"},
            "coverage record fields drifted")
    require(all(record.get(key) == value for key, value in expected.items()), "stale or mismatched coverage record")
    validate_pruned_roots(record, case)
    log = evidence_path(ROOT / record["log"])
    if not contents:
        require(artifact_snapshot(log, record["source_mount"], contents=False) == without_digests(record["artifacts"]),
                "leaf artifact evidence changed")
        return
    require(digest(log) == record["log_sha256"], "coverage log hash mismatch")
    if digests is None:
        digests = retained_file_digest.FileDigests(hardlinks_only=False)
    require(artifact_snapshot(log, record["source_mount"], digests=digests) == record["artifacts"],
            "leaf artifact evidence changed")
    if case in DNS_CASES:
        validate_dns_isolation(log, record["source_mount"], temporary)
    elif case in LOADER_CORPUS_CASES:
        validate_loader_corpus_case(work, product, case, log, record["source_mount"], manifest, digests=digests)


def base_evidence(work: Path, manifests: dict[str, str]) -> dict[str, str]:
    expected = b"installed dynamic: allocation errno stdio threads\nordinary exit\n"
    require((work / "expected.stdout").read_bytes() == expected, "base expected observation drifted")
    require((work / "oracle.stdout").read_bytes() == expected, "base musl observation differs")
    result = {relative(work / name): digest(work / name) for name in ("expected.stdout", "oracle.stdout")}
    for product in PRODUCTS:
        dso = work / f"lib{product}.so"
        dso_sha256 = digest(dso)
        result[relative(dso)] = dso_sha256
        for name, observation in ((f"{product}-consumer", expected), (f"non-pie-{product}", expected), (f"spawn-{product}", b"")):
            binary, output = work / name, work / (name + ".stdout")
            require(output.read_bytes() == observation, f"base observation differs: {name}")
            receipt_path = work / (name + ".crabc-link.json")
            receipt = read(receipt_path)
            source_mount = read(work / "qualification-cases" / product / "cycle.json")["source_mount"]
            expected_path = source_mount.rstrip("/") + "/" + binary.relative_to(ROOT).as_posix()
            runtime = sorted("usr/lib/" + entry for entry in
                             (("crt1.o" if name.startswith("non-pie-") else "Scrt1.o"),
                              *([] if ARCH["arch"] == "aarch64" and not name.startswith("non-pie-") else ["crabc-dynamic-attach.o"]),
                              "crti.o", "libc.so", "libcrabc-builtins.a", "crtn.o"))
            product_format = "crabc-aarch64-owned-dynamic-sysroot-v1" if ARCH["arch"] == "aarch64" else "crabc-x86-64-owned-dynamic-sysroot-v1"
            search = receipt_contract.validate(
                receipt, format=product_format, label="base dynamic link receipt",
                fail=lambda message: require(False, message),
            )
            receipt_contract.require_runpath(
                search, "/usr/lib", label="base dynamic link receipt",
                fail=lambda message: require(False, message),
            )
            require(receipt.get("format") == product_format
                    and receipt.get("runtime_imports") == [] and receipt.get("output_path") == expected_path
                    and receipt.get("owned_runtime_inputs") == runtime, "base driver path or purity contract drifted")
            require(receipt.get("output_sha256") == digest(binary), "base executable receipt hash mismatch")
            require(receipt.get("manifest_sha256") == manifests[product], "base receipt uses another installed product")
            require(receipt.get("mode") == ("exec" if name.startswith("non-pie-") else "pie"), "base executable mode mismatch")
            require(receipt.get("campaign_complete") is False and receipt.get("binding") == "now", "base driver purity receipt drifted")
            require(receipt.get("link_trace") and receipt.get("owned_runtime_inputs"), "base driver purity evidence missing")
            # Replay the driver's pre-execution ELF inspection on this host:
            # the retained bytes, not the sidecar's claims, must show the
            # canonical interpreter, mode and exact dependency roots.
            inspection_path, map_path = elf_inspection.sidecar_paths(binary)
            facts = elf_inspection.validate_record(
                read(inspection_path), binary, output_format=product_format,
                fail=lambda message: require(False, f"base ELF inspection: {message}"),
                recorded_path=lambda local: source_mount.rstrip("/") + "/" + local.relative_to(ROOT).as_posix(),
                architecture=ARCH["arch"],
            )
            needed = ["libc.so"] if name.startswith("spawn-") else [f"lib{product}.so", "libc.so"]
            require(facts["interpreter"] == f"/lib/ld-crabc-{ARCH['arch']}.so.1" and facts["needed"] == needed
                    and facts["elf_type"] == ("ET_EXEC" if name.startswith("non-pie-") else "ET_DYN"),
                    "base executable inspection does not show its declared product shape")
            # The executable's replayed DT_NEEDED name must identify the
            # retained DSO bytes claimed by its link receipt.
            application_dsos = ({} if name.startswith("spawn-") else
                                {dso.name: dso_sha256})
            require(receipt.get("application_dsos") == application_dsos,
                    "base application DSO identity differs from retained bytes")
            for path in (binary, output, receipt_path, inspection_path, map_path):
                result[relative(path)] = digest(path)
    return result


def validate_archive(path: Path, product: Path) -> None:
    """Bind package bytes to this exact installed payload without extracting."""
    manifest = read(product / "share/crabc/manifest.json")
    expected = {**manifest["files"], "share/crabc/manifest.json": digest(product / "share/crabc/manifest.json")}
    with tarfile.open(path, "r:") as archive:
        members = archive.getmembers()
        require(len(members) == len(expected) + len(manifest["symlinks"]), "package member count differs")
        require({member.name for member in members} == set(expected) | set(manifest["symlinks"]), "package roster differs")
        for member in members:
            if member.name in manifest["symlinks"]:
                require(member.issym() and member.linkname == manifest["symlinks"][member.name], "package alias differs")
            else:
                require(member.isfile() and member.size == (product / member.name).stat().st_size, "package file shape differs")
                stream = archive.extractfile(member)
                require(stream is not None, "missing package payload")
                value = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    value.update(chunk)
                require(value.hexdigest() == expected[member.name], "package payload differs")


def case_roster(work: Path) -> tuple[list[tuple[str, str, Path]], Exception | None]:
    """List every product's cases in validation order.

    A product whose coverage directory is invalid ends the roster; its failure
    is returned so the caller raises it only after every earlier case passed.
    """
    roster = []
    for product in PRODUCTS:
        directory = work / "qualification-cases" / product
        try:
            require(directory.is_dir(), f"missing product coverage: {product}")
            cases = product_cases(work / product)
            require({path.name for path in directory.iterdir()} == {case + suffix for case in cases for suffix in (".json", ".log")}, "missing or extra coverage cases")
        except Exception as error:
            return roster, error
        roster.extend((product, case, directory / (case + ".json")) for case in cases)
    return roster, None


def validate_roster_case(product: str, case: str, path: Path, source: str, manifest: str) -> tuple[str, str]:
    validate_case(read(path), product, case, source, manifest)
    return relative(path), digest(path)


def _validate_roster_case_in_worker(product: str, case: str, path: Path, source: str,
                                    manifest: str) -> tuple[str, str] | None:
    try:
        return validate_roster_case(product, case, path, source, manifest)
    except Exception:
        return None


def case_validation_workers() -> int:
    """Fork workers only from a single-threaded process."""
    if threading.active_count() != 1:
        return 1
    return min(len(os.sched_getaffinity(0)), CASE_VALIDATION_WORKER_LIMIT)


def _start_case_worker(parent: int) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    # Linux PR_SET_PDEATHSIG (1): the kernel kills this worker when the parent that forked it exits.
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "cannot bind the case validation worker to its parent")
    if os.getppid() != parent:
        os._exit(1)


def validated_cases(roster: list[tuple[str, str, Path]], source: str, manifests: dict[str, str]) -> dict[str, str]:
    """Validate the roster's cases, in forked workers when more than one CPU is available.

    Records keep roster order. The first case in roster order that fails is
    validated again in this process, so its own exception propagates. A worker
    that exits abnormally fails validation; no worker outlives this call.
    """
    records = {}
    workers = min(case_validation_workers(), len(roster))
    if workers <= 1:
        for product, case, path in roster:
            name, value = validate_roster_case(product, case, path, source, manifests[product])
            records[name] = value
        return records
    context = multiprocessing.get_context("fork")
    others = set(multiprocessing.active_children())

    def kill_workers() -> None:
        for process in multiprocessing.active_children():
            if process not in others:
                process.kill()

    executor = ProcessPoolExecutor(workers, mp_context=context, initializer=_start_case_worker,
                                   initargs=(os.getpid(),))
    try:
        futures = [executor.submit(_validate_roster_case_in_worker, product, case, path, source, manifests[product])
                   for product, case, path in roster]
        for (product, case, path), future in zip(roster, futures):
            try:
                outcome = future.result()
            except BrokenProcessPool as error:
                raise QualificationError(f"case validation worker exited before {product}/{case} was validated") from error
            if outcome is None:
                kill_workers()
                validate_roster_case(product, case, path, source, manifests[product])
                raise QualificationError(f"case validation failed in a worker but passed again: {product}/{case}")
            records[outcome[0]] = outcome[1]
    except BaseException:
        kill_workers()
        raise
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    return records


def collect(work: Path) -> dict:
    work = evidence_path(work)
    source = source_seal.product_source_digest(ROOT)
    manifests = {product: _product_identity(work / product, source) for product in PRODUCTS}
    require(len(set(manifests.values())) == 1, "three product manifests differ")
    roster, roster_failure = case_roster(work)
    records = validated_cases(roster, source, manifests)
    if roster_failure is not None:
        raise roster_failure
    archives = {relative(work / name): digest(work / name) for name in ("runtime.tar", "second-runtime.tar")}
    require(len(set(archives.values())) == 1, "independent product archives differ")
    validate_archive(work / "runtime.tar", work / "installed")
    validate_archive(work / "second-runtime.tar", work / "second")
    require(source == source_seal.product_source_digest(ROOT), "source changed during qualification validation")
    return {"schema": SCHEMA, "status": "qualified-pending-review", "work": relative(work),
            "source_sha256": source, "contracts": contract_digests(), "products": manifests,
            "preparation": preparation_evidence(work, source), "cases": records, "base_evidence": base_evidence(work, manifests), "archives": archives,
            "runtime_v1_published": False, "family_completion": False,
            "promotion_ready": False, "public_support": False}


_receipt_cache: ContextVar[dict | None] = ContextVar("dynamic_receipt_cache", default=None)


@contextmanager
def reuse_validated_receipts():
    """Reuse only between full start validation and full end revalidation."""
    cache = {}
    token = _receipt_cache.set(cache)
    try:
        yield
        for (path, receipt_digest), receipt in cache.items():
            require(_revalidate_receipt(path) == receipt and digest(path) == receipt_digest,
                    "qualification receipt is stale or incomplete")
    finally:
        _receipt_cache.reset(token)


def validate_receipt(path: Path) -> dict:
    cache = _receipt_cache.get()
    if cache is None:
        return _revalidate_receipt(path)
    path = evidence_path(path)
    key = (path.resolve(strict=True), digest(path))
    if key not in cache:
        cache[key] = copy.deepcopy(_revalidate_receipt(path))
    return copy.deepcopy(cache[key])


def validate_in_reuse_scope(path: Path) -> dict[str, object] | None:
    """Validate through the owning reader only while end revalidation is active."""
    if _receipt_cache.get() is None:
        return None
    return validate_receipt(path)


def _revalidate_receipt(path: Path) -> dict:
    receipt = read(evidence_path(path))
    require(receipt == collect(ROOT / receipt.get("work", "")), "qualification receipt is stale or incomplete")
    return receipt


def finish(work: Path) -> dict:
    work = evidence_path(work)
    receipt_path = work / "qualification.json"
    require(not receipt_path.exists() and not receipt_path.is_symlink(),
            "qualification receipt already exists")
    # Widening permissions could mask a narrowed mode, so shapes are checked
    # first; collect then validates every case's contents after the change.
    _source, _manifests, missing = validated_resume_state(work, contents=False)
    require(not missing, "dynamic product qualification is missing cases")
    make_retained_evidence_readable(work)
    receipt = collect(work)
    write_new(receipt_path, receipt)
    print(f"dynamic product qualification ready for review: {receipt_path}")
    return receipt


def publish_receipt(path: Path) -> None:
    """Atomically replace the reviewed pointer; never rewrite any receipt.

    Requalification after a source change creates a fresh receipt and may
    replace this mutable selection. Validate both before staging and just
    before replacement, so a concurrent source edit cannot publish stale proof.
    """
    source_seal.require_clean(ROOT)
    revision = source_seal.revision(ROOT)
    receipt = validate_receipt(path)
    receipt_hash = digest(path)
    destination = evidence_path(PUBLICATION)
    destination.parent.mkdir(parents=True, exist_ok=True)
    pointer = {"schema": SCHEMA, "receipt": relative(path),
               "receipt_sha256": receipt_hash, "source_revision": revision}
    staged = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".publication-", suffix=".json",
                                         dir=destination.parent, delete=False) as output:
            staged = Path(output.name)
            # Reports produced in the native container remain host-readable.
            os.fchmod(output.fileno(), 0o644)
            json.dump(pointer, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        source_seal.require_clean(ROOT)
        require(source_seal.product_source_digest(ROOT) == receipt["source_sha256"] and digest(path) == receipt_hash,
                "source or receipt changed during publication")
        os.replace(staged, destination)
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


def load_publication() -> dict | None:
    """Return current proof only; a stale selection is recoverably unqualified.

    The pointer and old immutable evidence stay available for inspection. An
    explicit validate operation still diagnoses stale/missing receipt inputs;
    neither status reporting nor fresh qualification consumes them as proof.
    Malformed pointer schemas remain errors rather than silently accepted state.
    """
    if not PUBLICATION.exists():
        return None
    published = read(PUBLICATION)
    require(set(published) == {"schema", "receipt", "receipt_sha256", "source_revision"}, "publication fields drifted")
    require(published["schema"] == SCHEMA, "publication schema drifted")
    try:
        source_seal.require_clean(ROOT)
        receipt = evidence_path(ROOT / published["receipt"])
        require(digest(receipt) == published["receipt_sha256"], "published receipt hash mismatch")
        return validate_receipt(receipt)
    except (QualificationError, source_seal.SourceSealError, OSError, ValueError, tarfile.TarError):
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation",
        choices=("prepare", "run", "run-resumed", "next", "run-next", "finish", "validate", "publish"),
    )
    parser.add_argument("--work", type=Path)
    parser.add_argument("--product", choices=PRODUCTS)
    parser.add_argument("--case", choices=ALL_CASES)
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    try:
        if args.operation == "prepare":
            require(args.work is not None, "prepare requires --work")
            prepare(args.work)
        elif args.operation == "run":
            require(args.work is not None, "run requires --work")
            run_case(args.work, args.product, args.case)
        elif args.operation == "run-resumed":
            require(args.work is not None, "run-resumed requires --work")
            run_resumed_case(args.work, args.product, args.case)
        elif args.operation == "next":
            require(args.work is not None, "next requires --work")
            case = next_missing_case(args.work)
            print("no missing dynamic product cases" if case is None else f"{case[0]} {case[1]}")
        elif args.operation == "run-next":
            require(args.work is not None, "run-next requires --work")
            run_next_case(args.work)
        elif args.operation == "finish":
            require(args.work is not None, "finish requires --work")
            finish(args.work)
        else:
            require(args.receipt is not None, "operation requires --receipt")
            if args.operation == "publish":
                publish_receipt(args.receipt)
            else:
                validate_receipt(args.receipt)
            print("dynamic product receipt validated; family and platform gates remain independent")
    except (QualificationError, source_seal.SourceSealError, OSError, ValueError, subprocess.SubprocessError,
            tarfile.TarError) as error:
        print(f"dynamic qualification: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
