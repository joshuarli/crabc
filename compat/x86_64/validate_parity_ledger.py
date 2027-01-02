#!/usr/bin/env python3
"""Validate the closed, non-symbol x86-64 runtime-parity ledger.

This is repository test infrastructure, not a runtime dependency.  It records
which AArch64 capability and gate families need independent native x86 proof;
it never treats a source-only foundation slice as public target support.
"""

from __future__ import annotations

import argparse
from contextvars import ContextVar
import copy
import hashlib
import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any, Mapping


LOCAL_MODULE_DIR = Path(__file__).resolve().parent
if str(LOCAL_MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(LOCAL_MODULE_DIR))

from feature_archive_roster import (  # noqa: E402
    FeatureArchiveRosterError,
    load_cargo_x86_features,
    parse_feature_archive_roster,
    validate_ledger_bindings,
)
from public_surface import Exclusions, PublicSurfaceError, load_exclusions  # noqa: E402
from selected_header_install_projection import (  # noqa: E402
    ProjectionError,
    load_contract as load_selected_header_install_projection_contract,
)
import run_qualification_manifest as qualification_manifest_runner  # noqa: E402
import standalone_checks  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
PUBLIC_SURFACE_PATH = ROOT / "compat" / "x86_64" / "public-surface.toml"
LEDGER_PATH = ROOT / "compat" / "x86_64" / "parity.toml"
STATIC_C_ABI_EXPORTS_PATH = ROOT / "compat" / "x86_64" / "static_c_abi_exports.txt"
X86_64_DISPATCHER_PATH = ROOT / "scripts" / "dev-x86_64.sh"
STATIC_PRODUCT_CONTRACT_PATH = ROOT / "compat" / "x86_64" / "static-product.toml"
PROTOCOL_DATABASE_PROVIDER_PATH = (
    ROOT / "compat" / "x86_64" / "protocol-database-provider.toml"
)
HEADER_LAYOUT_MANIFEST_PATH = ROOT / "compat" / "x86_64" / "headers-layouts.toml"
HEADER_ABI_CASES_PATH = ROOT / "compat" / "x86_64" / "header_abi_cases.txt"
HEADER_ABI_COMMAND_PREFIX = "./scripts/dev-x86_64.sh header-abi "
PUBLIC_HEADER_INVENTORY_PATH = ROOT / "compat" / "x86_64" / "public_headers.txt"
PUBLIC_HEADER_SURFACE_RUNNER_PATH = ROOT / "compat" / "x86_64" / "run_public_header_surface.sh"
INSTALLED_HEADER_TREE_CLOSURE_RUNNER_PATH = (
    ROOT / "compat" / "x86_64" / "run_installed_header_tree_closure.sh"
)
SELECTED_HEADER_INSTALL_PROJECTION_CONTRACT_PATH = (
    ROOT / "compat" / "x86_64" / "selected-header-install-projection.toml"
)
SELECTED_HEADER_INSTALL_PROJECTION_VALIDATOR_PATH = (
    ROOT / "compat" / "x86_64" / "selected_header_install_projection.py"
)
SELECTED_HEADER_INSTALL_PROJECTION_RUNNER_PATH = (
    ROOT / "compat" / "x86_64" / "run_selected_header_install_projection.sh"
)
QUALIFICATION_POSIX_ABI_CONTRACT_PATH = (
    ROOT / "compat" / "x86_64" / "qualification_posix_abi.json"
)
EXPECTED_SCHEMA = "crabc.x86_64-runtime-parity/v3"
EXPECTED_PERFORMANCE_RELEASE_COMMAND = (
    "python3 compat/x86_64/performance_release_gate.py evaluate --runtime-c-collector COLLECTOR.json "
    "--native-facade-report REPORT.json --rustybench-source DIR --rustix-source DIR --output NEW_DIR"
)
EXPECTED_PERFORMANCE_RELEASE_SCOPE = (
    "Read-only gate over retained receipts; it never measures. Requires the three-attempt runtime C scorecard "
    "(`perf-c check` reader) to be release-qualified with every attempt within CPU one-sided 95% upper bound "
    "<= 1.00 and "
    "R syscall and 1.10x retired-instruction rules, and every row within PSS/memory.peak one-sided 95% upper bounds <= 1.00; the "
    "reported 0.90 memory target does not gate. It also requires a "
    "complete `perf-native --mode full` report; each receipt carries an uncontended-host record. "
    "Allocator promotion is separately owned by M9. Performance evidence cannot substitute for correctness "
    "or promotion gates."
)
EXPECTED_PERFORMANCE_RELEASE_SOURCE_OWNERS = (
    "compat/perf", "compat/perf/native", "compat/x86_64/performance_release_gate.py", "docs/design/performance.md",
)
EXPECTED_STATIC_PRODUCT_SCHEMA = "crabc.x86_64-owned-static-product/v1"
EXPECTED_TARGET = "x86_64-unknown-linux-musl"
EXPECTED_PLATFORM = "Linux/x86-64 little-endian"
EXPECTED_KERNEL_MSRV = "5.10"
EXPECTED_HEADER_LAYOUT_SCHEMA = "crabc.x86_64-headers-layouts/v1"
EXPECTED_PUBLIC_HEADER_UAPI_GAPS = {
    "sys/kd.h": "linux/kd.h",
    "sys/soundcard.h": "linux/soundcard.h",
    "sys/vt.h": "linux/vt.h",
}
EXPECTED_PUBLIC_HEADER_CANDIDATE_ONLY = {
    "daemon.h",
    "dn_expand.h",
    "linux/capability.h",
    "pthread_atfork.h",
    "stdatomic.h",
    "strverscmp.h",
    "sys/module.h",
}
EXPECTED_INSTALLED_HEADER_TREE_CLOSURE_COMMAND = (
    "./scripts/dev-x86_64.sh installed-header-tree-closure"
)


def public_surface_exclusions() -> Exclusions:
    try:
        return load_exclusions(PUBLIC_SURFACE_PATH)
    except PublicSurfaceError as error:
        raise LedgerError(f"public-surface exclusions are invalid: {error}") from error


EXPECTED_HEADER_LAYOUT_PROBES = {
    "project": "./scripts/dev-x86_64.sh header-abi-project",
    "math-complex": "./scripts/dev-x86_64.sh header-abi math-complex",
    "sys-reg": "./scripts/dev-x86_64.sh header-abi sys-reg",
    "types": "./scripts/dev-x86_64.sh header-abi types",
    "stddef": "./scripts/dev-x86_64.sh header-abi stddef",
    "stat": "./scripts/dev-x86_64.sh header-abi stat",
    "utime": "./scripts/dev-x86_64.sh header-abi utime",
    "pthread-c11": "./scripts/dev-x86_64.sh header-abi pthread-c11",
    "pthread-cancellation": "./scripts/dev-x86_64.sh header-abi pthread-cancellation",
    "stdio-standard": "./scripts/dev-x86_64.sh header-abi stdio-standard",
    "ctype": "./scripts/dev-x86_64.sh header-abi ctype",
    "integer-arithmetic": "./scripts/dev-x86_64.sh header-abi integer-arithmetic",
    "integer-parse": "./scripts/dev-x86_64.sh header-abi integer-parse",
    "float-parse": "./scripts/dev-x86_64.sh header-abi float-parse",
    "intmax-arithmetic": "./scripts/dev-x86_64.sh header-abi intmax-arithmetic",
    "credential-observation": "./scripts/dev-x86_64.sh header-abi credential-observation",
    "login-name": "./scripts/dev-x86_64.sh header-abi login-name",
    "child-reaping": "./scripts/dev-x86_64.sh header-abi child-reaping",
    "immediate-termination": "./scripts/dev-x86_64.sh header-abi immediate-termination",
    "callback-algorithms": "./scripts/dev-x86_64.sh header-abi callback-algorithms",
    "ffs": "./scripts/dev-x86_64.sh header-abi ffs",
    "memccpy": "./scripts/dev-x86_64.sh header-abi memccpy",
    "aio-error": "./scripts/dev-x86_64.sh header-abi aio-error",
    "byte-strings": "./scripts/dev-x86_64.sh header-abi byte-strings",
    "memory-search": "./scripts/dev-x86_64.sh header-abi memory-search",
    "string-copy": "./scripts/dev-x86_64.sh header-abi string-copy",
    "random-entropy": "./scripts/dev-x86_64.sh header-abi random-entropy",
    "time": "./scripts/dev-x86_64.sh header-abi time",
    "poll": "./scripts/dev-x86_64.sh header-abi poll",
    "select": "./scripts/dev-x86_64.sh header-abi select",
    "fcntl": "./scripts/dev-x86_64.sh header-abi fcntl",
    "ioctl": "./scripts/dev-x86_64.sh header-abi ioctl",
    "sys-io": "./scripts/dev-x86_64.sh header-abi sys-io",
    "unistd": "./scripts/dev-x86_64.sh header-abi unistd",
    "system": "./scripts/dev-x86_64.sh header-abi system",
    "syscall": "./scripts/dev-x86_64.sh header-abi syscall",
    "signal": "./scripts/dev-x86_64.sh header-abi signal",
    "termios": "./scripts/dev-x86_64.sh header-abi termios",
    "mman": "./scripts/dev-x86_64.sh header-abi mman",
    "resource": "./scripts/dev-x86_64.sh header-abi resource",
    "socket": "./scripts/dev-x86_64.sh header-abi socket",
    "tcp": "./scripts/dev-x86_64.sh header-abi tcp",
    "nameser": "./scripts/dev-x86_64.sh header-abi nameser",
    "quota": "./scripts/dev-x86_64.sh header-abi quota",
    "sched-cpu-macros": "./scripts/dev-x86_64.sh header-abi sched-cpu-macros",
    "fanotify": "./scripts/dev-x86_64.sh header-abi fanotify",
    "inet-address": "./scripts/dev-x86_64.sh header-abi inet-address",
    "epoll": "./scripts/dev-x86_64.sh header-abi epoll",
    "timeval-transitive": "./scripts/dev-x86_64.sh header-abi timeval-transitive",
    "sys-time-direct": "./scripts/dev-x86_64.sh header-abi sys-time-direct",
    "access-header": "./scripts/dev-x86_64.sh header-abi access",
    "xattr-header": "./scripts/dev-x86_64.sh header-abi xattr",
    "machine-context": "./scripts/dev-x86_64.sh header-abi machine-context",
    "event-descriptors": "./scripts/dev-x86_64.sh header-abi event-descriptors",
    "dirent": "./scripts/dev-x86_64.sh header-abi dirent",
}

EXPECTED_HEADER_LAYOUT_SOURCES = {
    "project": (
        "compat/x86_64/project_header_abi_probe.c",
        "compat/x86_64/run_project_header_abi.sh",
    ),
    "math-complex": (
        "compat/x86_64/math_complex_header_abi_probe.c",
        "compat/x86_64/math_complex_header_abi_probe.cpp",
        "compat/x86_64/run_math_complex_header_abi.sh",
    ),
    "sys-reg": (
        "compat/x86_64/sys_reg_header_abi_probe.c",
        "compat/x86_64/run_sys_reg_header_abi.sh",
    ),
    "types": (
        "compat/x86_64/types_header_abi_probe.c",
        "compat/x86_64/types_header_abi_probe.cpp",
        "compat/x86_64/run_types_header_abi.sh",
    ),
    "stddef": (
        "compat/x86_64/stddef_header_abi_probe.c",
        "compat/x86_64/stddef_header_abi_probe.cpp",
        "compat/x86_64/run_stddef_header_abi.sh",
    ),
    "stat": (
        "compat/x86_64/stat_header_abi_probe.c",
        "compat/x86_64/stat_header_abi_probe.cpp",
        "compat/x86_64/run_stat_header_abi.sh",
    ),
    "utime": (
        "compat/x86_64/utime_header_abi_probe.c",
        "compat/x86_64/utime_header_abi_probe.cpp",
        "compat/x86_64/run_utime_header_abi.sh",
    ),
    "pthread-c11": (
        "compat/x86_64/pthread_c11_header_abi_probe.c",
        "compat/x86_64/pthread_c11_header_abi_probe.cpp",
        "compat/x86_64/run_pthread_c11_header_abi.sh",
    ),
    "pthread-cancellation": (
        "compat/x86_64/pthread_cancellation_header_abi_probe.c",
        "compat/x86_64/pthread_cancellation_header_abi_probe.cpp",
        "compat/x86_64/run_pthread_cancellation_header_abi.sh",
    ),
    "stdio-standard": (
        "compat/x86_64/stdio_standard_header_abi_probe.c",
        "compat/x86_64/stdio_standard_header_abi_probe.cpp",
        "compat/x86_64/run_stdio_standard_header_abi.sh",
    ),
    "ctype": (
        "compat/x86_64/ctype_header_abi_probe.c",
        "compat/x86_64/ctype_header_abi_probe.cpp",
        "compat/x86_64/run_ctype_header_abi.sh",
    ),
    "integer-arithmetic": (
        "compat/x86_64/integer_arithmetic_header_abi_probe.c",
        "compat/x86_64/integer_arithmetic_header_abi_probe.cpp",
        "compat/x86_64/run_integer_arithmetic_header_abi.sh",
    ),
    "integer-parse": (
        "compat/x86_64/integer_parse_header_abi_probe.c",
        "compat/x86_64/integer_parse_header_abi_probe.cpp",
        "compat/x86_64/run_integer_parse_header_abi.sh",
    ),
    "float-parse": (
        "compat/x86_64/float_parse_header_abi_probe.c",
        "compat/x86_64/float_parse_header_abi_probe.cpp",
        "compat/x86_64/run_float_parse_header_abi.sh",
    ),
    "intmax-arithmetic": (
        "compat/x86_64/intmax_arithmetic_header_abi_probe.c",
        "compat/x86_64/intmax_arithmetic_header_abi_probe.cpp",
        "compat/x86_64/run_intmax_arithmetic_header_abi.sh",
    ),
    "credential-observation": (
        "compat/x86_64/credential_observation_header_abi_probe.c",
        "compat/x86_64/credential_observation_header_abi_probe.cpp",
        "compat/x86_64/run_credential_observation_header_abi.sh",
    ),
    "login-name": (
        "compat/x86_64/login_name_header_abi_probe.c",
        "compat/x86_64/login_name_header_abi_probe.cpp",
        "compat/x86_64/run_login_name_header_abi.sh",
    ),
    "child-reaping": (
        "compat/x86_64/child_reaping_header_abi_probe.c",
        "compat/x86_64/child_reaping_header_abi_probe.cpp",
        "compat/x86_64/run_child_reaping_header_abi.sh",
    ),
    "immediate-termination": (
        "compat/x86_64/immediate_termination_header_abi_probe.c",
        "compat/x86_64/immediate_termination_header_abi_probe.cpp",
        "compat/x86_64/run_immediate_termination_header_abi.sh",
    ),
    "callback-algorithms": (
        "compat/x86_64/callback_algorithms_header_abi_probe.c",
        "compat/x86_64/callback_algorithms_header_abi_probe.cpp",
        "compat/x86_64/run_callback_algorithms_header_abi.sh",
    ),
    "ffs": (
        "compat/x86_64/ffs_header_abi_probe.c",
        "compat/x86_64/ffs_header_abi_probe.cpp",
        "compat/x86_64/run_ffs_header_abi.sh",
    ),
    "memccpy": (
        "compat/x86_64/memccpy_header_abi_probe.c",
        "compat/x86_64/memccpy_header_abi_probe.cpp",
        "compat/x86_64/run_memccpy_header_abi.sh",
    ),
    "aio-error": (
        "compat/x86_64/aio_error_header_abi_probe.c",
        "compat/x86_64/aio_error_header_abi_probe.cpp",
        "compat/x86_64/run_aio_error_header_abi.sh",
    ),
    "byte-strings": (
        "compat/x86_64/byte_strings_header_abi_probe.c",
        "compat/x86_64/byte_strings_header_abi_probe.cpp",
        "compat/x86_64/run_byte_strings_header_abi.sh",
    ),
    "memory-search": (
        "compat/x86_64/memory_search_header_abi_probe.c",
        "compat/x86_64/memory_search_header_abi_probe.cpp",
        "compat/x86_64/run_memory_search_header_abi.sh",
    ),
    "string-copy": (
        "compat/x86_64/string_copy_header_abi_probe.c",
        "compat/x86_64/string_copy_header_abi_probe.cpp",
        "compat/x86_64/run_string_copy_header_abi.sh",
    ),
    "random-entropy": (
        "compat/x86_64/random_entropy_header_abi_probe.c",
        "compat/x86_64/random_entropy_header_abi_probe.cpp",
        "compat/x86_64/run_random_entropy_header_abi.sh",
    ),
    "time": (
        "compat/x86_64/time_header_abi_probe.c",
        "compat/x86_64/time_header_abi_probe.cpp",
        "compat/x86_64/run_time_header_abi.sh",
    ),
    "poll": (
        "compat/x86_64/poll_header_abi_probe.c",
        "compat/x86_64/poll_header_abi_probe.cpp",
        "compat/x86_64/run_poll_header_abi.sh",
    ),
    "select": (
        "compat/x86_64/select_header_abi_probe.c",
        "compat/x86_64/select_header_abi_probe.cpp",
        "compat/x86_64/run_select_header_abi.sh",
    ),
    "fcntl": (
        "compat/x86_64/fcntl_header_abi_probe.c",
        "compat/x86_64/fcntl_header_abi_probe.cpp",
        "compat/x86_64/run_fcntl_header_abi.sh",
    ),
    "ioctl": (
        "compat/x86_64/ioctl_header_abi_probe.c",
        "compat/x86_64/ioctl_header_abi_probe.cpp",
        "compat/x86_64/run_ioctl_header_abi.sh",
    ),
    "sys-io": (
        "compat/x86_64/sys_io_header_abi_probe.c",
        "compat/x86_64/sys_io_header_abi_probe.cpp",
        "compat/x86_64/run_sys_io_header_abi.sh",
    ),
    "unistd": (
        "compat/x86_64/unistd_header_abi_probe.c",
        "compat/x86_64/unistd_header_abi_probe.cpp",
        "compat/x86_64/run_unistd_header_abi.sh",
    ),
    "system": (
        "compat/x86_64/system_header_abi_probe.c",
        "compat/x86_64/system_header_abi_probe.cpp",
        "compat/x86_64/run_system_header_abi.sh",
    ),
    "syscall": (
        "compat/x86_64/x86_syscall_header_probe.c",
        "compat/x86_64/run_x86_syscall_header.sh",
    ),
    "signal": (
        "compat/x86_64/signal_header_abi_probe.c",
        "compat/x86_64/signal_header_posix_abi_probe.c",
        "compat/x86_64/run_signal_header_abi.sh",
    ),
    "termios": (
        "compat/x86_64/termios_header_abi_probe.c",
        "compat/x86_64/termios_header_abi_probe.cpp",
        "compat/x86_64/run_termios_header_abi.sh",
    ),
    "mman": (
        "compat/x86_64/mman_header_abi_probe.c",
        "compat/x86_64/mman_header_abi_probe.cpp",
        "compat/x86_64/run_mman_header_abi.sh",
    ),
    "resource": (
        "compat/x86_64/resource_header_abi_probe.c",
        "compat/x86_64/resource_header_abi_probe.cpp",
        "compat/x86_64/run_resource_header_abi.sh",
    ),
    "socket": (
        "compat/x86_64/socket_header_abi_probe.c",
        "compat/x86_64/socket_header_abi_probe.cpp",
        "compat/x86_64/socket_header_ipv6_macro_probe.c",
        "compat/x86_64/run_socket_header_abi.sh",
    ),
    "tcp": (
        "compat/x86_64/tcp_header_abi_probe.c",
        "compat/x86_64/tcp_header_abi_probe.cpp",
        "compat/x86_64/run_tcp_header_abi.sh",
    ),
    "nameser": (
        "compat/x86_64/nameser_header_abi_probe.c",
        "compat/x86_64/nameser_header_abi_probe.cpp",
        "compat/x86_64/run_nameser_header_abi.sh",
    ),
    "quota": (
        "compat/x86_64/quota_header_abi_probe.c",
        "compat/x86_64/quota_header_abi_probe.cpp",
        "compat/x86_64/run_quota_header_abi.sh",
    ),
    "sched-cpu-macros": (
        "compat/x86_64/sched_cpu_macros_header_abi_probe.c",
        "compat/x86_64/sched_cpu_macros_header_abi_probe.cpp",
        "compat/x86_64/run_sched_cpu_macros_header_abi.sh",
    ),
    "fanotify": (
        "compat/x86_64/fanotify_header_abi_probe.c",
        "compat/x86_64/fanotify_header_abi_probe.cpp",
        "compat/x86_64/run_fanotify_header_abi.sh",
    ),
    "inet-address": (
        "compat/x86_64/inet_address_header_abi_probe.c",
        "compat/x86_64/inet_address_header_abi_probe.cpp",
        "compat/x86_64/run_inet_address_header_abi.sh",
    ),
    "epoll": (
        "compat/x86_64/epoll_header_abi_probe.c",
        "compat/x86_64/epoll_header_abi_probe.cpp",
        "compat/x86_64/run_epoll_header_abi.sh",
    ),
    "timeval-transitive": (
        "compat/x86_64/timeval_transitive_header_abi_probe.c",
        "compat/x86_64/timeval_transitive_header_abi_probe.cpp",
        "compat/x86_64/run_timeval_transitive_header_abi.sh",
    ),
    "sys-time-direct": (
        "compat/x86_64/sys_time_direct_header_abi_probe.c",
        "compat/x86_64/sys_time_direct_header_abi_probe.cpp",
        "compat/x86_64/run_sys_time_direct_header_abi.sh",
    ),
    "access-header": (
        "compat/x86_64/access_header_abi_probe.c",
        "compat/x86_64/access_header_abi_probe.cpp",
        "compat/x86_64/run_access_header_abi.sh",
    ),
    "xattr-header": (
        "compat/x86_64/xattr_header_abi_probe.c",
        "compat/x86_64/xattr_header_abi_probe.cpp",
        "compat/x86_64/run_xattr_header_abi.sh",
    ),
    "machine-context": (
        "compat/x86_64/machine_context_header_abi_probe.c",
        "compat/x86_64/machine_context_header_abi_probe.cpp",
        "compat/x86_64/run_machine_context_header_abi.sh",
    ),
    "event-descriptors": (
        "compat/x86_64/event_descriptors_header_abi_probe.c",
        "compat/x86_64/event_descriptors_header_abi_probe.cpp",
        "compat/x86_64/run_event_descriptors_header_abi.sh",
    ),
    "dirent": (
        "compat/x86_64/dirent_header_abi_probe.c",
        "compat/x86_64/dirent_header_abi_probe.cpp",
        "compat/x86_64/run_dirent_header_abi.sh",
    ),
}

# The <resolv.h> direct probe remains the only manifest header root. Its strict
# C include trace separately owns this pinned-musl x86 closure; sys/types.h is
# intentionally absent because other header-layout gates own that path.
EXPECTED_NAMESER_STRICT_C_TRACE_HEADERS = (
    "include/resolv.h",
    "include/stdint.h",
    "include/bits/alltypes.h",
    "include/bits/stdint.h",
    "include/arpa/nameser.h",
    "include/stddef.h",
    "include/netinet/in.h",
    "include/features.h",
    "include/inttypes.h",
    "include/sys/socket.h",
    "include/bits/socket.h",
)

EXPECTED_FAMILIES = (
    "oracle.musl-toolchain",
    "core.architecture",
    "facade.direct",
    "facade.record-owning",
    "libc.raw-syscall",
    "libc.errno-tls",
    "libc.headers-layouts",
    "libc.posix-runtime",
    "libc.pthread-tls",
    "libc.text-math-locale-stdio",
    "libc.resolver",
    "libc.c-abi-compat",
    "ldso.relative-relocation",
    "ldso.dynamic-runtime",
    "crt.static-pie",
    "crt.dynamic-startup",
    "sysroot.static-tls",
    "sysroot.owned-artifact",
    "compat.abi-differential",
    "compat.posix-process",
    "compat.resolver-network",
    "compat.loader-corpus",
    "consumer.rust-std-lto",
    "consumer.source-build",
    "capability.accounting",
    "performance.release",
)

ALLOWED_CATEGORIES = {
    "architecture-foundation",
    "rust-facade",
    "c-abi",
    "runtime-artifact",
    "compatibility-gate",
    "consumer-gate",
    "promotion-gate",
}
ALLOWED_STATUSES = {"foundation-verified", "planned"}
ALLOWED_EVIDENCE_STATES = {"verified", "required", "failing"}
KNOWN_FAILING_COMMANDS = {
    f"./{standalone_checks.DISPATCHER} {check}" for check in standalone_checks.failing(standalone_checks.ROOT)
}
KNOWN_AARCH64_GATES = {
    "abi-probe",
    "build",
    "compat",
    "corpus",
    "crabc-rs",
    "dashboard",
    "differential",
    "ldso",
    "libc-test",
    "loader-inventory",
    "lto",
    "lto-native-facade",
    "os-test",
    "perf",
    "perf-native",
    "pthread-stress",
    "resolver-network",
    "rust-std",
    "rust-std-dependent",
    "signal-process",
    "static-pthread-tls",
    "symbols",
    "sysroot",
    "sysroot-dist",
    "sysroot-smoke",
    "test",
    "lua",
}

BYTE_STRING_SYMBOLS = (
    "index",
    "rindex",
    "strchr",
    "strchrnul",
    "strcmp",
    "strverscmp",
    "strcspn",
    "strlen",
    "strncmp",
    "strnlen",
    "strpbrk",
    "strrchr",
    "strspn",
    "strstr",
)

LEGACY_MEMORY_SYMBOLS = ("bcopy", "bzero")

MEMCCPY_SYMBOLS = ("memccpy",)

MEMPCPY_SYMBOLS = ("mempcpy",)

STRSEP_SYMBOLS = ("strsep",)

STRTOK_SYMBOLS = ("strtok",)

RANDOM_ENTROPY_SYMBOLS = ("getrandom", "getentropy")

MEMORY_SEARCH_SYMBOLS = ("memchr", "memrchr", "memmem")

MEMCCPY_SYMBOLS = ("memccpy",)

AIO_ERROR_SYMBOLS = ("aio_error",)

STRING_COPY_SYMBOLS = (
    "stpcpy",
    "stpncpy",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "strlcpy",
    "strlcat",
)

ERROR_STRING_SYMBOLS = ("strerror", "strerror_r", "__xpg_strerror_r")
STRING_DUPLICATION_SYMBOLS = ("strdup", "strndup")

STRSIGNAL_SYMBOLS = ("strsignal",)

CTYPE_SYMBOLS = (
    "isalnum",
    "isalpha",
    "isblank",
    "iscntrl",
    "isdigit",
    "isgraph",
    "islower",
    "isprint",
    "ispunct",
    "isspace",
    "isupper",
    "isxdigit",
    "tolower",
    "toupper",
    "isascii",
    "toascii",
)

INTEGER_ARITHMETIC_SYMBOLS = (
    "abs",
    "labs",
    "llabs",
    "div",
    "ldiv",
    "lldiv",
)

INTMAX_ARITHMETIC_SYMBOLS = ("imaxabs", "imaxdiv")

INTEGER_PARSE_SYMBOLS = (
    "atoi",
    "atol",
    "atoll",
    "strtol",
    "strtoul",
    "strtoll",
    "strtoull",
    "strtoimax",
    "strtoumax",
)

FLOAT_PARSE_SYMBOLS = ("strtof", "strtod", "strtold", "atof")

FLOAT_PARSE_LOCALE_SYMBOLS = (
    "atof",
    "getsubopt",
    "strtod",
    "strtod_l",
    "strtof",
    "strtof_l",
    "strtold",
    "strtold_l",
    "wcstod",
    "wcstof",
    "wcstoimax",
    "wcstol",
    "wcstold",
    "wcstoll",
    "wcstoul",
    "wcstoull",
    "wcstoumax",
    "__strtod_l",
    "__strtof_l",
    "__strtold_l",
)

FLOAT_PARSE_LOCALE_PUBLIC_SYMBOLS = tuple(
    symbol for symbol in FLOAT_PARSE_LOCALE_SYMBOLS if not symbol.startswith("__")
)

STDIO_STANDARD_STREAM_DATA_SYMBOLS = ("stdin", "stdout", "stderr")

STDIO_STANDARD_STREAM_FUNCTION_SYMBOLS = (
    "clearerr",
    "feof",
    "ferror",
    "fflush",
    "fgetc",
    "fileno",
    "fputc",
    "fread",
    "fwrite",
    "getc",
    "getchar",
    "putc",
    "putchar",
    "ungetc",
)

STDIO_STANDARD_STREAM_SYMBOLS = (
    *STDIO_STANDARD_STREAM_DATA_SYMBOLS,
    *STDIO_STANDARD_STREAM_FUNCTION_SYMBOLS,
)

STDIO_FOPEN64_ALIAS_SYMBOLS = ("fopen64",)

CREDENTIAL_OBSERVATION_SYMBOLS = ("getgroups", "getresuid", "getresgid")

LOGIN_NAME_SYMBOLS = ("getlogin", "getlogin_r")

SECURE_ENVIRONMENT_SYMBOLS = ("secure_getenv",)

CHILD_REAPING_SYMBOLS = ("wait", "waitpid", "waitid")

WAIT_EXTENSION_SYMBOLS = ("wait3", "wait4")

LEGACY_SIGNAL_ALIAS_SYMBOLS = ("bsd_signal", "__sysv_signal")

SYSV_SIGNAL_HELPER_SYMBOLS = ("sighold", "sigignore", "sigrelse", "sigset")

PROCESS_SIGNAL_SYMBOLS = (
    "__libc_current_sigrtmax",
    "__libc_current_sigrtmin",
    "__sysv_signal",
    "bsd_signal",
    "kill",
    "killpg",
    "psiginfo",
    "psignal",
    "raise",
    "sigaction",
    "sigaddset",
    "sigaltstack",
    "sigandset",
    "sigdelset",
    "sigemptyset",
    "sigfillset",
    "sighold",
    "sigignore",
    "siginterrupt",
    "sigisemptyset",
    "sigismember",
    "sigorset",
    "sigpause",
    "sigpending",
    "sigprocmask",
    "sigqueue",
    "sigrelse",
    "sigset",
    "signal",
    "signalfd",
    "sigsuspend",
    "sigtimedwait",
    "sigwait",
    "sigwaitinfo",
)

PROCESS_SIGNAL_FEATURES = (
    "x86-signal-legacy-aliases",
    "x86-signal-sysv-helpers",
    "x86-signal-reporting",
)

PROCESS_SIGNAL_OPT_IN_SYMBOLS = (
    "__sysv_signal",
    "bsd_signal",
    "psiginfo",
    "psignal",
    "sighold",
    "sigignore",
    "sigrelse",
    "sigset",
)

PROCESS_SIGNAL_COMPONENT_RUNNERS = (
    "run_libc_sigrtmax.sh",
    "run_libc_sigrtmin.sh",
    "run_libc_signal_legacy_aliases.sh",
    "run_libc_signal_execution.sh",
    "run_libc_signal_control.sh",
    "run_libc_sigaddset_sigdelset_sigfillset.sh",
    "run_libc_signal_altstack.sh",
    "run_libc_sigandset_sigorset.sh",
    "run_libc_signal_sysv_helpers.sh",
    "run_libc_siginterrupt.sh",
    "run_libc_sigisemptyset.sh",
    "run_libc_sigpause.sh",
    "run_libc_sigpending.sh",
    "run_libc_signalfd.sh",
    "run_libc_readiness_waits.sh",
    "run_libc_psignal.sh",
)

IMMEDIATE_TERMINATION_SYMBOLS = ("_Exit",)
POSIX_EXIT_SYMBOLS = ("_exit",)
SCHED_YIELD_SYMBOLS = ("sched_yield",)
SCHED_GETCPU_SYMBOLS = ("sched_getcpu",)
SCHED_CPUCOUNT_SYMBOLS = ("__sched_cpucount",)
SCHED_PRIORITY_BOUNDS_SYMBOLS = (
    "sched_get_priority_max",
    "sched_get_priority_min",
)

CALLBACK_ALGORITHM_SYMBOLS = ("bsearch", "__qsort_r", "qsort", "qsort_r")

CLOCK_SETTIME_ERROR_ABI_SYMBOLS = ("clock_settime",)

TIMER_GETOVERRUN_ERROR_ABI_SYMBOLS = ("timer_getoverrun",)

TIMER_DELETE_RAW_ERROR_ABI_SYMBOLS = ("timer_delete",)

TIMER_GETTIME_ERROR_ABI_SYMBOLS = ("timer_gettime",)

TIMER_SETTIME_ERROR_ABI_SYMBOLS = ("timer_settime",)

TIME_OBSERVATION_SYMBOLS = (
    "clock",
    "time",
    "timespec_get",
    "clock_getres",
    "gettimeofday",
)

DIFFTIME_BINARY64_SYMBOLS = ("difftime",)

TIMEGM_UTC_SYMBOLS = ("timegm",)

GMTIME_R_UTC_SYMBOLS = ("gmtime_r",)

GETPAGESIZE_SYMBOLS = ("getpagesize",)

MEMORY_SYNC_SYMBOLS = ("msync",)

MEMFD_CREATE_SYMBOLS = ("memfd_create",)

FILESYSTEM_ACCESS_SYMBOLS = ("access", "faccessat", "euidaccess", "eaccess")

FFS_SYMBOLS = ("ffs", "ffsl", "ffsll")

POSIX_SEMAPHORE_SYMBOLS = (
    "sem_destroy",
    "sem_getvalue",
    "sem_init",
    "sem_post",
    "sem_trywait",
    "sem_wait",
)

POSIX_SEMAPHORE_UNSELECTED_SYMBOLS = (
    "sem_close",
    "sem_open",
    "sem_timedwait",
    "sem_unlink",
)

MQ_SETATTR_SYMBOLS = ("mq_setattr",)

MQ_SETATTR_UNSELECTED_SYMBOLS = (
    "mq_close",
    "mq_getattr",
    "mq_notify",
    "mq_open",
    "mq_receive",
    "mq_send",
    "mq_timedreceive",
    "mq_timedsend",
    "mq_unlink",
)

EVENT_DESCRIPTOR_SYMBOLS = (
    "epoll_create",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "epoll_wait",
    "eventfd",
    "eventfd_read",
    "eventfd_write",
    "inotify_add_watch",
    "inotify_init",
    "inotify_init1",
    "inotify_rm_watch",
)

EVENT_DESCRIPTOR_UNSELECTED_SYMBOLS = (
    "aio_cancel",
    "aio_fsync",
    "aio_read",
    "aio_return",
    "aio_suspend",
    "aio_write",
    "epoll_pwait2",
    "fanotify_init",
    "fanotify_mark",
    "lio_listio",
    "signalfd4",
)

PATHNAME_LIFECYCLE_SYMBOLS = (
    "chdir",
    "getcwd",
    "mkdir",
    "unlink",
    "rmdir",
    "remove",
    "rename",
    "link",
    "symlink",
    "readlink",
    "chmod",
    "fchmod",
    "truncate",
)

FCHDIR_SYMBOLS = ("fchdir",)
ULIMIT_SYMBOLS = ("ulimit",)

PATHNAME_LIFECYCLE_UNSELECTED_SYMBOLS = (
    "chroot",
    "fchmodat",
    "realpath",
    "renameat",
    "scandir",
    "symlinkat",
)

DIRECTORY_STREAM_SYMBOLS = (
    "opendir",
    "fdopendir",
    "closedir",
    "dirfd",
    "readdir",
    "readdir_r",
    "rewinddir",
    "seekdir",
    "telldir",
    "alphasort",
    "versionsort",
    "getdents",
    "posix_getdents",
)

DIRECTORY_STREAM_UNSELECTED_SYMBOLS = (
    "calloc",
    "free",
    "malloc",
    "realloc",
    "scandir",
)

FILESYSTEM_DIRECTORY_SYMBOLS = (
    "alphasort",
    "ftw",
    "nftw",
    "readdir_r",
    "scandir",
    "telldir",
    "versionsort",
)

FILESYSTEM_DIRECTORY_COMPONENT_RUNNERS = (
    "run_libc_directory_streams.sh",
    "run_libc_scandir.sh",
    "run_libc_filesystem_traversal.sh",
)

FILESYSTEM_EXTENSIONS_SYMBOLS = (
    "mktemp",
    "tempnam",
    "tmpnam",
)

FILESYSTEM_EXTENSIONS_COMPONENT_RUNNERS = (
    "run_libc_mktemp.sh",
    "run_libc_temporary_names.sh",
)

EXTENDED_ATTRIBUTE_SYMBOLS = (
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "getxattr",
    "lgetxattr",
    "fgetxattr",
    "listxattr",
    "llistxattr",
    "flistxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
)

EXTENDED_ATTRIBUTE_UNSELECTED_SYMBOLS = (
    "fgetxattrat",
    "flistxattrat",
    "fremovexattrat",
    "fsetxattrat",
    "getxattrat",
    "listxattrat",
    "lgetxattrat",
    "llistxattrat",
    "lremovexattrat",
    "lsetxattrat",
    "removexattrat",
    "setxattrat",
)

INET_ADDRESS_SYMBOLS = (
    "__inet_aton",
    "inet_addr",
    "inet_aton",
    "inet_ntop",
    "inet_pton",
)

NETWORK_BYTE_ORDER_SYMBOLS = (
    "htonl",
    "htons",
    "ntohl",
    "ntohs",
)

IN6ADDR_ANY_SYMBOLS = ("in6addr_any",)
IN6ADDR_LOOPBACK_SYMBOLS = ("in6addr_loopback",)

NUMERIC_NETDB_SYMBOLS = (
    "freeaddrinfo",
    "gai_strerror",
    "getaddrinfo",
    "getnameinfo",
)

HSTRERROR_SYMBOLS = ("hstrerror",)

ENDSERVENT_SYMBOLS = ("endservent",)

PROTOCOL_DATABASE_SYMBOLS = (
    "endprotoent",
    "getprotobyname",
    "getprotobynumber",
    "getprotoent",
    "setprotoent",
)

DN_SKIPNAME_SYMBOLS = ("dn_skipname",)

DN_EXPAND_SYMBOLS = ("__dn_expand", "dn_expand")

NS_FLAGDATA_SYMBOLS = ("_ns_flagdata",)

NS_GET16_SYMBOLS = ("ns_get16",)

NS_GET32_SYMBOLS = ("ns_get32",)

NS_SKIPRR_SYMBOLS = ("ns_skiprr",)

INET_NTOA_SYMBOLS = ("inet_ntoa",)

GETHOSTID_SYMBOLS = ("gethostid",)
ISSETUGID_SYMBOLS = ("issetugid",)
LEGACY_MISC_SYMBOLS = (
    "get_avphys_pages",
    "get_nprocs",
    "get_nprocs_conf",
    "get_phys_pages",
    "issetugid",
)
GETTID_SYMBOLS = ("gettid",)
GETLOADAVG_SYMBOLS = ("getloadavg",)
SLEEP_SYMBOLS = ("sleep",)
POSIX_CLOSE_SYMBOLS = ("posix_close",)
ENDHOSTENT_SYMBOLS = ("endhostent", "endnetent")
SETHOSTENT_SYMBOLS = ("sethostent", "setnetent")

INET_CLASSFUL_SYMBOLS = ("inet_lnaof", "inet_makeaddr")

INET_NETOF_SYMBOLS = ("inet_netof",)

INET_NETWORK_SYMBOLS = ("inet_network",)

GETSUBOPT_SYMBOLS = ("getsubopt",)
BSEARCH_SYMBOLS = ("bsearch",)

QSORT_SYMBOLS = ("qsort",)

INET_ADDRESS_UNSELECTED_SYMBOLS = (
    "calloc",
    "free",
    "gethostbyaddr",
    "gethostbyname",
    "malloc",
    "realloc",
)

PROCESS_GLOBALS_GETOPT_SYMBOLS = (
    "__optpos",
    "__optreset",
    "__posix_getopt",
    "__progname",
    "__progname_full",
    "getopt",
    "getopt_long",
    "getopt_long_only",
    "optarg",
    "opterr",
    "optind",
    "optopt",
    "optreset",
    "program_invocation_name",
    "program_invocation_short_name",
)

# Frozen AArch64 `process.globals` ledger roster, sorted.
PROCESS_GLOBALS_SYMBOLS = tuple(sorted((
    "___environ", "__daylight", "__environ", "__h_errno_location", "__optpos",
    "__optreset", "__progname", "__progname_full", "__signgam", "__timezone",
    "__tzname", "_environ", "__posix_getopt", "daylight", "environ", "getenv",
    "getopt", "getopt_long", "getopt_long_only", "h_errno", "optarg", "opterr",
    "optind", "optopt", "optreset", "program_invocation_name",
    "program_invocation_short_name", "putenv", "signgam", "timezone", "tzname",
)))

SEARCH_TREE_INTRUSIVE_SYMBOLS = (
    "tdelete",
    "tdestroy",
    "tfind",
    "tsearch",
    "twalk",
)

GETTEXT_CATALOG_SYMBOLS = (
    "bind_textdomain_codeset",
    "bindtextdomain",
    "catclose",
    "catgets",
    "catopen",
    "dcgettext",
    "dcngettext",
    "dgettext",
    "dngettext",
    "gettext",
    "ngettext",
    "textdomain",
)

QSORT_HELPER_SYMBOLS = ("__qsort_r",)

AUXV_OBSERVATION_SYMBOLS = ("__getauxval", "getauxval")

MATH_COMPLEX_FOUNDATION_SYMBOLS = (
    "__fpclassify",
    "__fpclassifyf",
    "__fpclassifyl",
    "__signbit",
    "__signbitf",
    "__signbitl",
    "creal",
    "crealf",
    "creall",
    "cimag",
    "cimagf",
    "cimagl",
    "conj",
    "conjf",
    "conjl",
)

COMPLEX_PROJECTION_SYMBOLS = ("cproj", "cprojf", "cprojl")

ELEMENTARY_SQRT_FENV_SYMBOLS = ("sqrt", "sqrtf", "sqrtl")

FENV_SENSITIVE_ROUNDING_SYMBOLS = (
    "nearbyint",
    "nearbyintf",
    "nearbyintl",
    "rint",
    "rintf",
    "rintl",
)

MATH_ELEMENTARY_FENV_SENSITIVE_SYMBOLS = (
    "exp10",
    "exp10f",
    "exp10l",
    "fdim",
    "fdimf",
    "fdiml",
    "nearbyint",
    "nearbyintf",
    "nearbyintl",
    "pow10",
    "pow10f",
    "pow10l",
    "rint",
    "rintf",
    "rintl",
)

MATH_X87_EXTENDED_SYMBOLS = (
    "acosl",
    "asinl",
    "atanl",
    "atan2l",
    "ceill",
    "exp2l",
    "expl",
    "expm1l",
    "fabsl",
    "floorl",
    "fmodl",
    "log10l",
    "log1pl",
    "log2l",
    "logl",
    "lrintl",
    "llrintl",
    "rintl",
    "remainderl",
    "remquol",
    "sqrtl",
    "truncl",
)

MATH_X87_EXTENDED_LOCAL_SYMBOLS = tuple(
    symbol for symbol in MATH_X87_EXTENDED_SYMBOLS
    if symbol not in ("rintl", "sqrtl")
)

MATH_ELEMENTARY_LONG_DOUBLE_SYMBOLS = (
    "acoshl",
    "acosl",
    "asinhl",
    "asinl",
    "atan2l",
    "atanhl",
    "atanl",
    "cbrtl",
    "ceill",
    "copysignl",
    "coshl",
    "cosl",
    "exp2l",
    "expl",
    "expm1l",
    "fabsl",
    "floorl",
    "fmal",
    "fmaxl",
    "fminl",
    "fmodl",
    "hypotl",
    "log10l",
    "log1pl",
    "log2l",
    "logl",
    "powl",
    "roundl",
    "sincosl",
    "sinhl",
    "sinl",
    "sqrtl",
    "tanhl",
    "tanl",
    "truncl",
)

MATH_COMPLEX_COMPLETE_SYMBOLS = (
    "cabs", "cabsf", "cabsl", "cacos", "cacosf", "cacosh", "cacoshf",
    "cacoshl", "cacosl", "carg", "cargf", "cargl", "casin", "casinf",
    "casinh", "casinhf", "casinhl", "casinl", "catan", "catanf",
    "catanh", "catanhf", "catanhl", "catanl", "ccos", "ccosf", "ccosh",
    "ccoshf", "ccoshl", "ccosl", "cexp", "cexpf", "cexpl", "cimag",
    "cimagf", "cimagl", "clog", "clogf", "clogl", "conj", "conjf",
    "conjl", "cpow", "cpowf", "cpowl", "cproj", "cprojf", "cprojl",
    "creal", "crealf", "creall", "csin", "csinf", "csinh", "csinhf",
    "csinhl", "csinl", "csqrt", "csqrtf", "csqrtl", "ctan", "ctanf",
    "ctanh", "ctanhf", "ctanhl", "ctanl",
)

MATH_SPECIAL_SYMBOLS = (
    "__fpclassify", "__fpclassifyf", "__fpclassifyl", "__lgammal_r",
    "__signbit", "__signbitf", "__signbitl", "drem", "dremf", "erf",
    "erfc", "erfcf", "erfcl", "erff", "erfl", "finite", "finitef",
    "frexp", "frexpf", "frexpl", "ilogb", "ilogbf", "ilogbl", "j0",
    "j0f", "j1", "j1f", "jn", "jnf", "ldexp", "ldexpf", "ldexpl",
    "lgamma", "lgamma_r", "lgammaf", "lgammaf_r", "lgammal",
    "lgammal_r", "llrint", "llrintf", "llrintl", "llround", "llroundf",
    "llroundl", "logb", "logbf", "logbl", "lrint", "lrintf", "lrintl",
    "lround", "lroundf", "lroundl", "modf", "modff", "modfl", "nan",
    "nanf", "nanl", "nextafter", "nextafterf", "nextafterl", "nexttoward",
    "nexttowardf", "nexttowardl", "remainder", "remainderf", "remainderl",
    "remquo", "remquof", "remquol", "scalb", "scalbf", "scalbln",
    "scalblnf", "scalblnl", "scalbn", "scalbnf", "scalbnl",
    "significand", "significandf", "tgamma", "tgammaf", "tgammal", "y0",
    "y0f", "y1", "y1f", "yn", "ynf",
)

FDIM_SYMBOLS = ("fdim", "fdimf")

MATH_MINMAX_SYMBOLS = ("fmax", "fmaxf", "fmin", "fminf")

MATH_BIT_SIGN_SYMBOLS = ("fabs", "fabsf", "copysign", "copysignf")

MATH_TRUNC_SYMBOLS = ("trunc", "truncf")

MATH_FMOD_SYMBOLS = ("fmod", "fmodf")

MATH_CBRT_SYMBOLS = ("cbrt", "cbrtf")

MATH_EXP2_SYMBOLS = ("exp2", "exp2f")

MATH_EXPM1_SYMBOLS = ("expm1", "expm1f")

MATH_LOG10_SYMBOLS = ("log10", "log10f")

MATH_CEIL_SYMBOLS = ("ceil", "ceilf")

MATH_FLOOR_SYMBOLS = ("floor", "floorf")

MATH_ROUND_SYMBOLS = ("round", "roundf")

MATH_LOG2_SYMBOLS = ("log2", "log2f")

NAMED_LOCALE_MULTIBYTE_SYMBOLS = (
    "__ctype_get_mb_cur_max",
    "btowc",
    "localeconv",
    "mblen",
    "mbrlen",
    "mbrtowc",
    "mbsinit",
    "mbsrtowcs",
    "mbstowcs",
    "mbtowc",
    "setlocale",
    "wcrtomb",
    "wcsrtombs",
    "wcstombs",
    "wctob",
    "wctomb",
)
LOCALE_PROFILE_SYMBOLS = ("setlocale", "localeconv")

BOUNDED_REGEX_SYMBOLS = (
    "regcomp",
    "regexec",
    "regerror",
    "regfree",
)
LOCALE_WIDE_ICONV_SYMBOLS = ("iconv_open", "iconv", "iconv_close")
WIDE_CHARACTER_SYMBOLS = (
    "wcslen", "wcsnlen", "wcscpy", "wcsncpy", "wcpcpy", "wcpncpy",
    "wcscat", "wcsncat", "wcscmp", "wcsncmp", "wcschr", "wcsrchr",
    "wcsstr", "wcscspn", "wcsspn", "wcspbrk", "wcsxfrm", "wcscoll",
    "wcstok", "wcscasecmp", "wcsncasecmp", "wmemchr", "wmemcmp",
    "wmemcpy", "wmemmove", "wmemset", "wcwidth", "wcswidth",
    "iswalnum", "iswalpha", "iswblank", "iswcntrl", "iswdigit",
    "iswgraph", "iswlower", "iswprint", "iswpunct", "iswspace",
    "iswupper", "iswxdigit", "iswctype", "wctype", "towlower",
    "towupper", "towctrans", "wctrans",
)
WCSWCS_SYMBOLS = ("wcswcs",)
LOCALE_OBJECT_WIDE_SYMBOLS = (
    "newlocale", "freelocale", "uselocale", "duplocale", "nl_langinfo",
    "nl_langinfo_l", "iswalnum_l", "iswalpha_l", "iswblank_l",
    "iswcntrl_l", "iswdigit_l", "iswgraph_l", "iswlower_l",
    "iswprint_l", "iswpunct_l", "iswspace_l", "iswupper_l",
    "iswxdigit_l", "iswctype_l", "wctype_l", "towlower_l",
    "towupper_l", "towctrans_l", "wctrans_l", "wcscasecmp_l",
    "wcsncasecmp_l", "wcscoll_l", "wcsxfrm_l",
)
LOCALE_NARROW_SYMBOLS = (
    "isalnum_l", "isalpha_l", "isblank_l", "iscntrl_l", "isdigit_l",
    "isgraph_l", "islower_l", "isprint_l", "ispunct_l", "isspace_l",
    "isupper_l", "isxdigit_l", "tolower_l", "toupper_l", "strcasecmp",
    "strcasecmp_l", "strncasecmp", "strncasecmp_l", "strcoll",
    "strcoll_l", "strxfrm", "strxfrm_l",
)
LOCALE_CTYPE_LOCATOR_SYMBOLS = (
    "__ctype_b_loc",
    "__ctype_tolower_loc",
    "__ctype_toupper_loc",
)
LOCALE_ERROR_STRING_SYMBOLS = ("__strerror_l", "strerror_l")


class LedgerError(ValueError):
    """The parity ledger does not describe a reviewable closed contract."""


VerifiedArtifactCacheEntry = tuple[
    object,
    tuple[Mapping[str, Any], ...],
]

# A ledger pass has many named checks over the same verified-artifact lists.
# Keep only already-successful structural validation in the current pass: a
# later call, a direct helper call, and an invalid list must each validate
# independently. ContextVar keeps nested or concurrent validation isolated.
_verified_artifact_cache: ContextVar[
    dict[int, VerifiedArtifactCacheEntry] | None
] = ContextVar("x86_verified_artifact_cache", default=None)
_require_receipts: ContextVar[bool] = ContextVar("x86_require_receipts", default=True)


def native_receipt_path(receipt_path: Path) -> Path:
    """A ledger receipt path below this host's native work root.

    Ledger rows name `.work/x86_64/...`; on an AArch64 host the same receipt
    lives below `.work/aarch64/`, the harness's native work directory.
    """
    from native_arch import native_arch  # pylint: disable=import-outside-toplevel

    parts = receipt_path.parts
    if parts[:2] == (".work", "x86_64"):
        return Path(".work", native_arch()["work_name"], *parts[2:])
    return receipt_path


def _receipts_required() -> bool:
    """Whether this ledger pass must replay source-bound family receipts."""
    return _require_receipts.get()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise LedgerError(message)


def header_abi_case_scripts() -> dict[str, str]:
    cases: dict[str, str] = {}
    for line in HEADER_ABI_CASES_PATH.read_text(encoding="utf-8").splitlines():
        require(
            line.count("\t") == 1,
            f"header-abi case row is malformed: {line!r}",
        )
        case, script = line.split("\t")
        require(bool(case) and bool(script), f"header-abi case row is empty: {line!r}")
        require(case not in cases, f"duplicate header-abi case: {case}")
        require(
            script.startswith("run_") and script.endswith(".sh"),
            f"header-abi case {case} has an invalid runner: {script}",
        )
        cases[case] = script
    require(bool(cases), "header-abi case table is empty")
    require(
        len(set(cases.values())) == len(cases),
        "header-abi case table maps more than one case to a runner",
    )
    return cases


def require_header_abi_dispatch(dispatch_source: str) -> None:
    require(
        "    header-abi)" in dispatch_source,
        "header-abi is absent from the native dispatcher",
    )
    require(
        "awk -F '\\t'" in dispatch_source
        and "$1 == case_name" in dispatch_source
        and '"$ROOT_DIR/compat/x86_64/header_abi_cases.txt"' in dispatch_source,
        "header-abi dispatch does not read the case table",
    )
    require(
        'run_in_container bash "/workspace/compat/x86_64/$header_abi_runner"'
        in dispatch_source,
        "header-abi dispatch does not run the mapped runner",
    )


def require_dispatched_command(
    dispatch_source: str, command: str, location: str, expected_runner: str | None
) -> None:
    prefix = "./scripts/dev-x86_64.sh "
    require(command.startswith(prefix), f"{location}.command is not a dispatcher command")
    subcommand = command[len(prefix) :]
    if subcommand.startswith("header-abi "):
        case = subcommand[len("header-abi ") :]
        cases = header_abi_case_scripts()
        require_header_abi_dispatch(dispatch_source)
        require(
            case in cases,
            f"{location}.command names unknown header-abi case {case}",
        )
        require(
            expected_runner is not None,
            f"{location}.command must name its expected header-abi runner",
        )
        require(
            cases[case] == expected_runner,
            f"{location}.command maps {case} to {cases[case]}, expected {expected_runner}",
        )
        require(
            (ROOT / "compat" / "x86_64" / cases[case]).is_file(),
            f"{location}.command maps to missing runner {cases[case]}",
        )
        return
    require(
        f"    {subcommand})" in dispatch_source
        or f"    {subcommand}|" in dispatch_source
        or f"|{subcommand})" in dispatch_source,
        f"{location}.command is absent from the native dispatcher",
    )


def load_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise LedgerError(f"cannot load {path}: {error}") from error
    require(isinstance(data, dict), "ledger top level must be a table")
    return data


def nonempty_strings(value: Any, location: str) -> list[str]:
    require(isinstance(value, list) and value, f"{location} must be a non-empty array")
    result: list[str] = []
    for index, entry in enumerate(value):
        require(isinstance(entry, str) and entry, f"{location}[{index}] must be a non-empty string")
        result.append(entry)
    return result


def string_list(value: Any, location: str, *, allow_empty: bool = False) -> list[str]:
    """Return a string list while retaining a useful location in failures."""
    require(isinstance(value, list), f"{location} must be an array")
    require(allow_empty or bool(value), f"{location} must be a non-empty array")
    result: list[str] = []
    for index, entry in enumerate(value):
        require(isinstance(entry, str) and entry, f"{location}[{index}] must be a non-empty string")
        result.append(entry)
    return result


def repository_path(path_text: str, location: str) -> Path:
    require(isinstance(path_text, str) and path_text, f"{location} is empty")
    path = Path(path_text)
    require(not path.is_absolute(), f"{location} must be repository-relative: {path_text}")
    resolved = (ROOT / path).resolve()
    try:
        resolved.relative_to(ROOT)
    except ValueError as error:
        raise LedgerError(f"{location} escapes the repository: {path_text}") from error
    require(resolved.exists(), f"{location} does not exist: {path_text}")
    return resolved


def direct_project_headers(source: Path) -> set[str]:
    """Return explicit angle-bracket includes from one C or C++ probe source."""
    headers: set[str] = set()
    for line in source.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped.startswith("#include <"):
            continue
        header = stripped.removeprefix("#include <").split(">", maxsplit=1)[0]
        if header:
            headers.add(f"include/{header}")
    return headers


def validate_header_layout_manifest(
    family: Mapping[str, Any], manifest: Mapping[str, Any]
) -> dict[str, Any]:
    """Keep selected native header evidence explicit without promoting it.

    The manifest is intentionally an index of direct probe includes only. It
    is not a transitive-include inventory or an assertion that an installed
    header, archive, or runtime is complete.
    """
    require(isinstance(manifest, Mapping), "header-layout manifest must be a table")
    expected_manifest_keys = {
        "schema",
        "family",
        "target",
        "platform",
        "kernel_msrv",
        "status",
        "oracle",
        "policy",
        "probe",
    }
    require(
        set(manifest) == expected_manifest_keys,
        "header-layout manifest top-level keys drifted",
    )
    require(
        manifest["schema"] == EXPECTED_HEADER_LAYOUT_SCHEMA,
        "unexpected header-layout manifest schema",
    )
    require(manifest["family"] == "libc.headers-layouts", "header-layout manifest family drifted")
    require(manifest["target"] == EXPECTED_TARGET, "header-layout manifest target drifted")
    require(manifest["platform"] == EXPECTED_PLATFORM, "header-layout manifest platform drifted")
    require(
        manifest["kernel_msrv"] == EXPECTED_KERNEL_MSRV,
        "header-layout manifest kernel MSRV drifted",
    )
    require(manifest["status"] == "planned", "header-layout manifest must remain planned")
    require(manifest["oracle"] == "Pinned musl 1.2.6", "header-layout manifest oracle drifted")

    policy = manifest["policy"]
    require(isinstance(policy, Mapping), "header-layout manifest policy must be a table")
    require(
        dict(policy)
        == {
            "native_execution_only": True,
            "project_headers_first": True,
            "direct_header_inventory": True,
            "transitive_include_closure": False,
            "aggregate_family_completion": False,
            "public_support": False,
        },
        "header-layout manifest policy drifted",
    )

    require(
        family.get("status") == "foundation-verified",
        "libc.headers-layouts must be foundation-verified while its direct manifest remains partial",
    )
    require(
        family.get("capabilities") == [],
        "libc.headers-layouts manifest must not claim baseline capabilities",
    )
    manifest_path = repository_path(
        str(family.get("header_manifest", "")),
        "family[libc.headers-layouts].header_manifest",
    )
    require(
        manifest_path == HEADER_LAYOUT_MANIFEST_PATH,
        "libc.headers-layouts must use the checked-in header-layout manifest",
    )
    source_owners = nonempty_strings(
        family["source_owners"], "family[libc.headers-layouts].source_owners"
    )
    require(
        "compat/x86_64/headers-layouts.toml" in source_owners,
        "libc.headers-layouts must own its header-layout manifest",
    )
    require(
        "include" not in source_owners,
        "libc.headers-layouts must not hide header scope behind the include directory",
    )

    evidence = family["native_evidence"]
    assert isinstance(evidence, list)
    dispatch_source = (ROOT / "scripts" / "dev-x86_64.sh").read_text(encoding="utf-8")
    require(
        tuple(EXPECTED_HEADER_LAYOUT_SOURCES) == tuple(EXPECTED_HEADER_LAYOUT_PROBES),
        "header-layout validator source roster drifted",
    )
    probes = manifest["probe"]
    require(isinstance(probes, list) and probes, "header-layout manifest probe must be a non-empty array")
    require(
        len(probes) == len(EXPECTED_HEADER_LAYOUT_PROBES),
        "header-layout manifest probe count drifted",
    )

    probe_ids: list[str] = []
    for index, entry in enumerate(probes):
        location = f"header-layout manifest probe[{index}]"
        require(isinstance(entry, Mapping), f"{location} must be a table")
        require(
            set(entry) == {"id", "command", "state", "kind", "sources", "headers"},
            f"{location} keys drifted",
        )
        identifier = entry["id"]
        require(isinstance(identifier, str) and identifier, f"{location}.id is empty")
        require(
            identifier == identifier.lower()
            and not identifier.startswith("-")
            and not identifier.endswith("-")
            and all(character in "abcdefghijklmnopqrstuvwxyz0123456789-" for character in identifier),
            f"{location}.id must be lowercase kebab-case",
        )
        require(identifier in EXPECTED_HEADER_LAYOUT_PROBES, f"{location}.id is not a selected header gate")
        command = entry["command"]
        require(isinstance(command, str) and command, f"{location}.command is empty")
        require(
            command == EXPECTED_HEADER_LAYOUT_PROBES[identifier],
            f"{location}.command drifted from its selected header gate",
        )
        require(entry["state"] == "required", f"{location}.state must remain required")
        expected_kind = (
            "macro-runtime"
            if identifier in {"math-complex", "socket"}
            else "compile-only"
        )
        require(entry["kind"] == expected_kind, f"{location}.kind drifted")

        source_names = nonempty_strings(entry["sources"], f"{location}.sources")
        require(
            len(source_names) == len(set(source_names)),
            f"{location}.sources contains a duplicate",
        )
        require(
            tuple(source_names) == EXPECTED_HEADER_LAYOUT_SOURCES[identifier],
            f"{location}.sources drifted from its selected header gate",
        )
        source_paths: list[Path] = []
        for source_index, source_name in enumerate(source_names):
            source_path = repository_path(source_name, f"{location}.sources[{source_index}]")
            require(source_path.is_file(), f"{location}.sources[{source_index}] is not a file")
            require(
                source_name.startswith("compat/x86_64/"),
                f"{location}.sources[{source_index}] must stay in compat/x86_64",
            )
            require(
                source_name in source_owners,
                f"{location}.sources[{source_index}] is not a family source owner",
            )
            source_paths.append(source_path)
        c_sources = [path for path in source_paths if path.suffix in {".c", ".cpp"}]
        runner_sources = [path for path in source_paths if path.suffix == ".sh"]
        require(c_sources, f"{location}.sources must include a C or C++ probe")
        require(len(runner_sources) == 1, f"{location}.sources must include exactly one runner")

        header_names = nonempty_strings(entry["headers"], f"{location}.headers")
        require(
            len(header_names) == len(set(header_names)),
            f"{location}.headers contains a duplicate",
        )
        for header_index, header_name in enumerate(header_names):
            header_path = repository_path(header_name, f"{location}.headers[{header_index}]")
            require(header_path.is_file(), f"{location}.headers[{header_index}] is not a file")
            require(
                header_name.startswith("include/") and header_name.endswith(".h"),
                f"{location}.headers[{header_index}] must be an installed header",
            )
            require(
                header_name in source_owners,
                f"{location}.headers[{header_index}] is not a family source owner",
            )
        direct_headers = set().union(*(direct_project_headers(path) for path in c_sources))
        require(
            set(header_names) == direct_headers,
            f"{location}.headers must exactly match its direct C/C++ includes",
        )

        evidence_matches = [
            record
            for record in evidence
            if isinstance(record, Mapping) and record.get("command") == command
        ]
        require(
            len(evidence_matches) == 1 and evidence_matches[0].get("state") == "required",
            f"{location}.command must map to one required family evidence record",
        )
        require_dispatched_command(
            dispatch_source, command, location, runner_sources[0].name
        )
        probe_ids.append(identifier)

    require(
        tuple(probe_ids) == tuple(EXPECTED_HEADER_LAYOUT_PROBES),
        "header-layout manifest probe order or roster drifted",
    )
    return {"probe_count": len(probe_ids)}


def static_c_abi_export_names(path: Path) -> list[str]:
    """Load the selected static C export ratchet without treating it as ABI closure."""
    text = path.read_text(encoding="utf-8")
    require(text.endswith("\n"), "static C ABI export contract must end with a newline")
    names = [
        line
        for line in text.splitlines()
        if line and not line.startswith("#")
    ]
    require(names, "static C ABI export contract must name at least one symbol")
    require(names == sorted(names), "static C ABI export contract must remain ASCII-sorted")
    require(len(names) == len(set(names)), "static C ABI export contract has a duplicate symbol")
    for index, name in enumerate(names):
        require(
            all(character.isascii() and (character.isalnum() or character == "_") for character in name),
            f"static C ABI export contract symbol {index} is invalid",
        )
    return names


def validate_feature_archive_roster(
    data: Mapping[str, Any], verified_records: Mapping[str, Mapping[str, Any]]
) -> dict[str, int]:
    """Bind every x86 Cargo feature profile to its explicit archive evidence."""

    try:
        rows = parse_feature_archive_roster(
            data.get("feature_archive"), load_cargo_x86_features()
        )
        return validate_ledger_bindings(
            rows,
            static_exports=static_c_abi_export_names(STATIC_C_ABI_EXPORTS_PATH),
            verified_records=verified_records,
            dispatcher_path=X86_64_DISPATCHER_PATH,
        )
    except FeatureArchiveRosterError as error:
        raise LedgerError(str(error)) from error


def require_public_header_surface_artifact(family: Mapping[str, Any]) -> int:
    """Keep the all-public-header consumability inventory honest and bounded.

    This artifact deliberately proves only project-header-first C11+GNU
    consumption against the pinned musl header tree. Its checked-in inventory
    prevents a future musl/header change from silently shrinking the surface.
    The legacy runner deliberately omits the declared Linux 5.10 UAPI root,
    so its three report records identify that runner boundary rather than a
    missing input in the current evidence image; neither those records nor
    candidate-only headers imply ABI or runtime parity.
    """

    artifacts = require_verified_artifacts(
        family.get("verified_artifact"),
        "family[libc.headers-layouts].verified_artifact",
        family.get("status", ""),
    )
    matching = [
        entry for entry in artifacts if entry.get("id") == "public-header-c-consumability"
    ]
    require(
        len(matching) == 1,
        "libc.headers-layouts must contain exactly one public-header-c-consumability artifact",
    )
    artifact = matching[0]
    owners = nonempty_strings(
        artifact["source_owners"],
        "public-header-c-consumability.source_owners",
    )
    for owner in (
        "compat/x86_64/public_headers.txt",
        "compat/x86_64/run_public_header_surface.sh",
    ):
        require(owner in owners, f"public-header-c-consumability omits {owner}")

    evidence = artifact["native_evidence"]
    assert isinstance(evidence, list)
    require(
        [entry["command"] for entry in evidence]
        == ["./scripts/dev-x86_64.sh public-header-surface"],
        "public-header-c-consumability must use the closed public-header-surface command",
    )
    dispatch_source = (ROOT / "scripts" / "dev-x86_64.sh").read_text(encoding="utf-8")
    require(
        "public-header-surface)" in dispatch_source,
        "public-header-surface is absent from the native dispatcher",
    )

    require(
        PUBLIC_HEADER_INVENTORY_PATH.is_file(),
        "checked-in x86 public-header inventory is missing",
    )
    inventory_text = PUBLIC_HEADER_INVENTORY_PATH.read_text(encoding="utf-8")
    names = inventory_text.splitlines()
    require(inventory_text.endswith("\n"), "public-header inventory must end with a newline")
    require(names == sorted(names), "public-header inventory must be sorted")
    require(len(names) == len(set(names)), "public-header inventory contains a duplicate")
    for index, name in enumerate(names):
        require(
            name
            and name.endswith(".h")
            and not name.startswith("/")
            and ".." not in name.split("/"),
            f"public-header inventory entry {index} is invalid",
        )
        require(not name.startswith("bits/"), "public-header inventory must exclude musl private bits")
    candidate_include = ROOT / "include"
    candidate_names = sorted(
        path.relative_to(candidate_include).as_posix()
        for path in candidate_include.rglob("*.h")
        if path.is_file()
        and not path.is_symlink()
        and "bits" not in path.relative_to(candidate_include).parts
    )
    require(
        set(names) - set(candidate_names) == public_surface_exclusions().headers,
        "project public-header tree is missing a pinned inventory entry that is not a recorded exclusion",
    )
    require(
        set(candidate_names) - set(names) == EXPECTED_PUBLIC_HEADER_CANDIDATE_ONLY,
        "project candidate-only public-header set drifted",
    )

    require(
        PUBLIC_HEADER_SURFACE_RUNNER_PATH.is_file(),
        "public-header consumability runner is missing",
    )
    runner = PUBLIC_HEADER_SURFACE_RUNNER_PATH.read_text(encoding="utf-8")
    for header, uapi_header in EXPECTED_PUBLIC_HEADER_UAPI_GAPS.items():
        require(
            header in runner and uapi_header in runner,
            f"public-header runner omits recorded UAPI limitation {header} -> {uapi_header}",
        )
    for header in EXPECTED_PUBLIC_HEADER_CANDIDATE_ONLY:
        require(
            header not in names,
            f"candidate-only x86 header unexpectedly entered pinned inventory: {header}",
        )
    return len(names)


def require_posix_native_profile_companions(family: Mapping[str, Any]) -> None:
    """Keep the aggregate's finite companion and source contracts explicit."""

    owners = set(family["source_owners"])
    for owner in (
        "compat/x86_64/native-strptime-reference/strptime.c",
        "compat/x86_64/native-strptime-reference/COPYRIGHT",
        "compat/x86_64/native-strptime-reference/README.md",
        "compat/x86_64/atomic_addressable_abi_dynamic_main.c",
        "compat/x86_64/run_owned_atomic_addressable_profile.sh",
        "compat/x86_64/owned_atomic_addressable_profile.py",
        "compat/x86_64/owned-atomic-addressable-profile.md",
        "compat/x86_64/tests/test_owned_atomic_addressable_profile.py",
        "compat/x86_64/tests/test_owned_atomic_addressable_profile_dispatch.py",
        "compat/x86_64/tests/test_owned_posix_native_dispatch.py",
        "compat/x86_64/tests/test_dynamic_loader_dispatch.py",
        "scripts/dev-x86_64.sh",
    ):
        require(owner in owners, f"libc.posix-runtime must own {owner}")
    evidence = family["native_evidence"]
    require(
        isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], Mapping)
        and evidence[0].get("state")
            == ("required" if family.get("status") == "planned" else "verified")
        and evidence[0].get("command") == "./scripts/dev-x86_64.sh owned-posix-native --family-execution FILE --atomic-addressable-profile FILE --output NEW_DIR",
        "libc.posix-runtime must use the finite native profile command",
    )
    require(
        isinstance(evidence[0].get("scope"), str) and evidence[0]["scope"].strip(),
        "libc.posix-runtime native evidence needs a scope",
    )
    execution = (ROOT / "compat" / "x86_64" / "owned_posix_native_execution.py").read_text(encoding="utf-8")
    require(
        "--atomic-addressable-profile" in execution
        and "atomic_addressable_profile" in execution,
        "libc.posix-runtime finite atomic profile collector is incomplete",
    )


def require_posix_runtime_family_admission(family: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Admit POSIX only from a current physical aggregate-and-matrix receipt.

    The 97 older POSIX artifact checks below intentionally remain narrow leaf
    ratchets. They may stop requiring a planned owner only after this receipt
    reconstructs all nine frozen capabilities and all 149 spellings from the
    same current source. A changed status or a hand-written evidence state is
    never a substitute for that proof.
    """
    require(family.get("id") == "libc.posix-runtime", "wrong family for POSIX runtime admission")
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "POSIX runtime admission family status is invalid")
    evidence = family.get("native_evidence")
    require(isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], Mapping),
            "POSIX runtime admission evidence roster differs")
    if status == "planned":
        require("receipt" not in evidence[0], "planned POSIX runtime must not attach a family admission receipt")
        return None

    receipt_value = evidence[0].get("receipt")
    require(isinstance(receipt_value, str) and receipt_value,
            "foundation-verified libc.posix-runtime needs a family admission receipt")
    receipt_path = Path(receipt_value)
    require(not receipt_path.is_absolute() and ".." not in receipt_path.parts,
            "POSIX family admission receipt must be checkout-relative")
    physical = ROOT / native_receipt_path(receipt_path)
    if not _receipts_required():
        return {}
    require(physical.is_file() and not physical.is_symlink() and physical.resolve() == physical
            and physical.is_relative_to(ROOT / ".work"),
            "POSIX family admission receipt must be a physical checkout .work file")
    try:
        import owned_posix_native_execution as posix_native

        admission = posix_native.validate_admission_receipt(ROOT, physical)
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise LedgerError(f"POSIX family admission receipt rejected: {error}") from error
    require(
        admission.get("schema") == posix_native.ADMISSION_SCHEMA
        and admission.get("status") == "family-admission-verified"
        and admission.get("family") == "libc.posix-runtime"
        and admission.get("family_completion") is True
        and admission.get("native_aggregate_complete") is True
        and admission.get("campaign_complete") is False
        and admission.get("promotion_ready") is False
        and admission.get("public_support") is False,
        "POSIX family admission completion boundary differs",
    )
    proof = admission.get("proof")
    require(isinstance(proof, Mapping)
            and proof.get("capability_count") == 9
            and proof.get("symbol_count") == 149
            and proof.get("static_spelling_cell_count") == 894
            and proof.get("dynamic_spelling_cell_count") == 1788,
            "POSIX family admission frozen capability/spelling proof differs")
    return admission


def posix_runtime_private_artifact_view(
    family: Mapping[str, Any], admission: Mapping[str, Any] | None
) -> Mapping[str, Any]:
    """Keep legacy leaf ratchets narrow until the complete family is admitted."""
    if family.get("status") == "planned":
        require(admission is None, "planned POSIX runtime cannot have an admission receipt")
        return family
    if not _receipts_required():
        view = dict(family)
        view["status"] = "planned"
        return view
    require(admission is not None, "POSIX runtime leaf ratchets need actual family admission")
    # Existing leaf validators correctly reject an isolated artifact as a
    # promotion. Their ``planned`` check is a local non-promotion boundary,
    # not a claim that an independently reconstructed full-family receipt is
    # absent. Preserve the source data and substitute only that local view.
    view = dict(family)
    view["status"] = "planned"
    return view


def same_source_seal(left: object, right: object) -> bool:
    """Compare product identity while retaining all non-revision seal fields."""
    import source_seal

    if not all(isinstance(value, Mapping) and isinstance(value.get("revision"), str)
               and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", value["revision"]) is not None
               for value in (left, right)):
        return False
    return source_seal.same_product(left, right) and source_seal.same_evidence(left, right)


def require_pthread_runtime_family_admission(
    family: Mapping[str, Any],
    posix_family: Mapping[str, Any],
    posix_admission: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    """Admit pthread only from the current POSIX admission and family receipt."""
    require(family.get("id") == "libc.pthread-tls", "wrong family for pthread/TLS admission")
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "pthread/TLS admission family status is invalid")
    evidence, _ = evidence_records(
        family.get("native_evidence"), "family[libc.pthread-tls].native_evidence",
        unique_commands=True,
    )
    expected_commands = (
        "./scripts/dev-x86_64.sh libc-atomic",
        "./scripts/dev-x86_64.sh libc-clone-raw",
        "./scripts/dev-x86_64.sh owned-pthread-family --family-execution FILE --output NEW_DIR",
    )
    require(tuple(entry["command"] for entry in evidence) == expected_commands,
            "pthread/TLS native evidence command roster differs")
    expected_scopes = (
        "Source-only native x86 i32 atomic helper instruction/behavior proof; it does not select crabc-libc or complete pthread/TLS parity.",
        "Source-only pinned-musl x86 process-clone machine-boundary proof for SIGCHLD callback/stack/exit behavior; it has no public clone, pthread, or TLS claim.",
        "The installed pthread/TLS component consumes a validated POSIX matrix and replays the exact finite six-static/twelve-dynamic roster. It retains one supplied-product C11/TLS/synchronization composition with pinned-musl comparison plus reused matrix and dynamic-qualification receipts. It is required component evidence only: it does not admit family completion, promotion, or public x86 support.",
    )
    require(tuple(entry["scope"] for entry in evidence) == expected_scopes,
            "pthread/TLS native evidence scope differs")

    if status == "planned":
        require(posix_admission is None or posix_family.get("status") == "foundation-verified",
                "planned pthread/TLS cannot consume an unadmitted POSIX family")
        require("receipt" not in evidence[2],
                "planned pthread/TLS must not attach a component receipt")
        return None

    require(status == "foundation-verified", "pthread/TLS family status is unsupported")
    require(posix_family.get("status") == "foundation-verified" and posix_admission is not None,
            "pthread/TLS foundation requires admitted libc.posix-runtime")
    require(all(entry.get("state") == "verified" for entry in evidence),
            "foundation-verified pthread/TLS requires every native evidence gate")
    receipt_value = evidence[2].get("receipt")
    require(isinstance(receipt_value, str) and receipt_value,
            "foundation-verified pthread/TLS needs its component receipt")
    receipt_path = Path(receipt_value)
    require(not receipt_path.is_absolute() and ".." not in receipt_path.parts,
            "pthread/TLS component receipt must be checkout-relative")
    physical = ROOT / native_receipt_path(receipt_path)
    if not _receipts_required():
        return {}
    require(physical.is_file() and not physical.is_symlink() and physical.resolve() == physical
            and physical.is_relative_to(ROOT / ".work"),
            "pthread/TLS component receipt must be a physical checkout .work file")
    try:
        import owned_pthread_family as pthread_family

        admission = pthread_family.validate_receipt(ROOT, physical)
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise LedgerError(f"pthread/TLS component receipt rejected: {error}") from error

    require(admission.get("schema") == "crabc.x86_64-owned-pthread-family/v1"
            and admission.get("status") == "installed-behavior-component-verified"
            and admission.get("family") == "libc.pthread-tls"
            and admission.get("component_complete") is True
            and admission.get("family_completion") is False
            and admission.get("promotion_ready") is False
            and admission.get("public_support") is False,
            "pthread/TLS component receipt completion boundary differs")
    inputs = admission.get("inputs")
    posix_inputs = posix_admission.get("inputs")
    require(isinstance(inputs, Mapping) and isinstance(posix_inputs, Mapping)
            and same_source_seal(inputs.get("source"), posix_inputs.get("source"))
            and inputs.get("family_execution") == posix_inputs.get("family_execution"),
            "pthread/TLS component and POSIX admission must share source and matrix")
    return admission


def pthread_runtime_private_artifact_view(
    family: Mapping[str, Any], admission: Mapping[str, Any] | None
) -> Mapping[str, Any]:
    """Keep verified pthread leaves private after family admission."""
    if family.get("status") == "planned":
        require(admission is None, "planned pthread/TLS cannot have family admission")
        return family
    if not _receipts_required():
        view = dict(family)
        view["status"] = "planned"
        return view
    require(admission is not None, "pthread/TLS leaf ratchets need actual family admission")
    # Each leaf remains deliberately narrower than its owning family. Its
    # planned-status guard is local to that boundary, not a claim that the
    # full installed-product family receipt is absent.
    view = dict(family)
    view["status"] = "planned"
    return view


RESOLVER_FAMILY_COMMANDS = (
    "./scripts/dev-x86_64.sh owned-resolver-network",
    "./scripts/dev-x86_64.sh owned-resolver-cancellation",
    "./scripts/dev-x86_64.sh owned-resolver-family --static-preparation FILE --dynamic-qualification FILE --output NEW_DIR",
)
RESOLVER_FAMILY_SCOPE = (
    "One supplied current static-preparation/dynamic-qualification cohort executes every libc.resolver "
    "behavior component: controlled-network A/AAAA/CNAME, negative and malformed replies, search, "
    "timeout/retry/server failover and UDP/TCP fallback; classic and modern host/service lookup, errors, "
    "result lifetime, threads and fork; public resolver state and alias bodies; cancellation and descriptor "
    "retirement; and the fixed musl protocol table, through static ET_EXEC/static PIE and dynamic PIE/non-PIE "
    "kernel/direct entry. The retained assessment replays every public reader and joins their product roots "
    "to that one cohort. It admits family evidence only: promotion and public x86 support remain separate."
)


def require_resolver_family_admission(
    family: Mapping[str, Any],
    posix_family: Mapping[str, Any],
    posix_admission: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    """Admit libc.resolver only from a complete assessment on the POSIX cohort.

    The component commands remain development and qualification-chain entry
    points. Only the family command's retained assessment names one current
    product cohort for every reader; the admitted POSIX matrix must have used
    exactly the same static-preparation and dynamic-qualification receipts.
    """
    require(family.get("id") == "libc.resolver", "wrong family for resolver admission")
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "resolver admission family status is invalid")
    evidence, _ = evidence_records(
        family.get("native_evidence"), "family[libc.resolver].native_evidence",
        unique_commands=True,
    )
    require(tuple(entry["command"] for entry in evidence) == RESOLVER_FAMILY_COMMANDS,
            "resolver native evidence command roster differs")
    require(evidence[2]["scope"] == RESOLVER_FAMILY_SCOPE, "resolver family evidence scope differs")

    if status == "planned":
        require("receipt" not in evidence[2], "planned libc.resolver must not attach a family assessment")
        return None

    require(posix_family.get("status") == "foundation-verified" and posix_admission is not None,
            "resolver foundation requires admitted libc.posix-runtime")
    require(all(entry.get("state") == "verified" for entry in evidence),
            "foundation-verified libc.resolver requires every native evidence gate")
    receipt_value = evidence[2].get("receipt")
    require(isinstance(receipt_value, str) and receipt_value,
            "foundation-verified libc.resolver needs its family assessment")
    receipt_path = Path(receipt_value)
    require(not receipt_path.is_absolute() and ".." not in receipt_path.parts,
            "resolver family assessment must be checkout-relative")
    physical = ROOT / native_receipt_path(receipt_path)
    if not _receipts_required():
        return {}
    require(physical.is_file() and not physical.is_symlink() and physical.resolve() == physical
            and physical.is_relative_to(ROOT / ".work"),
            "resolver family assessment must be a physical checkout .work file")
    try:
        import owned_resolver_family as resolver_family

        admission = resolver_family.admission_facts(ROOT, physical)
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise LedgerError(f"resolver family assessment rejected: {error}") from error
    require_posix_cohort_admission("resolver family", admission, posix_admission)
    return admission


def require_posix_cohort_admission(
    label: str, admission: Mapping[str, Any], posix_admission: Mapping[str, Any]
) -> None:
    """Require a family assessment to use the admitted POSIX matrix's cohort.

    Source seals must identify the same product and agree on all other fields;
    static-preparation/dynamic-qualification receipts must be the same ones
    the admitted `libc.posix-runtime` matrix consumed.
    """
    inputs = posix_admission.get("inputs")
    require(isinstance(inputs, Mapping) and same_source_seal(inputs.get("source"), admission.get("source")),
            f"{label} and POSIX admission must share current source")
    matrix_identity = inputs.get("family_execution")
    require(isinstance(matrix_identity, Mapping) and isinstance(matrix_identity.get("path"), str),
            "POSIX admission family matrix identity differs")
    matrix_path = ROOT / matrix_identity["path"]
    try:
        matrix_bytes = matrix_path.read_bytes()
        matrix = json.loads(matrix_bytes)
    except (OSError, ValueError) as error:
        raise LedgerError(f"POSIX family matrix is unreadable for {label} admission: {error}") from error
    require(hashlib.sha256(matrix_bytes).hexdigest() == matrix_identity.get("sha256"),
            "POSIX family matrix changed after admission")
    matrix_inputs = matrix.get("inputs") if isinstance(matrix, Mapping) else None
    require(isinstance(matrix_inputs, Mapping), "POSIX family matrix inputs differ")
    for name in ("static_preparation", "dynamic_qualification"):
        family_record, posix_record = admission.get(name), matrix_inputs.get(name)
        require(isinstance(family_record, Mapping) and isinstance(posix_record, Mapping)
                and family_record.get("path") == posix_record.get("path")
                and family_record.get("sha256") == posix_record.get("sha256"),
                f"{label} and POSIX matrix must share the {name} receipt")


def resolver_private_artifact_view(
    family: Mapping[str, Any], admission: Mapping[str, Any] | None
) -> Mapping[str, Any]:
    """Keep verified resolver leaves private after family admission."""
    if family.get("status") == "planned":
        require(admission is None, "planned libc.resolver cannot have family admission")
        return family
    if not _receipts_required():
        view = dict(family)
        view["status"] = "planned"
        return view
    require(admission is not None, "resolver leaf ratchets need actual family admission")
    # Each static C leaf stays narrower than the admitted family. Its local
    # planned-status guard rejects leaf promotion, not the family receipt.
    view = dict(family)
    view["status"] = "planned"
    return view


C_ABI_COMPAT_FAMILY_COMMAND = (
    "./scripts/dev-x86_64.sh owned-c-abi-compat-family --static-preparation FILE "
    "--dynamic-qualification FILE --output NEW_DIR"
)

TEXT_MATH_LOCALE_STDIO_FAMILY_COMMAND = (
    "./scripts/dev-x86_64.sh owned-text-math-locale-stdio-family assemble "
    "--family-execution FILE --pthread-family FILE --report COMPONENT:PAIR=FILE ... "
    "--output NEW_DIR"
)


def require_text_math_locale_stdio_family_admission(
    family: Mapping[str, Any],
    posix_family: Mapping[str, Any],
    posix_admission: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    """Admit complete installed text behavior from one physical POSIX cohort."""
    require(family.get("id") == "libc.text-math-locale-stdio", "wrong text family for admission")
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "text family admission status is invalid")
    evidence, _ = evidence_records(
        family.get("native_evidence"), "family[libc.text-math-locale-stdio].native_evidence",
        unique_commands=True,
    )
    rows = [entry for entry in evidence if entry["command"] == TEXT_MATH_LOCALE_STDIO_FAMILY_COMMAND]
    require(len(rows) == 1, "text family must name its installed family execution command")
    row = rows[0]
    if status == "planned":
        require("receipt" not in row, "planned text family must not attach a family receipt")
        return None

    require(posix_family.get("status") == "foundation-verified" and posix_admission is not None,
            "text family foundation requires admitted libc.posix-runtime")
    require(all(entry.get("state") == "verified" for entry in evidence),
            "foundation-verified text family requires every native evidence gate")
    receipt_value = row.get("receipt")
    require(isinstance(receipt_value, str) and receipt_value,
            "foundation-verified text family needs its family receipt")
    receipt_path = Path(receipt_value)
    require(not receipt_path.is_absolute() and ".." not in receipt_path.parts,
            "text family receipt must be checkout-relative")
    physical = ROOT / native_receipt_path(receipt_path)
    if not _receipts_required():
        return {}
    require(physical.is_file() and not physical.is_symlink() and physical.resolve() == physical
            and physical.is_relative_to(ROOT / ".work"),
            "text family receipt must be a physical checkout .work file")
    try:
        import owned_text_math_locale_stdio_family as text_family

        admission = text_family.admission_facts(ROOT, native_receipt_path(receipt_path))
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise LedgerError(f"text family receipt rejected: {error}") from error
    require_posix_cohort_admission("text family", admission, posix_admission)
    return admission


def text_math_locale_stdio_private_artifact_view(
    family: Mapping[str, Any], admission: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Keep bounded leaf evidence private after complete family admission."""
    if family.get("status") == "planned":
        require(admission is None, "planned text family cannot have admission")
        return family
    if not _receipts_required():
        view = dict(family)
        view["status"] = "planned"
        return view
    require(admission is not None, "text family leaves need actual family admission")
    view = dict(family)
    view["status"] = "planned"
    return view


def require_c_abi_compat_family_admission(
    family: Mapping[str, Any],
    posix_family: Mapping[str, Any],
    posix_admission: Mapping[str, Any] | None,
) -> Mapping[str, Any] | None:
    """Admit libc.c-abi-compat only from a complete assessment on the POSIX cohort.

    The family command's retained assessment runs every component against one
    current product cohort; the admitted POSIX matrix must have used exactly
    the same static-preparation and dynamic-qualification receipts.
    """
    require(family.get("id") == "libc.c-abi-compat", "wrong family for c-abi-compat admission")
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "c-abi-compat admission family status is invalid")
    evidence, _ = evidence_records(
        family.get("native_evidence"), "family[libc.c-abi-compat].native_evidence",
        unique_commands=True,
    )
    rows = [entry for entry in evidence if entry["command"] == C_ABI_COMPAT_FAMILY_COMMAND]
    require(len(rows) == 1, "libc.c-abi-compat must name its family execution command")
    row = rows[0]
    if status == "planned":
        require("receipt" not in row, "planned libc.c-abi-compat must not attach a family assessment")
        return None

    require(posix_family.get("status") == "foundation-verified" and posix_admission is not None,
            "c-abi-compat foundation requires admitted libc.posix-runtime")
    require(all(entry.get("state") == "verified" for entry in evidence),
            "foundation-verified libc.c-abi-compat requires every native evidence gate")
    receipt_value = row.get("receipt")
    require(isinstance(receipt_value, str) and receipt_value,
            "foundation-verified libc.c-abi-compat needs its family assessment")
    receipt_path = Path(receipt_value)
    require(not receipt_path.is_absolute() and ".." not in receipt_path.parts,
            "c-abi-compat family assessment must be checkout-relative")
    physical = ROOT / native_receipt_path(receipt_path)
    if not _receipts_required():
        return {}
    require(physical.is_file() and not physical.is_symlink() and physical.resolve() == physical
            and physical.is_relative_to(ROOT / ".work"),
            "c-abi-compat family assessment must be a physical checkout .work file")
    try:
        import owned_c_abi_compat_family as c_abi_family

        admission = c_abi_family.admission_facts(ROOT, native_receipt_path(receipt_path))
    except (RuntimeError, OSError, ValueError, TypeError) as error:
        raise LedgerError(f"c-abi-compat family assessment rejected: {error}") from error
    require_posix_cohort_admission("c-abi-compat family", admission, posix_admission)
    return admission


def require_ctype_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep ctype declarations and fast/legacy macros below runtime selection."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi ctype"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one ctype-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl C/C++",
                "fourteen ordinary ctype declarations",
                "C-only `__isspace` inline",
                "exact `isalpha`/`isdigit`/`islower`/`isupper`/`isprint`/`isgraph`/`isspace`",
                "all C feature profiles",
                "C++-hidden",
                "C-only exact `isascii` macro",
                "`toascii` declaration",
                "exact bitwise `_tolower`/`_toupper`",
                "POSIX/XOPEN/GNU/BSD C-visible",
                "strict-C-hidden",
                "compiler-native C++17",
                "archive linkage",
                "C-locale runtime behavior",
                "header-family completion",
                "public support",
            )
        ),
        "libc.headers-layouts ctype-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/ctype.h",
        "compat/x86_64/ctype_header_abi_probe.c",
        "compat/x86_64/ctype_header_abi_probe.cpp",
        "compat/x86_64/run_ctype_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts ctype-header-abi source owners omit {owner}",
        )


def require_socket_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep netinet macro evidence separate from socket runtime selection."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi socket"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one socket-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl C/C++",
                "IPv4/IPv6 address-equality/classification",
                "`__ARE_4_EQUAL`/`IN6_ARE_ADDR_EQUAL`",
                "`IN_CLASSA`/`IN_CLASSB`/`IN_CLASSC`/`IN_CLASSD`/`IN_MULTICAST`/`IN_EXPERIMENTAL`/`IN_BADCLASS`",
                "GNU/BSD `IP_MSFILTER_SIZE`/`GROUP_FILTER_SIZE`",
                "socket membership",
                "packet I/O",
                "socket options",
                "vectored/ancillary messages",
                "address conversion",
                "resolver/netdb",
                "C networking runtime behavior",
            )
        ),
        "libc.headers-layouts socket-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/netinet/in.h",
        "compat/x86_64/socket_header_abi_probe.c",
        "compat/x86_64/socket_header_abi_probe.cpp",
        "compat/x86_64/socket_header_ipv6_macro_probe.c",
        "compat/x86_64/run_socket_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts socket-header-abi source owners omit {owner}",
        )


def require_tcp_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep TCP declaration/layout evidence below transport-runtime selection."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi tcp"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one tcp-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl seven-profile C/C++",
                "`<netinet/tcp.h>`",
                "unconditional TCP option/state and netlink vocabulary",
                "GNU/BSD option-parser constants",
                "`tcp_seq`",
                "`struct tcphdr` 20-byte/align-4 legacy layout",
                "GNU-only `tcp_info`",
                "`tcp_md5sig`",
                "`tcp_diag_md5sig`",
                "`tcp_repair_window`",
                "`tcp_zerocopy_receive`",
                "anonymous GNU `tcphdr` aliases",
                "archive linkage",
                "TCP socket-option behavior",
                "TCP transport behavior",
                "socket runtime behavior",
                "installed-header completion",
                "family completion",
                "public x86 support",
            )
        ),
        "libc.headers-layouts tcp-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/netinet/tcp.h",
        "compat/x86_64/tcp_header_abi_probe.c",
        "compat/x86_64/tcp_header_abi_probe.cpp",
        "compat/x86_64/run_tcp_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts tcp-header-abi source owners omit {owner}",
        )


def require_stddef_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep shared stddef declaration evidence below header completion."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi stddef"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one stddef-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl seven-profile C/C++",
                "`<stddef.h>`",
                "`_STDDEF_H`",
                "`NULL`",
                "`__NEED_ptrdiff_t`/`__NEED_size_t`/`__NEED_wchar_t`/`__NEED_max_align_t`",
                "`bits/alltypes.h`",
                "LP64 `size_t`/`ptrdiff_t`/`wchar_t`",
                "`max_align_t`",
                "`offsetof`",
                "archive linkage",
                "allocation behavior",
                "installed-header completion",
                "family completion",
                "public x86 support",
            )
        ),
        "libc.headers-layouts stddef-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/stddef.h",
        "compat/x86_64/stddef_header_abi_probe.c",
        "compat/x86_64/stddef_header_abi_probe.cpp",
        "compat/x86_64/run_stddef_header_abi.sh",
        "compat/x86_64/tests/test_stddef_header_abi.py",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts stddef-header-abi source owners omit {owner}",
        )


def require_socket_messages_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep ancillary traversal macros inside the bounded message header gate."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command")
        == "./scripts/dev-x86_64.sh header-abi socket-messages"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one socket-messages-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl POSIX/GNU/BSD C/C++",
                "exact unconditional `__CMSG_LEN`/`__CMSG_NEXT`/`__MHDR_END`",
                "ancillary traversal helpers",
                "archive linkage",
                "socket runtime behavior",
                "installed-header completion",
                "family completion",
                "public support",
            )
        ),
        "libc.headers-layouts socket-messages-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/sys/socket.h",
        "compat/x86_64/socket_messages_header_abi_probe.c",
        "compat/x86_64/socket_messages_header_abi_probe.cpp",
        "compat/x86_64/socket_messages_header_visibility_probe.c",
        "compat/x86_64/run_socket_messages_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts socket-messages-header-abi source owners omit {owner}",
        )


def require_inet_address_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep the selected numeric-address declarations below header promotion."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi inet-address"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one inet-address-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "default/GNU/strict C/C++",
                "<arpa/inet.h>",
                "`inet_pton`/`inet_ntop`/`inet_aton`/`inet_addr`/`inet_ntoa`/`inet_makeaddr`/`inet_lnaof`",
                "`in_addr_t`/`in_port_t`/`struct in_addr`",
                "INET text-buffer constants",
                "archive linkage",
                "address-conversion runtime behavior",
                "DNS/resolver state",
                "netdb",
                "installed-header completion",
                "family completion",
                "public x86 support",
            )
        ),
        "libc.headers-layouts inet-address-header-abi evidence must retain its narrow non-completion boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "compat/x86_64/inet_address_header_abi_probe.c",
        "compat/x86_64/inet_address_header_abi_probe.cpp",
        "compat/x86_64/run_inet_address_header_abi.sh",
        "include/arpa/inet.h",
        "include/stddef.h",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts inet-address-header-abi source owners omit {owner}",
        )


def require_nameser_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep the selected nameserver declaration gate below resolver promotion."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi nameser"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one nameser-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl C/C++",
                "<resolv.h>",
                "`dn_skipname(const unsigned char *, const unsigned char *)`",
                "`ns_get16(const unsigned char *)`",
                "`ns_get32(const unsigned char *)`",
                "NS_CMPRSFLGS/NS_MAXLABEL/NS_MAXCDNAME/NS_MAXDNAME",
                "exact unconditional `ns_t_qt_p`/`ns_t_mrr_p`/`ns_t_rr_p`/`ns_t_udp_p`/`ns_t_xfr_p`",
                "`NS_NXT_BIT_SET`/`NS_NXT_BIT_CLEAR`/`NS_NXT_BIT_ISSET`",
                "record-classification macros",
                "strict C project-header trace exactly owns",
                "`bits/stdint.h`",
                "`bits/socket.h`",
                "rejects `sys/types.h`",
                "caller-owned DNS wire-name span",
                "caller-owned 16-bit wire-read",
                "caller-owned 32-bit wire-read",
                "resolver state",
                "/etc/resolv.conf",
                "DNS packet I/O",
                "sockets",
                "netdb",
                "archive linkage",
                "installed-header completion",
                "family completion",
                "public x86 support",
            )
        ),
        "libc.headers-layouts nameser-header-abi evidence must retain its narrow non-resolver boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "compat/x86_64/nameser_header_abi_probe.c",
        "compat/x86_64/nameser_header_abi_probe.cpp",
        "compat/x86_64/run_nameser_header_abi.sh",
        *EXPECTED_NAMESER_STRICT_C_TRACE_HEADERS,
    ):
        require(
            owner in owners,
            f"libc.headers-layouts nameser-header-abi source owners omit {owner}",
        )

    runner = (
        ROOT / "compat" / "x86_64" / "run_nameser_header_abi.sh"
    ).read_text(encoding="utf-8")

    def read_readonly_trace_array(name: str) -> tuple[str, ...]:
        """Read this runner's declarative quoted array without evaluating shell."""
        match = re.search(
            rf"(?m)^readonly {re.escape(name)}=\(\n"
            r'(?P<body>(?:[ \t]+"[^"\n]+"[ \t]*\n)*)'
            r"^\)$",
            runner,
        )
        require(
            match is not None,
            f"nameser header runner has malformed {name} declaration",
        )
        assert match is not None
        return tuple(
            re.findall(r'(?m)^[ \t]+"([^"\n]+)"[ \t]*$', match.group("body"))
        )

    expected_project_headers = tuple(
        header.removeprefix("include/")
        for header in EXPECTED_NAMESER_STRICT_C_TRACE_HEADERS
    )
    observed_project_headers = read_readonly_trace_array(
        "STRICT_C_PROJECT_HEADERS"
    )
    require(
        observed_project_headers == expected_project_headers,
        "strict C nameser project-header trace drifted: "
        f"expected {expected_project_headers}, observed {observed_project_headers}",
    )
    observed_forbidden_headers = read_readonly_trace_array(
        "STRICT_C_FORBIDDEN_HEADERS"
    )
    require(
        observed_forbidden_headers == ("sys/types.h",),
        "strict C nameser forbidden-header trace drifted: "
        f"observed {observed_forbidden_headers}",
    )
    for snippet in (
        'fail "strict C probe unexpectedly used project <$header>"',
        "strict C trace project header closure diverges from pinned musl",
    ):
        require(
            snippet in runner,
            f"nameser header runner omits strict C trace assertion {snippet}",
        )


def require_quota_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep the complete quota header below quota syscall and policy selection."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi quota"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one quota-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl C/C++",
                "<sys/quota.h>",
                "full pinned-musl quota header",
                "exact unconditional `dbtob`/`btodb`/`fs_to_dq_blocks`/`dqoff`",
                "quota constants/masks",
                "legacy `dq_*` aliases",
                "`dqblk`/`dqinfo` LP64 layouts",
                "C/C++ `quotactl` declaration",
                "compile-only",
                "quotactl archive/runtime behavior",
                "quota policy/accounting",
                "filesystem/kernel state",
                "system.kernel-admin",
                "installed-header completion",
                "family completion",
                "public support",
            )
        ),
        "libc.headers-layouts quota-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/sys/quota.h",
        "compat/x86_64/quota_header_abi_probe.c",
        "compat/x86_64/quota_header_abi_probe.cpp",
        "compat/x86_64/run_quota_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts quota-header-abi source owners omit {owner}",
        )


def require_sched_cpu_macros_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep GNU CPU-set syntax below allocator and scheduler runtime selection."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command")
        == "./scripts/dev-x86_64.sh header-abi sched-cpu-macros"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one sched-cpu-macros-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl C/C++",
                "<sched.h>",
                "exact GNU `__CPU_op_S`/`CPU_SET_S`/`CPU_CLR_S`/`CPU_ISSET_S`",
                "`CPU_ALLOC_SIZE`/`CPU_ALLOC`/`CPU_FREE`",
                "generated `__CPU_AND_S`/`__CPU_OR_S`/`__CPU_XOR_S`",
                "`CPU_SETSIZE`",
                "canonical C++ strict visibility",
                "forced-macro-hidden negative selection",
                "archive linkage",
                "allocator runtime behavior",
                "byte-string runtime behavior",
                "scheduler policy/affinity",
                "installed-header completion",
                "family completion",
                "public x86 support",
            )
        ),
        "libc.headers-layouts sched-cpu-macros-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/sched.h",
        "compat/x86_64/sched_cpu_macros_header_abi_probe.c",
        "compat/x86_64/sched_cpu_macros_header_abi_probe.cpp",
        "compat/x86_64/run_sched_cpu_macros_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts sched-cpu-macros-header-abi source owners omit {owner}",
        )


def require_fanotify_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep fanotify caller-buffer macros below descriptor and watcher selection."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matches = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command") == "./scripts/dev-x86_64.sh header-abi fanotify"
    ]
    require(
        len(matches) == 1,
        "libc.headers-layouts must retain exactly one fanotify-header-abi evidence command",
    )
    record = matches[0]
    scope = record.get("scope")
    require(
        record.get("state") == "required"
        and isinstance(scope, str)
        and all(
            phrase in scope
            for phrase in (
                "project-first/pinned-musl",
                "seven-profile C/C++",
                "<sys/fanotify.h>",
                "Linux 5.10",
                "`fanotify_event_metadata` LP64 layout",
                "`FAN_EVENT_METADATA_LEN`",
                "exact unconditional `FAN_EVENT_NEXT`/`FAN_EVENT_OK`",
                "C/C++ result types",
                "canonical strict C++ visibility",
                "record traversal macros",
                "archive linkage",
                "fanotify_init/fanotify_mark archive/runtime behavior",
                "descriptor creation",
                "kernel watcher state",
                "watcher policy",
                "installed-header completion",
                "family completion",
                "public x86 support",
            )
        ),
        "libc.headers-layouts fanotify-header-abi evidence must retain its narrow header-only boundary",
    )
    owners = set(
        nonempty_strings(
            family["source_owners"], "family[libc.headers-layouts].source_owners"
        )
    )
    for owner in (
        "include/stddef.h",
        "include/sys/fanotify.h",
        "compat/x86_64/fanotify_header_abi_probe.c",
        "compat/x86_64/fanotify_header_abi_probe.cpp",
        "compat/x86_64/run_fanotify_header_abi.sh",
    ):
        require(
            owner in owners,
            f"libc.headers-layouts fanotify-header-abi source owners omit {owner}",
        )


def evidence_records(
    value: Any, location: str, *, unique_commands: bool = False
) -> tuple[list[Mapping[str, Any]], set[str]]:
    """Validate the common native-evidence record shape."""
    require(isinstance(value, list) and value, f"{location} must be a non-empty array")
    records: list[Mapping[str, Any]] = []
    states: set[str] = set()
    commands: set[str] = set()
    for index, entry in enumerate(value):
        item_location = f"{location}[{index}]"
        require(isinstance(entry, Mapping), f"{item_location} must be a table")
        state = entry.get("state")
        command = entry.get("command")
        scope = entry.get("scope")
        require(state in ALLOWED_EVIDENCE_STATES, f"{item_location}.state is invalid")
        require(isinstance(command, str) and command, f"{item_location}.command is empty")
        require(isinstance(scope, str) and scope, f"{item_location}.scope is empty")
        if unique_commands:
            assert isinstance(command, str)
            require(
                command not in commands,
                f"{item_location}.command duplicates a native evidence command",
            )
            commands.add(command)
        # A failing record claims nothing, so it does not count as a state here.
        if state != "failing":
            states.add(state)
        records.append(entry)
    return records, states


def require_listed_failures(value: Any, location: str) -> None:
    """Require the failing records and the list of failing checks to agree."""
    if isinstance(value, list):
        for index, entry in enumerate(value):
            require_listed_failures(entry, f"{location}[{index}]")
    elif isinstance(value, Mapping):
        if "state" in value and "command" in value:
            state = value["state"]
            require(
                state == "required" or (state == "failing") == (value["command"] in KNOWN_FAILING_COMMANDS),
                f"{location}.state is {state}, but {standalone_checks.FAILING} says otherwise",
            )
        for key, entry in value.items():
            require_listed_failures(entry, f"{location}.{key}" if location else key)


def require_evidence_state(
    value: Any,
    location: str,
    expected_state: str,
    *,
    unique_commands: bool = False,
) -> tuple[list[Mapping[str, Any]], set[str]]:
    """Require one evidence state without promoting its owning family."""
    require(expected_state in ALLOWED_EVIDENCE_STATES, f"{location} has invalid expected state")
    records, states = evidence_records(value, location, unique_commands=unique_commands)
    require(states <= {expected_state}, f"{location} must be entirely {expected_state}")
    return records, states


def require_evidence(
    value: Any, location: str, status: str
) -> tuple[list[Mapping[str, Any]], set[str]]:
    """Validate family evidence without treating its execution as promotion.

    A planned family may contain evidence that has already run as well as
    evidence still required.  Its ``status`` and the family-specific
    completion predicates remain the only promotion boundary.  Once a family
    is ``foundation-verified``, every family evidence record must be verified or
    listed as failing, and at least one must be verified.
    """
    require(status in ALLOWED_STATUSES, f"{location} has invalid family status")
    records, states = evidence_records(value, location)
    if status == "foundation-verified":
        # Failing records are not in the set, so at least one must be verified.
        require(states == {"verified"}, f"{location} must be entirely verified")
    return records, states


def require_lua_source_build_admission(family: Mapping[str, Any]) -> None:
    """Do not admit the source-build family from prose or stale latest pointers."""

    evidence, _states = require_evidence(
        family.get("native_evidence"), "family[consumer.source-build].native_evidence", "foundation-verified"
    )
    require(
        len(evidence) == 1
        and evidence[0].get("command") == "./scripts/dev-x86_64.sh lua-source-build-admission",
        "consumer.source-build requires its canonical Lua admission verifier",
    )
    if not _receipts_required():
        return
    import qualification_gates as gates

    try:
        gates.read_publication("consumer.source-build", "lua-source-build")
    except Exception as error:
        raise LedgerError(f"consumer.source-build Lua admission failed: {error}") from error


def require_header_foundation_downstream_evidence(
    value: Any, location: str, status: str
) -> tuple[list[Mapping[str, Any]], set[str]]:
    """Keep downstream C-ABI/runtime gates required after header promotion.

    ``libc.headers-layouts`` earns its foundation status from the checked
    aggregate and its verified artifacts.  Its top-level evidence instead
    names C-ABI/provider/runtime leaves that remain explicitly downstream, so
    treating them as family-completion evidence would overstate the result.
    """

    require(
        status == "foundation-verified",
        "header-foundation downstream evidence requires a verified family",
    )
    return require_evidence_state(value, location, "required")


def require_oracles(value: Any, location: str) -> None:
    require(isinstance(value, list) and value, f"{location} must be a non-empty array")
    for index, entry in enumerate(value):
        item_location = f"{location}[{index}]"
        require(isinstance(entry, Mapping), f"{item_location} must be a table")
        for key in ("kind", "source", "role"):
            item = entry.get(key)
            require(isinstance(item, str) and item, f"{item_location}.{key} is empty")


def require_verified_slices(
    value: Any,
    location: str,
    status: str,
    family_capabilities: list[str],
) -> list[Mapping[str, Any]]:
    """Validate completed vertical slices for a planned or foundation family.

    Planned families may retain independently completed partial slices. A
    foundation family may retain them as the provenance for its aggregate
    evidence; family-specific promotion ratchets below decide when that
    aggregate has accounted for every declared capability.
    """
    if value is None:
        return []
    require(
        status in {"planned", "foundation-verified"},
        f"{location} is allowed only on a planned or foundation-verified family",
    )
    require(isinstance(value, list) and value, f"{location} must be a non-empty array")
    records: list[Mapping[str, Any]] = []
    family_capability_set = set(family_capabilities)
    for index, entry in enumerate(value):
        item_location = f"{location}[{index}]"
        require(isinstance(entry, Mapping), f"{item_location} must be a table")
        for key in (
            "id",
            "description",
            "source_owners",
            "x86_abi_prerequisites",
            "x86_header_prerequisites",
            "native_evidence",
            "oracle",
            "capabilities",
        ):
            require(key in entry, f"{item_location} is missing {key}")
        require(isinstance(entry["id"], str) and entry["id"], f"{item_location}.id is empty")
        require(
            isinstance(entry["description"], str) and entry["description"],
            f"{item_location}.description is empty",
        )
        capabilities = nonempty_strings(entry["capabilities"], f"{item_location}.capabilities")
        require(
            len(capabilities) == len(set(capabilities)),
            f"{item_location}.capabilities contains a duplicate",
        )
        outside_family = sorted(set(capabilities) - family_capability_set)
        require(
            not outside_family,
            f"{item_location}.capabilities escape the owning family: {', '.join(outside_family)}",
        )
        for owner_index, path_text in enumerate(
            nonempty_strings(entry["source_owners"], f"{item_location}.source_owners")
        ):
            repository_path(path_text, f"{item_location}.source_owners[{owner_index}]")
        nonempty_strings(entry["x86_abi_prerequisites"], f"{item_location}.x86_abi_prerequisites")
        nonempty_strings(entry["x86_header_prerequisites"], f"{item_location}.x86_header_prerequisites")
        require_evidence_state(entry["native_evidence"], f"{item_location}.native_evidence", "verified")
        require_oracles(entry["oracle"], f"{item_location}.oracle")
        records.append(entry)
    return records


def require_verified_artifacts(
    value: Any,
    location: str,
    status: str,
) -> list[Mapping[str, Any]]:
    """Validate completed artifact evidence that has no semantic capability ID.

    Header/layout and startup foundations can be real selected binaries before
    they implement one of the baseline facade capabilities. Keep those records
    distinct from ``verified_slice``: they prove a named artifact boundary but
    cannot consume, duplicate, or imply ownership of a capability.
    """
    if value is None:
        return []
    require(
        status in {"planned", "foundation-verified"},
        f"{location} is allowed only on a planned or foundation-verified family",
    )
    cache = _verified_artifact_cache.get()
    cache_key = id(value)
    if cache is not None:
        cached = cache.get(cache_key)
        if cached is not None:
            cached_value, cached_records = cached
            if cached_value is value:
                return list(cached_records)
    require(isinstance(value, list) and value, f"{location} must be a non-empty array")
    records: list[Mapping[str, Any]] = []
    for index, entry in enumerate(value):
        item_location = f"{location}[{index}]"
        require(isinstance(entry, Mapping), f"{item_location} must be a table")
        for key in (
            "id",
            "description",
            "source_owners",
            "x86_abi_prerequisites",
            "x86_header_prerequisites",
            "native_evidence",
            "oracle",
        ):
            require(key in entry, f"{item_location} is missing {key}")
        require(
            "capabilities" not in entry,
            f"{item_location} must not carry capabilities; use verified_slice instead",
        )
        require(isinstance(entry["id"], str) and entry["id"], f"{item_location}.id is empty")
        require(
            isinstance(entry["description"], str) and entry["description"],
            f"{item_location}.description is empty",
        )
        for owner_index, path_text in enumerate(
            nonempty_strings(entry["source_owners"], f"{item_location}.source_owners")
        ):
            repository_path(path_text, f"{item_location}.source_owners[{owner_index}]")
        nonempty_strings(entry["x86_abi_prerequisites"], f"{item_location}.x86_abi_prerequisites")
        nonempty_strings(entry["x86_header_prerequisites"], f"{item_location}.x86_header_prerequisites")
        require_evidence_state(
            entry["native_evidence"],
            f"{item_location}.native_evidence",
            "verified",
            unique_commands=True,
        )
        require_oracles(entry["oracle"], f"{item_location}.oracle")
        records.append(entry)
    if cache is not None:
        # Cache only after every structural predicate and source-owner path
        # has succeeded, retaining `value` to make the identity key unambiguous.
        cache[cache_key] = (value, tuple(records))
    return records


def posix_process_private_artifact_view(family: Mapping[str, Any]) -> Mapping[str, Any]:
    """Preserve the static leaf boundary after the published gate is validated."""
    if family.get("status") == "planned":
        return family
    if _receipts_required():
        import qualification_gates as gates

        evidence, _ = require_evidence(
            family.get("native_evidence"), "family[compat.posix-process].native_evidence",
            "foundation-verified",
        )
        require(len(evidence) == 1 and evidence[0].get("command") == gates.POSIX_NATIVE_COMMAND,
                "compat.posix-process requires the canonical native aggregate command")
        try:
            gates.READERS[("compat.posix-process", gates.POSIX_NATIVE_COMMAND)].read(gates.Evaluation())
        except (RuntimeError, OSError, ValueError, TypeError) as error:
            raise LedgerError(f"compat.posix-process publication rejected: {error}") from error
    view = dict(family)
    view["status"] = "planned"
    return view


def require_posix_process_abi_admission_artifact(family: Mapping[str, Any]) -> None:
    """Ratchet the selected static qualification inventory below family completion."""
    artifacts = require_verified_artifacts(
        family.get("verified_artifact"),
        "family[compat.posix-process].verified_artifact",
        family.get("status", ""),
    )
    matching = [
        entry
        for entry in artifacts
        if entry.get("id") == "static-posix-process-abi-admission"
    ]
    require(
        len(matching) == 1,
        "compat.posix-process needs exactly one static-posix-process-abi-admission artifact",
    )
    require(
        family.get("status") == "planned",
        "static-posix-process-abi-admission must not promote compat.posix-process",
    )
    artifact = matching[0]
    description = artifact["description"]
    assert isinstance(description, str)
    for phrase in (
        "still-planned `compat.posix-process`",
        "closed five-case inventory",
        "same-object static `memfd_create` ABI/errno differential",
        "selected process-context archive",
        "bounded process-signal execution",
        "child reaping",
        "two-worker pthread/TLS transaction",
        "fresh process group",
        "kills the whole group on timeout",
        "not a generated report",
        "dynamic x86 `os-test`, `libc-test`, `pthread-stress`, and `signal-process` gates",
        "family completion",
        "public x86 support",
    ):
        require(
            phrase in description,
            f"static-posix-process-abi-admission description omits {phrase}",
        )
    expected_sources = {
        "compat/x86_64/qualification_posix_abi.json",
        "compat/x86_64/run_qualification_manifest.py",
        "compat/x86_64/run_qualification_posix_abi.py",
        "compat/x86_64/run_libc_same_object_static_c_abi_differential.sh",
        "compat/x86_64/run_same_object_static_c_abi_differential.sh",
        "compat/x86_64/run_libc_process_context.sh",
        "compat/x86_64/run_libc_signal_execution.sh",
        "compat/x86_64/run_libc_child_reaping.sh",
        "compat/x86_64/run_libc_pthread_tls_aggregate.sh",
        "compat/x86_64/tests/test_qualification_manifest.py",
        "compat/x86_64/tests/test_qualification_posix_abi.py",
        "compat/x86_64/tests/test_parity_ledger.py",
        "compat/x86_64/tests/test_runner.py",
        "scripts/dev-x86_64.sh",
    }
    require(
        set(string_list(artifact["source_owners"], "POSIX/ABI admission source owners"))
        == expected_sources,
        "static-posix-process-abi-admission source owners drifted",
    )
    evidence = artifact["native_evidence"]
    assert isinstance(evidence, list)
    require(
        {entry["command"] for entry in evidence}
        == {"./scripts/dev-x86_64.sh qualification-posix-abi-admission"},
        "static-posix-process-abi-admission must use the dedicated native command",
    )

    expected_cases = (
        (
            "same-object-static-c-abi",
            "compat.abi-differential",
            "compat/x86_64/run_libc_same_object_static_c_abi_differential.sh",
            "x86 static C ABI same-object differential: PASS (libc.a; pinned musl 1.2.6)",
            1200,
        ),
        (
            "static-process-context",
            "compat.posix-process",
            "compat/x86_64/run_libc_process_context.sh",
            "x86 static crabc-libc process context: PASS",
            1200,
        ),
        (
            "static-signal-execution",
            "compat.posix-process",
            "compat/x86_64/run_libc_signal_execution.sh",
            "x86 static crabc-libc signal execution: PASS",
            1200,
        ),
        (
            "static-child-reaping",
            "compat.posix-process",
            "compat/x86_64/run_libc_child_reaping.sh",
            "x86 static libc child reaping: PASS",
            1200,
        ),
        (
            "static-pthread-tls-aggregate",
            "compat.posix-process",
            "compat/x86_64/run_libc_pthread_tls_aggregate.sh",
            "x86 static crabc-libc pthread/TLS aggregate: PASS",
            1200,
        ),
    )
    try:
        document = json.loads(
            QUALIFICATION_POSIX_ABI_CONTRACT_PATH.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as error:
        raise LedgerError(f"cannot read POSIX/ABI admission contract: {error}") from error
    require(
        isinstance(document, Mapping)
        and document.get("schema")
        == "crabc.x86_64-qualification-posix-abi-admission/v1"
        and document.get("id") == "qualification-posix-abi-admission"
        and document.get("target") == "Linux/x86-64 little-endian",
        "POSIX/ABI admission contract identity drifted",
    )
    cases = document.get("cases")
    require(isinstance(cases, list), "POSIX/ABI admission cases must be an array")
    actual_cases = tuple(
        (
            entry.get("id"),
            entry.get("family"),
            entry.get("runner"),
            entry.get("expected_stdout_line"),
            entry.get("timeout_seconds"),
        )
        for entry in cases
        if isinstance(entry, Mapping)
    )
    require(
        len(actual_cases) == len(cases) and actual_cases == expected_cases,
        "POSIX/ABI admission case inventory drifted",
    )
    execution = qualification_manifest_runner.manifest.EXECUTION_CONTRACT
    expected_environment = {
        "PATH": execution["rust_bin_directory"] + ":" + qualification_manifest_runner.TRUSTED_PATH,
        "RUSTUP_HOME": execution["rustup_home"],
        "CARGO_HOME": execution["cargo_home"],
        "CRABC_WORK_DIR": execution["work_directory"],
        "TMPDIR": execution["temporary_directory"],
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "PYTHONNOUSERSITE": "1",
        "PYTHONSAFEPATH": "1",
    }
    require(
        qualification_manifest_runner.controlled_environment() == expected_environment,
        "POSIX/ABI admission execution environment drifted",
    )
    aggregate = (
        ROOT / "compat" / "x86_64" / "run_qualification_posix_abi.py"
    ).read_text(encoding="utf-8")
    for phrase in (
        "EXPECTED_CASES",
        "qualification case roster or order drifted",
        "start_new_session=True",
        "os.killpg(process.pid, signal.SIGKILL)",
        "nonempty_lines.count(case.expected_stdout_line) != 1",
        "nonempty_lines[-1] != case.expected_stdout_line",
        "selected artifact transactions; non-promoting",
    ):
        require(phrase in aggregate, f"POSIX/ABI admission runner omits {phrase}")
    dispatcher = (ROOT / "scripts" / "dev-x86_64.sh").read_text(encoding="utf-8")
    require(
        "qualification-posix-abi-admission)" in dispatcher,
        "POSIX/ABI admission dispatcher binding is missing",
    )


def require_memory_sync_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep the artifact-local unconditional msync declaration gate explicit."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matching = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command")
        == "./scripts/dev-x86_64.sh header-abi memory-sync"
    ]
    require(
        len(matching) == 1,
        "libc.headers-layouts must retain exactly one memory-sync-header-abi evidence command",
    )
    entry = matching[0]
    scope = entry.get("scope")
    require(
        entry.get("state") == "required" and isinstance(scope, str),
        "memory-sync-header-abi evidence must remain required text",
    )
    for phrase in (
        "eight-profile C/C++",
        "`msync(void *, size_t, int)`",
        "MS_ASYNC/MS_INVALIDATE/MS_SYNC=1/2/4",
        "unmangled C++ linkage",
        "archive linkage",
        "runtime behavior",
        "cancellation",
        "installed-header completion",
        "public support",
    ):
        require(
            phrase in scope,
            f"memory-sync-header-abi evidence scope omits {phrase}",
        )


def require_memfd_create_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep the artifact-local GNU memfd declaration gate explicit."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matching = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command")
        == "./scripts/dev-x86_64.sh header-abi memfd-create"
    ]
    require(
        len(matching) == 1,
        "libc.headers-layouts must retain exactly one memfd-create-header-abi evidence command",
    )
    entry = matching[0]
    scope = entry.get("scope")
    require(
        entry.get("state") == "required" and isinstance(scope, str),
        "memfd-create-header-abi evidence must remain required text",
    )
    for phrase in (
        "eight-profile C/C++",
        "GNU `memfd_create(const char *, unsigned)`",
        "MFD_CLOEXEC/MFD_ALLOW_SEALING/MFD_HUGETLB=1/2/4",
        "GNU visibility",
        "default/strict/POSIX/XOPEN/BSD",
        "macro-free C++",
        "unmangled GNU C++ linkage",
        "archive linkage",
        "runtime behavior",
        "seals/fcntl",
        "installed-header completion",
        "public support",
    ):
        require(
            phrase in scope,
            f"memfd-create-header-abi evidence scope omits {phrase}",
        )


def require_memory_locking_header_evidence(family: Mapping[str, Any]) -> None:
    """Keep the artifact-local declaration gate outside the direct manifest."""
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list),
        "libc.headers-layouts must retain native evidence",
    )
    matching = [
        entry
        for entry in evidence
        if isinstance(entry, Mapping)
        and entry.get("command")
        == "./scripts/dev-x86_64.sh header-abi memory-locking"
    ]
    require(
        len(matching) == 1,
        "libc.headers-layouts must retain exactly one memory-locking-header-abi evidence command",
    )
    entry = matching[0]
    scope = entry.get("scope")
    require(
        entry.get("state") == "required" and isinstance(scope, str),
        "memory-locking-header-abi evidence must remain required text",
    )
    for phrase in (
        "strict/POSIX/GNU C/C++",
        "`mlock`/`munlock`",
        "`mlock2`/`MLOCK_ONFAULT`",
        "GNU hiding",
        "unmangled C++ linkage",
        "archive linkage",
        "runtime behavior",
        "installed-header completion",
        "public support",
    ):
        require(
            phrase in scope,
            f"memory-locking-header-abi evidence scope omits {phrase}",
        )


STDIO_FILE_ENGINE_CAPABILITIES = (
    "stdio.path-stream",
    "stdio.stream-io",
    "stdio.position-buffering",
    "stdio.format-scan",
)


def require_stdio_installed_file_engine_slice(family: Mapping[str, Any]) -> None:
    """Bind the four FILE capabilities to the installed-engine receipt.

    The slice is credited only by the eight-row installed-header FILE-engine
    receipt, whose reader requires the retained objects to reference every
    frozen symbol of these capabilities. It must not absorb the source-only
    `stdio.fopen64-alias` capability or promote the family.
    """
    slices = require_verified_slices(
        family.get("verified_slice"),
        "family[libc.text-math-locale-stdio].verified_slice",
        str(family.get("status", "")),
        string_list(
            family.get("capabilities"),
            "family[libc.text-math-locale-stdio].capabilities",
            allow_empty=True,
        ),
    )
    matching = [entry for entry in slices if entry.get("id") == "stdio.installed-file-engine"]
    require(
        len(matching) == 1,
        "libc.text-math-locale-stdio must contain exactly one stdio.installed-file-engine slice",
    )
    require(
        family.get("status") == "planned",
        "stdio.installed-file-engine must not promote libc.text-math-locale-stdio",
    )
    selected = matching[0]
    require(
        selected.get("capabilities") == list(STDIO_FILE_ENGINE_CAPABILITIES),
        "stdio.installed-file-engine must select exactly the four FILE engine capabilities",
    )
    commands = [
        entry.get("command")
        for entry in selected.get("native_evidence", [])
        if isinstance(entry, Mapping)
    ]
    require(
        commands == [
            "./scripts/dev-x86_64.sh owned-stdio-file-engine",
            "./scripts/dev-x86_64.sh owned-stdio",
        ],
        "stdio.installed-file-engine must use its two installed-product evidence commands",
    )

    description = selected.get("description")
    require(isinstance(description, str), "stdio.installed-file-engine needs a description")
    for phrase in (
        "still-planned `libc.text-math-locale-stdio`",
        "pinned musl 1.2.6",
        "static ET_EXEC, static PIE, and dynamic PIE/non-PIE kernel/direct entry",
        "every frozen symbol of the four capabilities",
        "`feof`/`ferror`",
        "mid-stream `setvbuf`",
        "exit flush",
        "`stdio.fopen64-alias` macro remains its own slice",
        "family aggregate",
        "promotion",
        "public x86 support",
    ):
        require(phrase in description, f"stdio.installed-file-engine description omits {phrase}")

    owners = set(
        nonempty_strings(selected.get("source_owners"), "stdio.installed-file-engine.source_owners")
    )
    receipt_path = ROOT / "compat" / "x86_64" / "owned_stdio_file_engine_receipt.py"
    specification = importlib.util.spec_from_file_location(
        "parity_ledger_owned_stdio_file_engine_receipt", receipt_path
    )
    require(
        specification is not None and specification.loader is not None,
        "stdio.installed-file-engine cannot load its receipt reader",
    )
    reader = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(reader)
    require(
        tuple(reader.FROZEN_CAPABILITIES) == STDIO_FILE_ENGINE_CAPABILITIES
        and reader.FROZEN_LEDGER == "compat/crabc-rs/coverage.toml"
        and "stdio.frozen-surface" in reader.SCOPE,
        "stdio.installed-file-engine reader must check the same frozen FILE surface",
    )
    for role in reader.SCOPE:
        source = str(reader.ROLES[role]["source"])
        require(source in owners, f"stdio.installed-file-engine source owners omit {source}")
    for owner in (
        "compat/crabc-rs/coverage.toml",
        "libc/src/c_abi/x86_64/owned_static_stdio.rs",
        "compat/x86_64/run_owned_stdio_file_engine.sh",
        "compat/x86_64/owned_stdio_file_engine_receipt.py",
        "compat/x86_64/text-math-locale-stdio-family.toml",
        "compat/x86_64/validate_parity_ledger.py",
    ):
        require(owner in owners, f"stdio.installed-file-engine source owners omit {owner}")

    roster = load_toml(ROOT / "compat" / "x86_64" / "text-math-locale-stdio-family.toml")
    components = roster.get("components")
    engine = components.get("stdio-engine") if isinstance(components, Mapping) else None
    require(
        isinstance(engine, Mapping)
        and engine.get("reader") == "compat/x86_64/owned_stdio_file_engine_receipt.py"
        and set(STDIO_FILE_ENGINE_CAPABILITIES) <= set(engine.get("credits", []))
        and engine.get("rows") == list(reader.SCOPE),
        "stdio.installed-file-engine family roster must credit the engine rows",
    )


def require_math_log2_artifact(family: Mapping[str, Any]) -> None:
    """Keep the closed binary32/binary64 log-two leaf below math parity."""
    artifacts = require_verified_artifacts(
        family.get("verified_artifact"),
        "family[libc.text-math-locale-stdio].verified_artifact",
        family.get("status", ""),
    )
    require(
        len(artifacts) == 77,
        "libc.text-math-locale-stdio must retain exactly seventy-seven private verified artifacts",
    )
    matching = [entry for entry in artifacts if entry.get("id") == "static-c-math-log2"]
    require(
        len(matching) == 1,
        "libc.text-math-locale-stdio must contain exactly one static-c-math-log2 artifact",
    )
    require(
        family.get("status") == "planned",
        "static-c-math-log2 must not promote libc.text-math-locale-stdio",
    )
    artifact = matching[0]
    require(
        "capabilities" not in artifact,
        "static-c-math-log2 must remain a non-capability artifact",
    )
    description = artifact["description"]
    assert isinstance(description, str)
    for symbol in MATH_LOG2_SYMBOLS:
        require(
            f"`{symbol}`" in description,
            f"static-c-math-log2 description omits {symbol}",
        )
    for phrase in (
        "binary32/binary64 logarithm-base-two artifact",
        "GCC 15.2.0 assembly translation",
        "close-to-one reconstruction",
        "subnormal normalization",
        "table reduction",
        "localized data/error closure",
        "requested/observed rounding directions",
        "divide-by-zero/invalid",
        "compiler-builtins",
        "no undefined callable symbols",
        "binary80 `log2l`",
        "fenv API/policy",
        "log/log1p/log10 and exp/expm1 families",
        "`exp2`",
        "special and complex functions",
        "binary80/x87 math",
        "family completion",
        "promotion",
        "public x86 support",
    ):
        require(
            phrase in description,
            f"static-c-math-log2 description omits {phrase}",
        )

    owners = nonempty_strings(
        artifact["source_owners"], "static-c-math-log2.source_owners"
    )
    for owner in (
        "compat/upstreams.toml",
        "docker/image/sources.lock.json",
        "libc/Cargo.toml",
        "libc/src/lib.rs",
        "libc/src/c_abi/x86_64/static_c_abi.rs",
        "libc/src/c_abi/x86_64/fenv.rs",
        "libc/src/c_abi/x86_64/math_log2.rs",
        "libc/src/c_abi/x86_64/math_log2_musl_x86_64.S",
        "compat/x86_64/generate_libc_math_log2.py",
        "compat/x86_64/static_c_abi_exports.txt",
        "compat/x86_64/math_log2_header_abi_probe.cpp",
        "compat/x86_64/libc_math_log2_probe.c",
        "compat/x86_64/libc_math_log2_start.S",
        "compat/x86_64/run_libc_math_log2.sh",
        "compat/x86_64/tests/test_runner.py",
        "compat/x86_64/tests/test_parity_ledger.py",
        "compat/x86_64/validate_parity_ledger.py",
        "compat/x86_64/README.md",
        "scripts/check_structure.py",
        "scripts/dev-x86_64.sh",
    ):
        require(owner in owners, f"static-c-math-log2 omits {owner}")

    prerequisites = " ".join(
        nonempty_strings(
            artifact["x86_abi_prerequisites"],
            "static-c-math-log2.x86_abi_prerequisites",
        )
    )
    for phrase in (
        "src/math/log2.c",
        "log2f.c",
        "log2_data.c",
        "log2f_data.c",
        "__math_divzero.c",
        "__math_invalidf.c",
        "normalized 1.2.6 source-tree digest",
        "GCC 15.2.0",
        "MIT source closure",
        "-frounding-math",
        "-ffp-contract=off",
        "-fexcess-precision=standard",
        "FLT_EVAL_METHOD=0",
        "xmm0",
        "divsd/mulsd/addsd/subsd",
        "mulss/divss/subss",
        "localized",
        "`log2l`",
        "no undefined callable symbols",
        "existing selected static fegetenv",
        "without selecting fenv API or policy",
    ):
        require(phrase in prerequisites, f"static-c-math-log2 prerequisites omit {phrase}")
    header_prerequisites = " ".join(
        nonempty_strings(
            artifact["x86_header_prerequisites"],
            "static-c-math-log2.x86_header_prerequisites",
        )
    )
    for phrase in ("parenthesized", "C++17", "-mfpmath=387", "unmangled C"):
        require(
            phrase in header_prerequisites,
            f"static-c-math-log2 header prerequisites omit {phrase}",
        )

    evidence = artifact["native_evidence"]
    assert isinstance(evidence, list)
    require(
        {entry["command"] for entry in evidence}
        == {"./scripts/dev-x86_64.sh libc-math-log2"},
        "static-c-math-log2 must use the closed libc-math-log2 command",
    )
    scope = evidence[0]["scope"]
    assert isinstance(scope, str)
    for phrase in (
        "requested/observed MXCSR direction",
        "eight-source localized data/error closure",
        "__log2_data",
        "divsd/mulsd/addsd/subsd/divss/mulss/subss",
        "compiler-builtins",
        "log2l",
        "public x86 support",
    ):
        require(phrase in scope, f"static-c-math-log2 evidence omits {phrase}")

    static_root = (
        ROOT / "libc" / "src" / "c_abi" / "x86_64" / "static_c_abi.rs"
    ).read_text(encoding="utf-8")
    require(
        '#[path = "math_log2.rs"]\nmod math_log2;' in static_root,
        "x86 static C ABI must compose the math_log2 leaf",
    )
    leaf = (
        ROOT / "libc" / "src" / "c_abi" / "x86_64" / "math_log2.rs"
    ).read_text(encoding="utf-8")
    require(
        'musl_object_assembly!("math_log2_musl_x86_64")' in leaf,
        "math_log2 leaf omits its musl assembly object",
    )

    generator = (
        ROOT / "compat" / "x86_64" / "generate_libc_math_log2.py"
    ).read_text(encoding="utf-8")
    for snippet in (
        "2ebc86943f5cdac77729695b304a08f6308e7a218f9d484cec5675006b207d88",
        '"src/math/log2.c"',
        '"src/math/log2f.c"',
        '"src/math/log2_data.c"',
        '"src/math/log2f_data.c"',
        '"15.2.0"',
        '"-frounding-math"',
        '"-ffp-contract=off"',
        '"-fexcess-precision=standard"',
        "PRIVATE_SYMBOLS",
        "musl's MIT license",
    ):
        require(snippet in generator, f"math-log2 generator omits {snippet}")
    assembly = (
        ROOT / "libc" / "src" / "c_abi" / "x86_64" / "math_log2_musl_x86_64.S"
    ).read_text(encoding="utf-8")
    require(
        "musl's MIT license" in assembly,
        "generated math-log2 assembly omits musl license provenance",
    )
    for symbol in MATH_LOG2_SYMBOLS:
        require(
            f"\t.globl\t{symbol}\n" in assembly,
            f"generated math-log2 assembly omits {symbol}",
        )
    for private in (
        "crabc_x86_math_log2___log2_data",
        "crabc_x86_math_log2___log2f_data",
        "crabc_x86_math_log2___math_divzero",
        "crabc_x86_math_log2___math_divzerof",
        "crabc_x86_math_log2___math_invalid",
        "crabc_x86_math_log2___math_invalidf",
    ):
        require(
            f"\t.local\t{private}" in assembly,
            f"generated math-log2 assembly does not localize {private}",
        )
    for instruction in ("divsd", "mulsd", "addsd", "subsd", "divss", "mulss", "subss"):
        require(
            instruction in assembly,
            f"generated math-log2 assembly omits {instruction}",
        )

    exports = static_c_abi_export_names(
        ROOT / "compat" / "x86_64" / "static_c_abi_exports.txt"
    )
    require(exports == sorted(exports), "static C ABI export contract must remain ASCII-sorted")
    for symbol in MATH_LOG2_SYMBOLS:
        require(symbol in exports, f"static C ABI export contract omits {symbol}")

    runner = (ROOT / "compat" / "x86_64" / "run_libc_math_log2.sh").read_text(
        encoding="utf-8"
    )
    for snippet in (
        "-nostdlib -static",
        "--no-undefined",
        "--gc-sections",
        "math_log2_header_abi_probe.cpp",
        "strong crabc-owned",
        "weak compiler-builtins",
        "candidate accidentally retains unselected",
        "candidate retains TLS",
        "__log2_data",
        "divsd mulsd addsd subsd divss mulss subss",
        "log2l log10",
    ):
        require(snippet in runner, f"libc-math-log2 runner omits {snippet}")
    dispatcher = (ROOT / "scripts" / "dev-x86_64.sh").read_text(encoding="utf-8")
    for snippet in (
        "libc-math-log2)",
        "run_libc_math_log2_probe()",
        "/workspace/compat/x86_64/run_libc_math_log2.sh",
    ):
        require(snippet in dispatcher, f"x86 dispatcher omits {snippet}")


def require_uchar_stateful_artifact(family: Mapping[str, Any]) -> None:
    """Ratchet the three-state musl uchar block without capability promotion."""

    artifact_id = "static-c-uchar-stateful"
    artifacts = require_verified_artifacts(
        family.get("verified_artifact"),
        "family[libc.text-math-locale-stdio].verified_artifact",
        family.get("status", ""),
    )
    matching = [entry for entry in artifacts if entry.get("id") == artifact_id]
    require(
        len(matching) == 1,
        "libc.text-math-locale-stdio must contain exactly one static-c-uchar-stateful artifact",
    )
    require(
        family.get("status") == "planned",
        "static-c-uchar-stateful must not promote libc.text-math-locale-stdio",
    )
    artifact = matching[0]
    require(
        "capabilities" not in artifact,
        "static-c-uchar-stateful must remain a private non-capability artifact",
    )

    description = artifact.get("description")
    require(isinstance(description, str), "static-c-uchar-stateful needs a description")
    for phrase in (
        "Pinned musl 1.2.6",
        "c16rtomb",
        "mbrtoc16",
        "mbrtoc32",
        "one-word null state",
        "first-word-only",
        "(size_t)-3",
        "C/POSIX/C.UTF-8",
        "unmangled C linkage",
        "true `-nostdlib -static` closure",
        "unchanged c32rtomb",
        "exact x86 musl branch and retained AArch64 fallback spelling",
        "locale policy or public locale-object APIs",
        "family completion, promotion, and public x86 support",
    ):
        require(
            phrase in description,
            f"static-c-uchar-stateful description omits {phrase}",
        )

    owners = set(
        nonempty_strings(artifact.get("source_owners"), "static-c-uchar-stateful.source_owners")
    )
    for owner in (
        "compat/upstreams.toml",
        "compat/abi/musl-1.2.6/aarch64/libc.a.static.tsv",
        "compat/x86_64/uchar-stateful-provider.toml",
        "libc/src/c_abi/x86_64/static_c_abi.rs",
        "libc/src/c_abi/x86_64/uchar_stateful.rs",
        "libc/src/c_abi/x86_64/locale_multibyte.rs",
        "libc/src/c_abi/x86_64/locale_objects.rs",
        "libc/src/c_abi/x86_64/errno.rs",
        "include/errno.h",
        "include/features.h",
        "include/locale.h",
        "include/uchar.h",
        "include/bits/alltypes.h",
        "compat/x86_64/uchar_stateful_header_abi_probe.c",
        "compat/x86_64/uchar_stateful_header_abi_probe.cpp",
        "compat/x86_64/run_uchar_stateful_header_abi.sh",
        "compat/x86_64/libc_uchar_stateful_probe.c",
        "compat/x86_64/libc_uchar_stateful_start.S",
        "compat/x86_64/run_libc_uchar_stateful.sh",
        "compat/x86_64/static_c_abi_exports.txt",
        "compat/x86_64/parity.toml",
        "compat/x86_64/validate_parity_ledger.py",
        "scripts/check_structure.py",
        "scripts/dev-x86_64.sh",
    ):
        require(owner in owners, f"static-c-uchar-stateful source owners omit {owner}")

    abi_prerequisites = "\n".join(
        nonempty_strings(
            artifact.get("x86_abi_prerequisites"),
            "static-c-uchar-stateful.x86_abi_prerequisites",
        )
    )
    for phrase in (
        "rdi/esi/rdx",
        "rdi/rsi/rdx/rcx",
        "8-byte/align-4",
        "c16rtomb.c::c16rtomb",
        "mbrtoc16.c::mbrtoc16",
        "mbrtoc32.c::mbrtoc32",
        "first-word state access",
        "three separate one-u32 null fallbacks",
        "positive pending-low",
        "mbrtowc decoder seam",
        "direct wcrtomb edge",
        "initial-exec-errno closure",
    ):
        require(
            phrase in abi_prerequisites,
            f"static-c-uchar-stateful ABI map omits {phrase}",
        )

    header_prerequisites = "\n".join(
        nonempty_strings(
            artifact.get("x86_header_prerequisites"),
            "static-c-uchar-stateful.x86_header_prerequisites",
        )
    )
    for phrase in (
        "C11/C++17",
        "strict, POSIX.1-2008, X/Open 700, GNU, and BSD",
        "char16_t",
        "char32_t",
        "unmangled C++",
        "mbrtoc16 pending source NULL/n=0/bad-pointer",
        "separate null states",
        "caller second-word preservation",
    ):
        require(
            phrase in header_prerequisites,
            f"static-c-uchar-stateful header map omits {phrase}",
        )

    evidence = artifact.get("native_evidence")
    require(isinstance(evidence, list), "static-c-uchar-stateful native evidence is invalid")
    require(
        {entry.get("command") for entry in evidence}
        == {"./scripts/dev-x86_64.sh libc-uchar-stateful"},
        "static-c-uchar-stateful must use the closed libc-uchar-stateful command",
    )
    scope = evidence[0].get("scope")
    require(isinstance(scope, str), "static-c-uchar-stateful evidence scope is invalid")
    for phrase in (
        "five-profile C11/C++17",
        "one true `-nostdlib -static` candidate",
        "c16rtomb/mbrtoc16/mbrtoc32",
        "mbrtowc decoder seam",
        "direct wcrtomb closure",
        "mbrtoc16 -3 no-read pending-low paths",
        "direct fs initial-TLS errno",
        "does not select c32rtomb",
        "family completion, promotion, or public x86 support",
    ):
        require(phrase in scope, f"static-c-uchar-stateful evidence omits {phrase}")

    manifest_path = ROOT / "compat" / "x86_64" / "uchar-stateful-provider.toml"
    require(manifest_path.is_file(), "uchar stateful work-package manifest is missing")
    manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    require(
        set(manifest) == {"schema", "target", "platform", "oracle", "work_package"},
        "uchar stateful work-package manifest keys drifted",
    )
    require(
        manifest.get("schema") == "crabc.x86_64-uchar-stateful-provider/v1",
        "uchar stateful work-package schema drifted",
    )
    require(
        manifest.get("target") == EXPECTED_TARGET
        and manifest.get("platform") == "Linux/x86-64 little-endian",
        "uchar stateful work-package target drifted",
    )
    work_package = manifest.get("work_package")
    require(isinstance(work_package, Mapping), "uchar stateful work package is invalid")
    require(
        set(work_package)
        == {
            "target_family",
            "target_capability",
            "target_verified_slice",
            "blocker",
            "prerequisites",
            "dependent_work",
            "musl_source_mapping",
            "source_owners",
            "focused_evidence_command",
            "family_aggregate_command",
            "product_command",
            "negative_scope",
            "expected_transition",
            "evidence",
        },
        "uchar stateful work-package fields drifted",
    )
    require(
        work_package.get("target_family") == "libc.text-math-locale-stdio"
        and work_package.get("target_capability") == "text.wide-multibyte"
        and work_package.get("target_verified_slice") == artifact_id,
        "uchar stateful work-package target ownership drifted",
    )
    require(
        work_package.get("focused_evidence_command")
        == "./scripts/dev-x86_64.sh libc-uchar-stateful",
        "uchar stateful work package must retain the closed focused command",
    )
    for field, phrase in (
        ("blocker", "c16rtomb"),
        ("musl_source_mapping", "c16rtomb.c::c16rtomb"),
        ("negative_scope", "c32rtomb"),
        ("expected_transition", "Generated parity inventories"),
    ):
        value = work_package.get(field)
        require(
            isinstance(value, str) and phrase in value,
            f"uchar stateful work package {field} omits {phrase}",
        )
    for field, phrase in (
        ("prerequisites", "initial-exec errno substrate"),
        ("dependent_work", "integration-owned generated inventory"),
        ("evidence", "true-static behavioral differential"),
    ):
        values = string_list(work_package.get(field), f"uchar stateful work package {field}")
        require(
            any(phrase in value for value in values),
            f"uchar stateful work package {field} omits {phrase}",
        )

    static_root = (
        ROOT / "libc" / "src" / "c_abi" / "x86_64" / "static_c_abi.rs"
    ).read_text(encoding="utf-8")
    require(
        '#[path = "uchar_stateful.rs"]\nmod uchar_stateful;' in static_root,
        "x86 static C ABI must compose the uchar stateful provider",
    )
    implementation = (
        ROOT / "libc" / "src" / "c_abi" / "x86_64" / "uchar_stateful.rs"
    ).read_text(encoding="utf-8")
    for snippet in (
        "src/multibyte/c16rtomb.c::c16rtomb",
        "src/multibyte/mbrtoc16.c::mbrtoc16",
        "src/multibyte/mbrtoc32.c::mbrtoc32",
        "C16RTOMB_INTERNAL_STATE",
        "MBRTOC16_INTERNAL_STATE",
        "MBRTOC32_INTERNAL_STATE",
        "AtomicU32",
        "mbrtowc_with_selected_state",
        "MB_RET_PENDING_LOW",
        "if source.is_null()",
        "pending.wrapping_add(c16).wrapping_sub(0xdc00)",
        "fn mbrtowc(",
        "fn wcrtomb(",
        "initialized, live, aligned x86 `mbstate_t` storage",
        "Callers serialize use of a shared",
        "need external serialization for one coherent conversion sequence",
    ):
        require(snippet in implementation, f"uchar stateful provider omits {snippet}")
    require(
        "static mut" not in implementation,
        "uchar stateful provider must use atomic null-state storage",
    )
    for symbol in ("c16rtomb", "mbrtoc16", "mbrtoc32"):
        require(
            re.search(
                rf'pub\s+unsafe\s+extern\s+"C"\s+fn\s+{symbol}\s*\(', implementation
            )
            is not None,
            f"uchar stateful provider omits exported {symbol}",
        )
    require(
        "c32rtomb" not in implementation,
        "uchar stateful provider must not absorb the pre-existing c32rtomb adapter",
    )

    exports = static_c_abi_export_names(STATIC_C_ABI_EXPORTS_PATH)
    for symbol in ("c16rtomb", "mbrtoc16", "mbrtoc32"):
        require(symbol in exports, f"static C ABI export contract omits {symbol}")

    header_runner = (
        ROOT / "compat" / "x86_64" / "run_uchar_stateful_header_abi.sh"
    ).read_text(encoding="utf-8")
    for snippet in (
        "C11/C++17",
        "CXX_SYMBOLS=(c16rtomb mbrtoc16 mbrtoc32)",
        "strict posix xopen gnu bsd",
        "-nostdinc",
        "unmangled",
    ):
        require(snippet in header_runner, f"uchar stateful header runner omits {snippet}")
    for probe_name in (
        "uchar_stateful_header_abi_probe.c",
        "uchar_stateful_header_abi_probe.cpp",
    ):
        probe = (ROOT / "compat" / "x86_64" / probe_name).read_text(encoding="utf-8")
        for symbol in ("c16rtomb", "mbrtoc16", "mbrtoc32"):
            require(symbol in probe, f"{probe_name} omits {symbol}")

    runner = (ROOT / "compat" / "x86_64" / "run_libc_uchar_stateful.sh").read_text(
        encoding="utf-8"
    )
    for snippet in (
        "run_uchar_stateful_header_abi.sh",
        "c16rtomb.lo",
        "mbrtoc16.lo",
        "mbrtoc32.lo",
        "reconstructed closure archive",
        "-nostdlib -static",
        "--no-undefined",
        "mbrtowc decoder seam",
        "wcrtomb",
        "initial TLS",
        "newlocale|duplocale|uselocale|freelocale",
        "crabc_allocator",
    ):
        require(snippet in runner, f"uchar stateful runner omits {snippet}")
    fixture = (ROOT / "compat" / "x86_64" / "libc_uchar_stateful_probe.c").read_text(
        encoding="utf-8"
    )
    for snippet in (
        "C.UTF-8",
        "(size_t)-3",
        "(const char *)1",
        "invalid_c0",
        "invalid_c1",
        "invalid_f5",
        "invalid_80",
        "overlong",
        "encoded_surrogate",
        "beyond_unicode",
        "check_mbrtoc32_split",
        "check_mbrtoc16_split",
        "check_null_states_are_separate",
        "check_c16rtomb_state_machine",
        "__opaque2",
    ):
        require(snippet in fixture, f"uchar stateful fixture omits {snippet}")

    dispatcher = X86_64_DISPATCHER_PATH.read_text(encoding="utf-8")
    require_dispatched_command(
        dispatcher,
        f"{HEADER_ABI_COMMAND_PREFIX}uchar-stateful",
        "libc uchar-stateful header",
        "run_uchar_stateful_header_abi.sh",
    )
    for snippet in (
        "libc-uchar-stateful)",
        "run_libc_uchar_stateful.sh",
    ):
        require(snippet in dispatcher, f"x86 dispatcher omits {snippet}")


TEXT_COMPONENT_COMMAND = "./scripts/dev-x86_64.sh owned-text-locale-numeric-component"
TEXT_COMPONENT_SLICES = (
    "numeric.parse-float-locale",
    "locale.core",
    "text.wide-multibyte",
    "text.iconv",
)


def require_text_component_slices(family: Mapping[str, Any]) -> None:
    """Bind the four text/locale/numeric capability slices to their component.

    Each selection rests on the installed text/locale/numeric component. The
    ledger may select either capability only while that component's machine
    contract carries rows for it and observes every frozen spelling, either as
    an installed-header ET_REL import or through the separate public/private
    locale-alias workload. A future narrowing of the component therefore fails
    here instead of leaving a stale selected-private claim.
    """
    import owned_text_locale_numeric_component_contract as text_component

    slices = require_verified_slices(
        family.get("verified_slice"),
        "family[libc.text-math-locale-stdio].verified_slice",
        family.get("status", ""),
        list(family.get("capabilities", [])),
    )
    try:
        roster = text_component.load_capability_roster(ROOT)
    except text_component.ContractError as error:
        raise LedgerError(f"text component contract is invalid: {error}") from error
    alias_contract = json.loads(
        (ROOT / "compat" / "x86_64" / "locale_alias_contract.json").read_text(encoding="utf-8")
    )
    alias_proved = set(alias_contract["visible_aliases"].values()) | set(
        alias_contract["reverse_visible_aliases"].values()
    )
    for capability in TEXT_COMPONENT_SLICES:
        matching = [entry for entry in slices if entry.get("id") == capability]
        require(
            len(matching) == 1,
            f"libc.text-math-locale-stdio must contain exactly one {capability} slice",
        )
        selected = matching[0]
        require(
            selected.get("capabilities") == [capability],
            f"{capability} slice must select exactly its capability",
        )
        require(
            family.get("status") == "planned",
            f"{capability} slice must not promote libc.text-math-locale-stdio",
        )
        evidence = selected.get("native_evidence")
        require(
            isinstance(evidence, list)
            and TEXT_COMPONENT_COMMAND in [entry.get("command") for entry in evidence],
            f"{capability} slice must use the installed text/locale/numeric component",
        )
        require(
            any(row_capability == capability for row_capability, _row, _roles in text_component.ROWS),
            f"text component contract has no {capability} row",
        )
        unobserved = sorted(
            symbol
            for symbol in roster[capability]
            if symbol not in text_component.PROVIDER_SYMBOLS and symbol not in alias_proved
        )
        require(
            not unobserved,
            f"text component leaves {capability} spellings unobserved: {', '.join(unobserved)}",
        )
        owners = set(nonempty_strings(selected["source_owners"], f"{capability}.source_owners"))
        for owner in (
            "compat/x86_64/owned_text_locale_numeric_component_contract.py",
            "compat/x86_64/run_owned_text_locale_numeric_component.sh",
            "compat/x86_64/owned_text_locale_differential_probe.c",
        ):
            require(owner in owners, f"{capability} source owners omit {owner}")
        for phrase in ("selected-private", "family completion", "public x86 support"):
            require(phrase in selected["description"], f"{capability} description omits {phrase}")


def baseline_capability_ids(path: Path) -> set[str]:
    """Load the checked-in baseline ledger instead of freezing its ID count here."""
    baseline = load_toml(path)
    capabilities = baseline.get("capability")
    require(isinstance(capabilities, list) and capabilities, "baseline capability ledger has no capability records")
    identifiers: set[str] = set()
    for index, entry in enumerate(capabilities):
        location = f"baseline capability[{index}]"
        require(isinstance(entry, Mapping), f"{location} must be a table")
        identifier = entry.get("id")
        require(isinstance(identifier, str) and identifier, f"{location}.id is empty")
        require(identifier not in identifiers, f"baseline capability ledger has duplicate id: {identifier}")
        identifiers.add(identifier)
    return identifiers


def capability_states(data: Mapping[str, Any]) -> list[dict[str, str]]:
    """Derive each mapped capability's contract state from its owning family."""

    rows = []
    for family in data["family"]:
        cited = {
            capability
            for record in family.get("verified_slice", []) or []
            for capability in record.get("capabilities", [])
        }
        for capability in family["capabilities"]:
            if family["status"] == "foundation-verified":
                state = "implemented-foundation"
            elif capability in cited:
                state = "selected-private"
            else:
                state = "missing"
            rows.append({"id": capability, "x86_family": family["id"], "contract_state": state})
    return sorted(rows, key=lambda row: row["id"])


def has_musl_oracle(family: Mapping[str, Any]) -> bool:
    """Whether a parity family names musl as an oracle in its own contract."""
    records = family["oracle"]
    assert isinstance(records, list)
    return any(
        isinstance(record, Mapping)
        and isinstance(record.get("source"), str)
        and "musl" in record["source"].lower()
        for record in records
    )


def validate_static_product_contract(
    contract: Mapping[str, Any], families: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Validate the implemented owned-static product without promoting its owner.

    The private owned-static-sysroot artifacts remain evidence for their narrow
    installed vertical.  This separate contract defines the broader product
    gate that must close before ``sysroot.static-tls`` can become complete.
    Its suite roster, coverage map, and receipt boundary are validated by
    ``static_product_contract.py``; only a published live receipt qualifies it.
    """

    require(
        set(contract) == {
            "schema",
            "owner_family",
            "status",
            "static_family_ids",
            "prerequisite_families",
            "product",
            "mode",
            "inspections",
            "reproducibility",
            "extracted_smoke",
            "coverage",
            "suite",
            "qualification",
        },
        "static product contract keys drifted",
    )
    require(
        contract.get("schema") == EXPECTED_STATIC_PRODUCT_SCHEMA,
        "unexpected static product contract schema",
    )
    require(
        contract.get("owner_family") == "sysroot.static-tls",
        "static product owner must be sysroot.static-tls",
    )
    require(
        contract.get("status") == "implemented-unqualified",
        "checked-in static product contract must remain implemented-unqualified",
    )

    static_family_ids = string_list(
        contract.get("static_family_ids"), "static_product.static_family_ids"
    )
    require(
        tuple(static_family_ids) == ("crt.static-pie", "sysroot.static-tls"),
        "static product static-family roster drifted",
    )
    prerequisite_families = string_list(
        contract.get("prerequisite_families"),
        "static_product.prerequisite_families",
    )
    expected_prerequisites = (
        "oracle.musl-toolchain",
        "libc.headers-layouts",
        "libc.posix-runtime",
        "libc.pthread-tls",
        "libc.text-math-locale-stdio",
        "libc.resolver",
        "libc.c-abi-compat",
        "crt.static-pie",
    )
    require(
        tuple(prerequisite_families) == expected_prerequisites,
        "static product prerequisite roster drifted",
    )
    require(
        set(static_family_ids).issubset(families),
        "static product names an unknown static family",
    )
    require(
        set(prerequisite_families).issubset(families),
        "static product names an unknown prerequisite family",
    )
    owner = families["sysroot.static-tls"]
    require_static_tls_family_evidence(owner, families)
    owner_dependencies = string_list(
        owner.get("depends_on"), "family[sysroot.static-tls].depends_on"
    )
    require(
        tuple(owner_dependencies) == expected_prerequisites,
        "sysroot.static-tls must depend on the owned-static product prerequisites",
    )

    def depends_on_dynamic_startup(identifier: str, seen: set[str]) -> bool:
        if identifier in seen:
            return False
        seen.add(identifier)
        dependencies = families[identifier].get("depends_on")
        assert isinstance(dependencies, list)
        for dependency in dependencies:
            assert isinstance(dependency, str)
            if dependency == "crt.dynamic-startup" or depends_on_dynamic_startup(
                dependency, seen
            ):
                return True
        return False

    for identifier in static_family_ids:
        require(
            not depends_on_dynamic_startup(identifier, set()),
            f"static family {identifier} must not depend on crt.dynamic-startup",
        )

    product = contract.get("product")
    require(isinstance(product, Mapping), "static_product.product must be a table")
    require(
        set(product)
        == {
            "target",
            "source",
            "link_interface",
            "required_target_inputs",
            "rejected_ambient_target_inputs",
        },
        "static_product.product keys drifted",
    )
    require(
        product.get("target") == EXPECTED_TARGET,
        "static product target drifted",
    )
    require(
        product.get("source") == "materialized installed crabc x86-64 sysroot",
        "static product must build from the materialized installed sysroot",
    )
    require(
        product.get("link_interface") == "deterministic owned static link interface",
        "static product requires a deterministic owned static link interface",
    )
    require(
        tuple(string_list(product.get("required_target_inputs"), "static_product.product.required_target_inputs"))
        == (
            "installed crabc headers",
            "crt1.o",
            "rcrt1.o",
            "crti.o",
            "crtn.o",
            "libc.a",
            "libcrabc-builtins.a",
            "accepted allocator backend",
            "explicitly admitted application objects",
        ),
        "static product target-input contract drifted",
    )
    require(
        tuple(string_list(product.get("rejected_ambient_target_inputs"), "static_product.product.rejected_ambient_target_inputs"))
        == ("headers", "CRT", "libc", "libgcc", "compiler-rt", "loader"),
        "static product ambient-input rejection contract drifted",
    )

    modes = contract.get("mode")
    require(isinstance(modes, list), "static_product.mode must be an array")
    expected_modes = (
        ("static-et-exec", "ET_EXEC", "crt1.o", "absent"),
        ("static-pie", "ET_DYN", "rcrt1.o", "absent"),
    )
    actual_modes: list[tuple[str, str, str, str]] = []
    for index, mode in enumerate(modes):
        require(isinstance(mode, Mapping), f"static_product.mode[{index}] must be a table")
        require(
            set(mode) == {"id", "elf_type", "crt_object", "interpreter"},
            f"static_product.mode[{index}] keys drifted",
        )
        values = tuple(mode.get(key) for key in ("id", "elf_type", "crt_object", "interpreter"))
        require(
            all(isinstance(value, str) and value for value in values),
            f"static_product.mode[{index}] has an invalid value",
        )
        actual_modes.append(values)  # type: ignore[arg-type]
    require(tuple(actual_modes) == expected_modes, "static product mode contract drifted")

    inspections = contract.get("inspections")
    require(isinstance(inspections, Mapping), "static_product.inspections must be a table")
    require(
        set(inspections) == {"required", "before_execution"},
        "static_product.inspections keys drifted",
    )
    require(
        tuple(string_list(inspections.get("required"), "static_product.inspections.required"))
        == (
            "link trace",
            "link map",
            "ELF headers",
            "dynamic section",
            "relocations",
            "symbol ownership",
            "TLS segments",
            "stack flags",
            "interpreter absence",
        ),
        "static product inspection contract drifted",
    )
    require(
        inspections.get("before_execution")
        == "reject undeclared target inputs before executing the fixture",
        "static product must reject undeclared inputs before execution",
    )

    reproducibility = contract.get("reproducibility")
    require(isinstance(reproducibility, Mapping), "static_product.reproducibility must be a table")
    require(
        dict(reproducibility)
        == {
            "clean_installed_builds": 2,
            "artifact_set": "declared regular-file artifact set",
            "comparison": "byte-for-byte identical",
            "suite": "same declared static smoke suite",
        },
        "static product reproducibility contract drifted",
    )
    extracted_smoke = contract.get("extracted_smoke")
    require(isinstance(extracted_smoke, Mapping), "static_product.extracted_smoke must be a table")
    require(
        dict(extracted_smoke)
        == {
            "source": "one extracted packaged installed sysroot",
            "suite": "same declared static smoke suite",
        },
        "static product extracted-smoke contract drifted",
    )
    coverage = contract.get("coverage")
    require(isinstance(coverage, Mapping), "static_product.coverage must be a table")
    require(set(coverage) == {"required", "evidence"}, "static_product.coverage keys drifted")
    require(
        tuple(string_list(coverage.get("required"), "static_product.coverage.required"))
        == (
            "argument environment auxiliary-vector and program-name publication",
            "Initial TLS errno and high-alignment initialized and zero-filled TLS",
            "allocator allocation alignment reallocation failure and remote-thread ownership",
            "pthread/C11 creation join/detach synchronization once TSD cancellation atfork/fork and exit behavior",
            "stdio creation buffering byte/block/formatted operations positions errors and exit flushing",
            "pathname descriptor directory metadata process signal and time paths",
            "local socket transport and bounded resolver behavior",
            "constructors destructors atexit-class behavior and ordinary/immediate termination",
            "owned compiler helper whose link fails without libcrabc-builtins.a",
        ),
        "static product coverage contract drifted",
    )
    import static_product_contract as static_product

    try:
        suite_report = static_product.validate_contract(contract)
    except static_product.StaticProductError as error:
        raise LedgerError(f"static product suite contract rejected: {error}") from error
    return {
        "owner_family": "sysroot.static-tls",
        "modes": len(actual_modes),
        "coverage_obligations": len(coverage["required"]),
        "suite_cases": suite_report["case_count"],
    }


def require_performance_release_family(family: Mapping[str, Any]) -> None:
    """Pin performance.release to the runtime and facade readers, not allocator promotion."""
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "performance.release status is invalid")
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], Mapping)
        and set(evidence[0]) == {"state", "command", "scope"}
        and evidence[0].get("state") == ("required" if status == "planned" else "verified")
        and evidence[0].get("command") == EXPECTED_PERFORMANCE_RELEASE_COMMAND
        and evidence[0].get("scope") == EXPECTED_PERFORMANCE_RELEASE_SCOPE,
        "performance.release must pin the runtime/facade-only release reader and its scope",
    )
    require(
        family.get("source_owners") == list(EXPECTED_PERFORMANCE_RELEASE_SOURCE_OWNERS),
        "performance.release source owners changed",
    )


def require_static_tls_family_evidence(
    family: Mapping[str, Any], families: Mapping[str, Mapping[str, Any]]
) -> None:
    """Bind ``sysroot.static-tls`` to the owned static product gate.

    While planned, the family names the real product runner as required
    evidence. Completion additionally needs a published static product receipt
    for the current clean source and every prerequisite family completed; a
    status edit or a stale receipt is never enough.
    """
    status = family.get("status")
    require(status in ALLOWED_STATUSES, "sysroot.static-tls status is invalid")
    evidence = family.get("native_evidence")
    require(
        isinstance(evidence, list) and len(evidence) == 1 and isinstance(evidence[0], Mapping)
        and set(evidence[0]) == {"state", "command", "scope"}
        and evidence[0].get("command") == "./scripts/dev-x86_64.sh owned-static-sysroot"
        and evidence[0].get("state") == ("required" if status == "planned" else "verified"),
        "sysroot.static-tls must name the owned static product gate as its evidence",
    )
    scope = evidence[0].get("scope")
    require(
        isinstance(scope, str)
        and "compat/x86_64/static-product.toml" in scope
        and "published source-bound receipt" in scope
        and "public x86 support" in scope,
        "sysroot.static-tls evidence scope must name the declared suite and receipt boundary",
    )
    if status == "planned":
        return
    if not _receipts_required():
        return
    incomplete = [
        dependency
        for dependency in family.get("depends_on", [])
        if families[dependency].get("status") != "foundation-verified"
    ]
    require(not incomplete, f"sysroot.static-tls cannot complete before {', '.join(incomplete)}")
    import static_product_contract as static_product

    try:
        receipt = static_product.load_publication()
    except static_product.StaticProductError as error:
        raise LedgerError(f"sysroot.static-tls publication rejected: {error}") from error
    require(
        receipt is not None,
        "foundation-verified sysroot.static-tls needs a published static product receipt for current clean source",
    )


def require_signal_header_trace_ownership(family: Mapping[str, Any]) -> None:
    """Keep signal/wait/AIO/poll source ownership tied to direct include traces."""
    artifacts = require_verified_artifacts(
        family.get("verified_artifact"),
        "family[libc.posix-runtime].verified_artifact",
        family.get("status", ""),
    )
    records = {entry["id"]: entry for entry in artifacts}
    # The pthread-owned static-c-thrd-sleep artifact has the same signal leaf,
    # but its exact owners are guarded by require_static_thrd_sleep_artifact.
    signal_ids = (
        "static-c-signal-control",
        "static-c-signal-legacy-aliases",
        "static-c-sysv-signal-helpers",
        "static-c-child-reaping",
        "static-c-wait-extensions",
        "static-c-immediate-termination",
        "static-c-posix-exit",
        "static-c-signal-altstack",
        "static-c-signalfd",
        "static-c-process-signal-execution",
        "static-c-clock-nanosleep",
        "static-c-nanosleep",
        "static-c-usleep",
        "static-c-sleep",
        "static-c-readiness-signal-waits",
        "static-c-event-descriptors",
        "static-c-siginterrupt",
    )
    for artifact_id in signal_ids:
        owners = set(nonempty_strings(records[artifact_id].get("source_owners"), f"{artifact_id}.source_owners"))
        require("include/bits/signal.h" in owners, f"{artifact_id} must own include/bits/signal.h")
    for artifact_id in ("static-c-descriptor-pipeline", "static-c-readiness-signal-waits", "static-c-timerfd"):
        owners = set(nonempty_strings(records[artifact_id].get("source_owners"), f"{artifact_id}.source_owners"))
        require("include/bits/poll.h" in owners, f"{artifact_id} must own include/bits/poll.h")
    for artifact_id in (
        "static-c-sysv-signal-helpers",
        "static-c-signalfd",
        "static-c-clock-nanosleep",
        "static-c-nanosleep",
        "static-c-sleep",
    ):
        owners = set(nonempty_strings(records[artifact_id].get("source_owners"), f"{artifact_id}.source_owners"))
        require("include/sys/types.h" not in owners, f"{artifact_id} must not own transitive include/sys/types.h")
    for runner in ("run_epoll_header_abi.sh", "run_signalfd_header_abi.sh"):
        runner_text = (ROOT / "compat" / "x86_64" / runner).read_text(encoding="utf-8")
        require("signal.h" not in runner_text, f"{runner} must not require transitive signal.h")


def require_unistd_header_trace_ownership(family: Mapping[str, Any]) -> None:
    """Keep direct unistd.h evidence separate from explicit sys/types.h uses."""
    artifacts = require_verified_artifacts(
        family.get("verified_artifact"),
        "family[libc.posix-runtime].verified_artifact",
        family.get("status", ""),
    )
    records = {entry["id"]: entry for entry in artifacts}
    for artifact_id in (
        "static-c-isatty",
        "static-c-ttyname-r",
        "static-c-tcgetpgrp",
        "static-c-tcsetpgrp",
        "static-c-confstr",
        "static-c-fpathconf",
        "static-c-pathconf",
        "static-c-sysconf",
        "static-c-syncfs",
        "static-c-explicit-bzero-swab",
    ):
        owners = set(
            nonempty_strings(
                records[artifact_id].get("source_owners"),
                f"{artifact_id}.source_owners",
            )
        )
        require(
            "include/bits/alltypes.h" in owners,
            f"{artifact_id} must own unistd.h's direct bits/alltypes.h request",
        )
        require(
            "include/sys/types.h" not in owners,
            f"{artifact_id} must not own transitive include/sys/types.h",
        )
    for artifact_id in (
        "static-c-sendfile",
        "static-c-copy-file-range",
        "static-c-credential-observation",
        "static-c-linkat",
        "static-c-readlinkat",
        "static-c-unlinkat",
    ):
        owners = set(
            nonempty_strings(
                records[artifact_id].get("source_owners"),
                f"{artifact_id}.source_owners",
            )
        )
        require(
            "include/sys/types.h" in owners,
            f"{artifact_id} must retain its direct fixture include/sys/types.h",
        )


def completion_family_ids(data: Mapping[str, Any]) -> list[str]:
    """Select the completion scope without removing any frozen family.

    Correctness qualification defers only the performance family. Every
    functional owner and dependency remains a required completion boundary.
    An absent scope retains the full historical qualification contract.
    """
    promotion = data.get("promotion")
    require(isinstance(promotion, Mapping), "promotion must be a table")
    required = nonempty_strings(promotion.get("required_families"), "promotion.required_families")
    scope = data.get("completion")
    if "completion" not in data:
        return required
    require(isinstance(scope, Mapping)
            and set(scope) == {"qualification_profile", "deferred_families"},
            "completion scope fields are invalid")
    profile = scope["qualification_profile"]
    require(isinstance(profile, str) and profile in {"correctness", "full"},
            "completion qualification profile is invalid")
    expected = ["performance.release"] if profile == "correctness" else []
    require(scope["deferred_families"] == expected, "completion deferred families are invalid")
    require(all(identifier in required for identifier in expected), "completion deferred family is absent")
    return [identifier for identifier in required if identifier not in expected]


def public_support_declaration(data: Mapping[str, Any]) -> bool:
    """Check a public declaration without qualifying its executable products.

    Family and capability completion are necessary declarations. Actual native
    qualification and installed-product authorization remain separate checks.
    """
    policy = data.get("policy")
    require(isinstance(policy, Mapping), "policy must be a table")
    public = policy.get("public_support")
    require(isinstance(public, bool), "policy.public_support must be a boolean")
    fixed = {"native_execution_only", "no_emulation", "no_portability_framework", "no_symbol_count_claim"}
    require(set(policy) == fixed | {"public_support"}
            and all(policy[name] is True for name in fixed), "x86 parity policy drifted")
    promotion = data.get("promotion")
    require(isinstance(promotion, Mapping), "promotion must be a table")
    required = promotion.get("required_families")
    require(isinstance(required, list) and tuple(required) == EXPECTED_FAMILIES,
            "promotion family roster drifted")
    active = completion_family_ids(data)
    if not public:
        return False
    families = data.get("family")
    require(isinstance(families, list)
            and all(isinstance(row, Mapping) for row in families)
            and tuple(row.get("id") for row in families) == EXPECTED_FAMILIES,
            "public declaration family roster drifted")
    by_id = {row["id"]: row for row in families}
    incomplete = [name for name in active if by_id[name].get("status") != "foundation-verified"]
    require(not incomplete, "public declaration has incomplete families: " + ", ".join(incomplete))
    owners = {}
    for family in families:
        for capability in string_list(family.get("capabilities"),
                                      f"family[{family['id']}].capabilities", allow_empty=True):
            require(capability not in owners, f"public declaration duplicates capability {capability}")
            require(family.get("status") == "foundation-verified",
                    f"public capability {capability} has an incomplete owner")
            owners[capability] = family["id"]
    require(set(owners) == baseline_capability_ids(ROOT / "compat/crabc-rs/coverage.toml"),
            "public declaration capability coverage differs from the baseline")
    return True


def validate_ledger(
    data: Mapping[str, Any],
    *,
    require_receipts: bool = False,
    header_layout_manifest: Mapping[str, Any] | None = None,
    static_product_contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate one ledger with no reusable state beyond this invocation."""
    receipt_token = _require_receipts.set(require_receipts)
    token = _verified_artifact_cache.set({})
    try:
        return _validate_ledger(
            data,
            header_layout_manifest=header_layout_manifest,
            static_product_contract=static_product_contract,
        )
    finally:
        _verified_artifact_cache.reset(token)
        _require_receipts.reset(receipt_token)


def _validate_ledger(
    data: Mapping[str, Any],
    *,
    header_layout_manifest: Mapping[str, Any] | None = None,
    static_product_contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    require(data.get("schema") == EXPECTED_SCHEMA, "unexpected x86 parity ledger schema")
    require(data.get("target") == EXPECTED_TARGET, "unexpected x86 parity target")
    require(data.get("platform") == EXPECTED_PLATFORM, "unexpected x86 parity platform")
    require(data.get("kernel_msrv") == EXPECTED_KERNEL_MSRV, "unexpected x86 parity kernel MSRV")
    require(data.get("baseline_platform") == "Linux/AArch64 little-endian", "baseline platform changed")
    baseline_path = repository_path(str(data.get("baseline_capability_ledger", "")), "baseline_capability_ledger")
    repository_path(str(data.get("baseline_gate_dispatch", "")), "baseline_gate_dispatch")

    public_support = public_support_declaration(data)

    meanings = data.get("status_meaning")
    require(isinstance(meanings, Mapping), "status_meaning must be a table")
    require(
        all(
            isinstance(meanings.get(name), str) and meanings[name]
            for name in ("foundation_verified", "planned", "verified_artifact")
        ),
        "status meanings are incomplete",
    )

    promotion = data.get("promotion")
    require(isinstance(promotion, Mapping), "promotion must be a table")
    required_families = nonempty_strings(promotion.get("required_families"), "promotion.required_families")
    require(tuple(required_families) == EXPECTED_FAMILIES, "promotion family roster drifted")
    completion_families = completion_family_ids(data)

    excluded = data.get("excluded_surface")
    require(isinstance(excluded, list) and len(excluded) == 1, "exactly one excluded surface is required")
    excluded_entry = excluded[0]
    require(isinstance(excluded_entry, Mapping), "excluded_surface[0] must be a table")
    require(excluded_entry.get("id") == "allocator.native-qualification-private", "private allocator exclusion changed")
    require(isinstance(excluded_entry.get("reason"), str) and excluded_entry["reason"], "allocator exclusion needs a reason")
    for index, path_text in enumerate(nonempty_strings(excluded_entry.get("evidence"), "excluded_surface[0].evidence")):
        repository_path(path_text, f"excluded_surface[0].evidence[{index}]")

    families = data.get("family")
    require(isinstance(families, list), "family must be an array")
    require(len(families) == len(EXPECTED_FAMILIES), "family count drifted")
    ids: set[str] = set()
    orders: list[int] = []
    by_id: dict[str, Mapping[str, Any]] = {}
    status_counts = {status: 0 for status in sorted(ALLOWED_STATUSES)}
    verified_slice_ids: set[str] = set()
    verified_artifact_ids: set[str] = set()
    verified_record_ids: set[str] = set()
    verified_records: dict[str, Mapping[str, Any]] = {}
    for index, entry in enumerate(families):
        location = f"family[{index}]"
        require(isinstance(entry, Mapping), f"{location} must be a table")
        for key in (
            "id",
            "order",
            "depends_on",
            "category",
            "description",
            "aarch64_gates",
            "source_owners",
            "x86_abi_prerequisites",
            "x86_header_prerequisites",
            "native_evidence",
            "oracle",
            "capabilities",
            "status",
        ):
            require(key in entry, f"{location} is missing {key}")
        identifier = entry["id"]
        require(isinstance(identifier, str) and identifier, f"{location}.id is empty")
        require(identifier not in ids, f"duplicate family id: {identifier}")
        require(identifier in EXPECTED_FAMILIES, f"unexpected family id: {identifier}")
        order = entry["order"]
        require(isinstance(order, int) and order > 0, f"{location}.order is invalid")
        category = entry["category"]
        status = entry["status"]
        require(category in ALLOWED_CATEGORIES, f"{location}.category is invalid")
        require(status in ALLOWED_STATUSES, f"{location}.status is invalid")
        require(isinstance(entry["description"], str) and entry["description"], f"{location}.description is empty")
        gates = nonempty_strings(entry["aarch64_gates"], f"{location}.aarch64_gates")
        unknown_gates = sorted(set(gates) - KNOWN_AARCH64_GATES)
        require(not unknown_gates, f"{location} names unknown AArch64 gates: {', '.join(unknown_gates)}")
        for owner_index, path_text in enumerate(nonempty_strings(entry["source_owners"], f"{location}.source_owners")):
            repository_path(path_text, f"{location}.source_owners[{owner_index}]")
        nonempty_strings(entry["x86_abi_prerequisites"], f"{location}.x86_abi_prerequisites")
        nonempty_strings(entry["x86_header_prerequisites"], f"{location}.x86_header_prerequisites")
        if identifier == "libc.headers-layouts":
            require_header_foundation_downstream_evidence(
                entry["native_evidence"], f"{location}.native_evidence", status
            )
        else:
            require_evidence(entry["native_evidence"], f"{location}.native_evidence", status)
        if identifier == "consumer.source-build" and status == "foundation-verified":
            require_lua_source_build_admission(entry)
        require_oracles(entry["oracle"], f"{location}.oracle")
        family_capabilities = string_list(
            entry["capabilities"], f"{location}.capabilities", allow_empty=True
        )
        verified_slice_capabilities: set[str] = set()
        for slice_entry in require_verified_slices(
            entry.get("verified_slice"),
            f"{location}.verified_slice",
            status,
            family_capabilities,
        ):
            slice_id = slice_entry["id"]
            assert isinstance(slice_id, str)
            require(slice_id not in verified_record_ids, f"duplicate verified record id: {slice_id}")
            verified_record_ids.add(slice_id)
            verified_slice_ids.add(slice_id)
            verified_records[slice_id] = slice_entry
            for capability in nonempty_strings(
                slice_entry["capabilities"], f"{location}.verified_slice[{slice_id}].capabilities"
            ):
                require(
                    capability not in verified_slice_capabilities,
                    f"{location}.verified_slice duplicates a capability: {capability}",
                )
                verified_slice_capabilities.add(capability)
        if identifier == "facade.record-owning" and status == "foundation-verified":
            family_capability_set = set(family_capabilities)
            missing_slice_capabilities = sorted(
                family_capability_set - verified_slice_capabilities
            )
            unexpected_slice_capabilities = sorted(
                verified_slice_capabilities - family_capability_set
            )
            require(
                not missing_slice_capabilities and not unexpected_slice_capabilities,
                f"{location}.verified_slice must exactly cover the foundation family capabilities; "
                f"missing: {', '.join(missing_slice_capabilities) or 'none'}; "
                f"unexpected: {', '.join(unexpected_slice_capabilities) or 'none'}",
            )
        for artifact_entry in require_verified_artifacts(
            entry.get("verified_artifact"),
            f"{location}.verified_artifact",
            status,
        ):
            artifact_id = artifact_entry["id"]
            assert isinstance(artifact_id, str)
            require(
                artifact_id not in verified_record_ids,
                f"duplicate verified record id: {artifact_id}",
            )
            verified_record_ids.add(artifact_id)
            verified_artifact_ids.add(artifact_id)
            verified_records[artifact_id] = artifact_entry
        ids.add(identifier)
        orders.append(order)
        by_id[identifier] = entry
        status_counts[status] += 1

    require(tuple(entry["id"] for entry in families) == EXPECTED_FAMILIES, "family table order must equal promotion dependency order")
    require(orders == sorted(orders) and len(orders) == len(set(orders)), "family order values must be unique and ascending")
    require(ids == set(EXPECTED_FAMILIES), "family coverage does not match promotion roster")
    for identifier, entry in by_id.items():
        if entry["status"] != "foundation-verified":
            continue
        dependencies = entry["depends_on"]
        assert isinstance(dependencies, list)
        for dependency in dependencies:
            require(by_id[dependency]["status"] == "foundation-verified",
                    f"foundation-verified family {identifier} depends on planned {dependency}")

    if header_layout_manifest is None:
        header_layout_manifest = load_toml(HEADER_LAYOUT_MANIFEST_PATH)
    header_layout_report = validate_header_layout_manifest(
        by_id["libc.headers-layouts"], header_layout_manifest
    )
    public_header_inventory_count = require_public_header_surface_artifact(
        by_id["libc.headers-layouts"]
    )
    require_performance_release_family(by_id["performance.release"])
    posix_runtime = by_id["libc.posix-runtime"]
    require_posix_native_profile_companions(posix_runtime)
    posix_runtime_admission = require_posix_runtime_family_admission(posix_runtime)
    # The following retained artifacts have explicit ``planned`` ratchets.
    # They remain strict while this family is planned; after, and only after,
    # the full physical admission above, they preserve their leaf boundary
    # without contradicting the admitted family status.
    posix_runtime_leaf = posix_runtime_private_artifact_view(
        posix_runtime, posix_runtime_admission
    )
    require_memory_sync_header_evidence(by_id["libc.headers-layouts"])
    require_memory_locking_header_evidence(by_id["libc.headers-layouts"])
    require_memfd_create_header_evidence(by_id["libc.headers-layouts"])
    require_ctype_header_evidence(by_id["libc.headers-layouts"])
    require_socket_header_evidence(by_id["libc.headers-layouts"])
    require_tcp_header_evidence(by_id["libc.headers-layouts"])
    require_stddef_header_evidence(by_id["libc.headers-layouts"])
    require_socket_messages_header_evidence(by_id["libc.headers-layouts"])
    require_nameser_header_evidence(by_id["libc.headers-layouts"])
    require_quota_header_evidence(by_id["libc.headers-layouts"])
    require_sched_cpu_macros_header_evidence(by_id["libc.headers-layouts"])
    require_fanotify_header_evidence(by_id["libc.headers-layouts"])
    require_inet_address_header_evidence(by_id["libc.headers-layouts"])

    pthread_runtime = by_id["libc.pthread-tls"]
    pthread_admission = require_pthread_runtime_family_admission(
        pthread_runtime, posix_runtime, posix_runtime_admission
    )
    pthread_runtime_leaf = pthread_runtime_private_artifact_view(
        pthread_runtime, pthread_admission
    )
    require_signal_header_trace_ownership(by_id["libc.posix-runtime"])
    require_unistd_header_trace_ownership(by_id["libc.posix-runtime"])
    resolver_family = by_id["libc.resolver"]
    resolver_admission = require_resolver_family_admission(
        resolver_family, posix_runtime, posix_runtime_admission
    )
    resolver_leaf = resolver_private_artifact_view(resolver_family, resolver_admission)
    require_c_abi_compat_family_admission(
        by_id["libc.c-abi-compat"], posix_runtime, posix_runtime_admission
    )
    text_family = by_id["libc.text-math-locale-stdio"]
    text_admission = require_text_math_locale_stdio_family_admission(
        text_family, posix_runtime, posix_runtime_admission
    )
    text_leaf = text_math_locale_stdio_private_artifact_view(text_family, text_admission)
    require_stdio_installed_file_engine_slice(text_leaf)
    require_math_log2_artifact(text_leaf)
    require_uchar_stateful_artifact(text_leaf)
    require_text_component_slices(text_leaf)
    posix_process_leaf = posix_process_private_artifact_view(by_id["compat.posix-process"])
    require_posix_process_abi_admission_artifact(posix_process_leaf)

    musl_oracle = by_id["oracle.musl-toolchain"]
    require(musl_oracle["status"] == "foundation-verified", "musl oracle must remain foundation-verified")
    musl_evidence, _ = require_evidence(
        musl_oracle["native_evidence"], "family[oracle.musl-toolchain].native_evidence", musl_oracle["status"]
    )
    require(
        [entry["command"] for entry in musl_evidence] == ["./scripts/dev-x86_64.sh musl-oracle"],
        "musl oracle must use the closed native musl-oracle command",
    )
    for identifier, family in by_id.items():
        if identifier != "oracle.musl-toolchain" and has_musl_oracle(family):
            dependencies = family["depends_on"]
            assert isinstance(dependencies, list)
            require(
                "oracle.musl-toolchain" in dependencies,
                f"musl-backed family {identifier} must depend on oracle.musl-toolchain",
            )

    baseline_ids = baseline_capability_ids(baseline_path)
    capability_owners: dict[str, str] = {}
    for identifier, family in by_id.items():
        capabilities = string_list(
            family["capabilities"], f"family[{identifier}].capabilities", allow_empty=True
        )
        require(
            len(capabilities) == len(set(capabilities)),
            f"family[{identifier}] maps a capability more than once",
        )
        for capability in capabilities:
            previous = capability_owners.get(capability)
            require(
                previous is None,
                f"baseline capability {capability} is mapped by both {previous} and {identifier}",
            )
            capability_owners[capability] = identifier

    mapped_ids = set(capability_owners)
    stale_ids = sorted(mapped_ids - baseline_ids)
    missing_ids = sorted(baseline_ids - mapped_ids)
    require(not stale_ids, f"parity ledger maps stale baseline capabilities: {', '.join(stale_ids)}")
    require(not missing_ids, f"parity ledger leaves baseline capabilities unmapped: {', '.join(missing_ids)}")

    orders_by_id = {identifier: entry["order"] for identifier, entry in by_id.items()}
    for identifier, entry in by_id.items():
        dependencies = nonempty_strings(entry["depends_on"], f"family[{identifier}].depends_on") if entry["depends_on"] else []
        require(len(dependencies) == len(set(dependencies)), f"family[{identifier}] has duplicate dependencies")
        for dependency in dependencies:
            require(dependency in by_id, f"family[{identifier}] depends on unknown family {dependency}")
            require(orders_by_id[dependency] < orders_by_id[identifier], f"family[{identifier}] dependency {dependency} is not earlier")

    feature_archive_report = validate_feature_archive_roster(data, verified_records)

    if static_product_contract is None:
        static_product_contract = load_toml(STATIC_PRODUCT_CONTRACT_PATH)
    static_product_report = validate_static_product_contract(
        static_product_contract, by_id
    )

    dispatch_source = (ROOT / "scripts" / "dev.sh").read_text(encoding="utf-8")
    used_gates = {gate for family in families for gate in family["aarch64_gates"]}
    missing_dispatch = sorted(gate for gate in used_gates if f"    {gate})" not in dispatch_source and f"    {gate}|" not in dispatch_source)
    require(not missing_dispatch, f"AArch64 gate dispatch does not contain: {', '.join(missing_dispatch)}")

    require_listed_failures(data, "")

    return {
        "schema": EXPECTED_SCHEMA,
        "family_count": len(families),
        "capability_count": len(baseline_ids),
        "capability_owners": capability_owners,
        "status_counts": status_counts,
        "verified_slice_count": len(verified_slice_ids),
        "verified_artifact_count": len(verified_artifact_ids),
        "feature_archive_count": feature_archive_report["feature_archive_count"],
        "verified_feature_archive_count": feature_archive_report[
            "verified_feature_archive_count"
        ],
        "planned_feature_archive_count": feature_archive_report[
            "planned_feature_archive_count"
        ],
        "static_product": static_product_report,
        "header_layout_probe_count": header_layout_report["probe_count"],
        "public_header_inventory_count": public_header_inventory_count,
        "qualification_profile": data.get("completion", {}).get("qualification_profile", "full"),
        "completion_required_families": completion_families,
        "deferred_families": [identifier for identifier in required_families if identifier not in completion_families],
        "performance_qualified": all(family["status"] == "foundation-verified"
                                     for family in families if family["id"] == "performance.release"),
        # Structural declarations do not qualify current native executions or
        # authorize installed products, even when every family is declared done.
        "promotion_ready": False,
        "public_support": public_support,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate the checked-in ledger (default)")
    parser.add_argument("--require-receipts", action="store_true",
                        help="replay current receipts for foundation-verified families")
    arguments = parser.parse_args()
    report = validate_ledger(
        load_toml(LEDGER_PATH), require_receipts=arguments.require_receipts
    )
    print(
        "x86 parity ledger: PASS "
        f"({report['family_count']} families; "
        f"foundation={report['status_counts']['foundation-verified']}; "
        f"planned={report['status_counts']['planned']}; "
        f"promotion_ready={report['promotion_ready']}; "
        f"public_support={report['public_support']})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except LedgerError as error:
        raise SystemExit(f"x86 parity ledger: ERROR: {error}") from error
