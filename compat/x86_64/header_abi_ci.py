#!/usr/bin/env python3
"""Select changed-only hosted header ABI checks with explicit input families."""

import argparse
import os
import subprocess
from collections.abc import Iterable

# The dispatcher, pinned native image and oracle affect every enrolled leaf.
COMMON_INPUTS = frozenset({
    ".github/workflows/ci.yml",
    ".github/workflows/actions.lock",
    "bootstrap/buildlib-tasks",
    "bootstrap/buildlib-tasks.lock",
    "compat/upstreams.toml",
    "compat/x86_64/core_image.py",
    "compat/x86_64/header_abi_cases.txt",
    "compat/x86_64/header_abi_ci.py",
    "compat/x86_64/musl_oracle.py",
    "compat/x86_64/musl_oracle_probe.c",
    "compat/x86_64/native_arch.py",
    "compat/x86_64/run_musl_oracle.sh",
    "compat/x86_64/tests/header_abi_dispatch.py",
    "compat/x86_64/tests/test_header_abi_ci.py",
    "docker/x86_64-mold-gcc",
    "docker/x86_64-musl-oracle-gcc",
    "rust-toolchain.toml",
    "scripts/dev-x86_64.sh",
    "scripts/test_python.py",
})
COMMON_PREFIXES = ("include/", "docker/image/")
CASE_INPUTS = {
    "child-reaping": frozenset({
        "compat/x86_64/run_child_reaping_header_abi.sh",
        "compat/x86_64/child_reaping_header_abi_probe.c",
        "compat/x86_64/child_reaping_header_abi_probe.cpp",
        "compat/x86_64/tests/test_child_reaping_header_abi.py",
    }),
    "ctype": frozenset({
        "compat/x86_64/run_ctype_header_abi.sh",
        "compat/x86_64/ctype_header_abi_probe.c",
        "compat/x86_64/ctype_header_abi_probe.cpp",
        "compat/x86_64/tests/test_ctype_header_abi.py",
    }),
    "dirent": frozenset({
        "compat/x86_64/run_dirent_header_abi.sh",
        "compat/x86_64/dirent_header_abi_probe.c",
        "compat/x86_64/dirent_header_abi_probe.cpp",
        "compat/x86_64/tests/test_dirent_header_abi.py",
    }),
    "epoll": frozenset({
        "compat/x86_64/run_epoll_header_abi.sh",
        "compat/x86_64/epoll_header_abi_probe.c",
        "compat/x86_64/epoll_header_abi_probe.cpp",
        "compat/x86_64/tests/test_epoll_header_abi.py",
    }),
    "filesystem-capacity": frozenset({
        "compat/x86_64/run_filesystem_capacity_header_abi.sh",
        "compat/x86_64/filesystem_capacity_header_abi_probe.c",
        "compat/x86_64/filesystem_capacity_header_abi_probe.cpp",
        "compat/x86_64/tests/test_filesystem_capacity_header_abi.py",
    }),
    "locale-multibyte": frozenset({
        "compat/x86_64/run_locale_multibyte_header_abi.sh",
        "compat/x86_64/locale_multibyte_header_abi_probe.c",
        "compat/x86_64/locale_multibyte_header_abi_probe.cpp",
        "compat/x86_64/tests/test_locale_multibyte_header_abi.py",
    }),
    "math-complex": frozenset({
        "compat/x86_64/run_math_complex_header_abi.sh",
        "compat/x86_64/math_complex_header_abi_probe.c",
        "compat/x86_64/math_complex_header_abi_probe.cpp",
        "compat/x86_64/tests/test_math_complex_header_abi.py",
    }),
    "memfd-create": frozenset({
        "compat/x86_64/run_memfd_create_header_abi.sh",
        "compat/x86_64/memfd_create_header_abi_probe.c",
        "compat/x86_64/memfd_create_header_abi_probe.cpp",
        "compat/x86_64/tests/test_memfd_create_header_abi.py",
    }),
    "memory-locking": frozenset({
        "compat/x86_64/run_memory_locking_header_abi.sh",
        "compat/x86_64/memory_locking_header_abi_probe.c",
        "compat/x86_64/memory_locking_header_abi_probe.cpp",
        "compat/x86_64/tests/test_memory_locking_header_abi.py",
    }),
    "sched-cpu-macros": frozenset({
        "compat/x86_64/run_sched_cpu_macros_header_abi.sh",
        "compat/x86_64/sched_cpu_macros_header_abi_probe.c",
        "compat/x86_64/sched_cpu_macros_header_abi_probe.cpp",
        "compat/x86_64/tests/test_sched_cpu_macros_header_abi.py",
    }),
    "select": frozenset({
        "compat/x86_64/run_select_header_abi.sh",
        "compat/x86_64/select_header_abi_probe.c",
        "compat/x86_64/select_header_abi_probe.cpp",
        "compat/x86_64/tests/test_select_header_abi.py",
    }),
    "stddef": frozenset({
        "compat/x86_64/run_stddef_header_abi.sh",
        "compat/x86_64/stddef_header_abi_probe.c",
        "compat/x86_64/stddef_header_abi_probe.cpp",
        "compat/x86_64/tests/test_stddef_header_abi.py",
    }),
    "stdio-permanent-fileno": frozenset({
        "compat/x86_64/run_stdio_permanent_fileno_header_abi.sh",
        "compat/x86_64/stdio_permanent_fileno_header_abi_probe.c",
        "compat/x86_64/stdio_permanent_fileno_header_abi_probe.cpp",
        "compat/x86_64/tests/test_stdio_permanent_fileno_header_abi.py",
    }),
    "syncfs": frozenset({
        "compat/x86_64/run_syncfs_header_abi.sh",
        "compat/x86_64/syncfs_header_abi_probe.c",
        "compat/x86_64/syncfs_header_abi_probe.cpp",
        "compat/x86_64/tests/test_syncfs_header_abi.py",
    }),
    "sys-time-direct": frozenset({
        "compat/x86_64/run_sys_time_direct_header_abi.sh",
        "compat/x86_64/sys_time_direct_header_abi_probe.c",
        "compat/x86_64/sys_time_direct_header_abi_probe.cpp",
        "compat/x86_64/tests/test_sys_time_direct_header_abi.py",
    }),
    "tcp": frozenset({
        "compat/x86_64/run_tcp_header_abi.sh",
        "compat/x86_64/tcp_header_abi_probe.c",
        "compat/x86_64/tcp_header_abi_probe.cpp",
        "compat/x86_64/tests/test_tcp_header_abi.py",
    }),
    "temporary-names": frozenset({
        "compat/x86_64/run_temporary_names_header_abi.sh",
        "compat/x86_64/temporary_names_header_abi_probe.c",
        "compat/x86_64/temporary_names_header_abi_probe.cpp",
        "compat/x86_64/tests/test_temporary_names_header_abi.py",
    }),
    "termios": frozenset({
        "compat/x86_64/run_termios_header_abi.sh",
        "compat/x86_64/termios_header_abi_probe.c",
        "compat/x86_64/termios_header_abi_probe.cpp",
        "compat/x86_64/tests/test_termios_header_abi.py",
    }),
    "time": frozenset({
        "compat/x86_64/run_time_header_abi.sh",
        "compat/x86_64/time_header_abi_probe.c",
        "compat/x86_64/time_header_abi_probe.cpp",
        "compat/x86_64/tests/test_time_header_abi.py",
    }),
    "timeval-transitive": frozenset({
        "compat/x86_64/run_timeval_transitive_header_abi.sh",
        "compat/x86_64/timeval_transitive_header_abi_probe.c",
        "compat/x86_64/timeval_transitive_header_abi_probe.cpp",
        "compat/x86_64/tests/test_timeval_transitive_header_abi.py",
    }),
    "types": frozenset({
        "compat/x86_64/run_types_header_abi.sh",
        "compat/x86_64/types_header_abi_probe.c",
        "compat/x86_64/types_header_abi_probe.cpp",
        "compat/x86_64/tests/test_types_header_abi.py",
    }),
    "vector-io": frozenset({
        "compat/x86_64/run_vector_io_header_abi.sh",
        "compat/x86_64/vector_io_header_abi_probe.c",
        "compat/x86_64/vector_io_header_abi_probe.cpp",
        "compat/x86_64/tests/test_vector_io_header_abi.py",
    }),
    "wait-extensions": frozenset({
        "compat/x86_64/run_wait_extensions_header_abi.sh",
        "compat/x86_64/wait_extensions_header_abi_probe.c",
        "compat/x86_64/wait_extensions_header_abi_probe.cpp",
        "compat/x86_64/tests/test_wait_extensions_header_abi.py",
    }),
}


def selected(changed: Iterable[str]) -> list[str]:
    """Return the enrolled leaves touched by common or leaf-specific inputs."""
    paths = set(changed)
    if paths & COMMON_INPUTS or any(path.startswith(COMMON_PREFIXES) for path in paths):
        return sorted(CASE_INPUTS)
    return sorted(case for case, inputs in CASE_INPUTS.items() if paths & inputs)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--all", action="store_true")
    scope.add_argument("--changed", metavar="BASE")
    args = parser.parse_args()
    if args.all:
        for case in sorted(CASE_INPUTS):
            print(case)
        return 0

    # --no-renames includes the removed name when an input is moved away.
    # NUL termination preserves exact paths even with spaces and newlines.
    changed = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", f"{args.changed}...HEAD", "--"],
        check=True, stdout=subprocess.PIPE,
    ).stdout
    paths = (os.fsdecode(path) for path in changed.split(b"\0") if path)
    for case in selected(paths):
        print(case)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
