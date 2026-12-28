#!/usr/bin/env python3
"""Check panic recovery and backtraces in static PIEs that use only Crabc's runtime.

Each fixture links Crabc's CRT, libc and builtins from --sysroot and the
unwinder from --provider, at -Copt-level 0 and 3. Rust's own libc and
libunwind never reach the linker. Works for x86-64 and AArch64.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures"
LINK_ENV = "CRABC_STATIC_RECOVERY_LINK"
PANIC_OUTPUT = ("panic static-control=8\npanic direct main drops=2\npanic resume main drops=3\n"
                "panic direct worker drops=2\npanic resume worker drops=3\npanic worker-join=0\n")
EXPECTED = {
    "static_backtrace": "backtrace named frames, panic hook, main thread, worker thread\n",
    "cleanup": "unwind: backtrace cleanup payload main thread\n",
    "installed_panic_static": PANIC_OUTPUT,
}


def link(arguments: list[str]) -> int:
    """Act as rustc's linker: keep its objects and rlibs, and name every other input."""
    linker, library, provider = os.environ[LINK_ENV].split(os.pathsep)
    lib = Path(library)
    output = arguments[arguments.index("-o") + 1]
    inputs = [item for item in arguments if item.endswith((".o", ".rlib"))]
    return subprocess.run([
        *shlex.split(linker), "-static", "-pie", "--no-dynamic-linker", "--no-undefined", "--eh-frame-hdr",
        "--gc-sections", "-z", "text", "-z", "noexecstack", "-z", "relro", "-z", "now", "-e", "_start",
        f"-Map={output}.map", "-o", output, str(lib / "rcrt1.o"), str(lib / "crti.o"), *inputs, provider,
        str(lib / "libc.a"), str(lib / "libcrabc-builtins.a"), str(lib / "crtn.o"),
    ], check=False).returncode


def default_linker() -> str:
    # GNU ld omits PT_PHDR from static PIEs, which rcrt1.o needs to find its load address.
    for name in ("ld.mold", "mold", "ld.lld"):
        if path := shutil.which(name):
            return path
    raise SystemExit("static recovery needs mold or LLD; pass --linker")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysroot", type=Path, required=True, help="Crabc sysroot, the parent of usr/lib")
    parser.add_argument("--provider", type=Path, required=True, help="libcrabc-unwind.a from unwinder/build.py")
    parser.add_argument("--output", type=Path, required=True, help="new directory for the programs")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default=platform.machine().replace("arm64", "aarch64"),
                        help="target architecture; default: this host's")
    parser.add_argument("--linker", help="mold or LLD command; default: the first on PATH")
    parser.add_argument("--rustc-arg", action="append", default=[], help="extra rustc argument, repeatable")
    parser.add_argument("--frame", type=Path, help="object defining crabc_unwind_call_through; default: gcc on frame.c")
    parser.add_argument("--runner", default="", help="command prefix that runs a program by its absolute path")
    options = parser.parse_args()

    provider = options.provider.resolve(strict=True)
    library = (options.sysroot / "usr/lib").resolve(strict=True)
    linker = options.linker or default_linker()
    output = options.output.resolve()
    output.mkdir(parents=True)
    frame = options.frame
    if frame is None:
        frame = output / "frame.o"
        subprocess.run(["gcc", "-O2", "-fPIC", "-fexceptions", "-fasynchronous-unwind-tables", "-c",
                        str(FIXTURES / "cross_dso/frame.c"), "-o", str(frame)], check=True)
    environment = {**os.environ, LINK_ENV: os.pathsep.join([linker, str(library), str(provider)])}

    failed = False
    for name, expected in EXPECTED.items():
        for level in ("0", "3"):
            program = output / f"{name}-O{level}"
            subprocess.run([
                "rustc", "--edition=2024", "--target", f"{options.arch}-unknown-linux-musl",
                f"-Copt-level={level}", "-Cpanic=unwind", "-Clink-self-contained=no", "-Clinker-flavor=ld.lld",
                f"-Clinker={Path(__file__).resolve()}", f"-Clink-arg={frame.resolve()}", *options.rustc_arg,
                str(FIXTURES / f"{name}.rs"), "-o", str(program),
            ], env=environment, check=True)
            provided = f"{provider.name}(" in Path(f"{program}.map").read_text(encoding="utf-8")
            run = subprocess.run([*shlex.split(options.runner), str(program)], text=True,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
            passed = provided and run.returncode == 0 and run.stdout == expected and run.stderr == ""
            failed |= not passed
            print(f"{name} O{level}: {'ok' if passed else 'FAILED'}")
            if not passed:
                print(f"status {run.returncode}\n{run.stdout}{run.stderr}", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    sys.exit(link(sys.argv[1:]) if LINK_ENV in os.environ else main())
