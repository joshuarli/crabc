#!/usr/bin/env python3
"""Link-level proof that rcrt1 is a real static-PIE startup object."""

from __future__ import annotations

import os
import platform
import resource
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TEST_ENVIRONMENT = "aarch64"


CRT_ROOT = Path(__file__).resolve().parents[1]
ROOT = CRT_ROOT.parent
sys.path.insert(0, str(ROOT))
from scripts.rust_toolchain import pinned_toolchain
BUILDER = CRT_ROOT / "build.py"
FIXTURE = CRT_ROOT / "fixtures" / "static_pie_fixture.rs"
TARGET = "aarch64-unknown-linux-musl"
PINNED_TOOLCHAIN = pinned_toolchain(ROOT)

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
ET_DYN = 3
EM_AARCH64 = 183
DT_NULL = 0
DT_NEEDED = 1
DT_RELA = 7
DT_RELASZ = 8
DT_RELR = 36
R_AARCH64_RELATIVE = 1027


def toolchain_rustc() -> list[str]:
    rustup = shutil.which("rustup")
    if rustup is None:
        raise unittest.SkipTest("rustup is unavailable")
    return [rustup, "run", PINNED_TOOLCHAIN, "rustc"]


def link_editor() -> str:
    candidate = shutil.which("ld.lld")
    if candidate is None:
        raise unittest.SkipTest("ld.lld is unavailable")
    return candidate


def inspect_static_pie(path: Path, *, packed_relr: bool) -> None:
    data = path.read_bytes()
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    _, elf_type, machine, _, _, program_offset, _, _, _, program_size, program_count, *_ = header
    if elf_type != ET_DYN or machine != EM_AARCH64:
        raise AssertionError(f"expected AArch64 ET_DYN static PIE, got type={elf_type} machine={machine}")
    dynamic: tuple[int, int] | None = None
    interpreter_found = False
    for index in range(program_count):
        offset = program_offset + index * program_size
        program_type, _, file_offset, _, _, file_size, _, _ = struct.unpack_from("<IIQQQQQQ", data, offset)
        if program_type == PT_INTERP:
            interpreter_found = True
        if program_type == PT_DYNAMIC:
            dynamic = (file_offset, file_size)
    if interpreter_found:
        raise AssertionError("static PIE unexpectedly has PT_INTERP")
    if dynamic is None:
        raise AssertionError("static PIE lacks PT_DYNAMIC relocation metadata")
    dynamic_offset, dynamic_size = dynamic
    needed = False
    tags: set[int] = set()
    for offset in range(dynamic_offset, dynamic_offset + dynamic_size, 16):
        tag, _ = struct.unpack_from("<qQ", data, offset)
        if tag == DT_NULL:
            break
        tags.add(tag)
        if tag == DT_NEEDED:
            needed = True
    if needed:
        raise AssertionError("static PIE unexpectedly has DT_NEEDED")
    if packed_relr:
        if DT_RELR not in tags:
            raise AssertionError("packed static PIE lacks DT_RELR")
    elif DT_RELA not in tags:
        raise AssertionError("static PIE lacks DT_RELA")


def program_headers(data: bytes) -> list[tuple[int, int, int, int, int, int, int, int]]:
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    program_offset, program_size, program_count = header[5], header[9], header[10]
    return [struct.unpack_from("<IIQQQQQQ", data, program_offset + index * program_size)
            for index in range(program_count)]


def retarget_last_relative_relocation(path: Path, target: int, suffix: str) -> Path:
    data = path.read_bytes()
    headers = program_headers(data)
    dynamic = next(header for header in headers if header[0] == PT_DYNAMIC)
    tags: dict[int, int] = {}
    for offset in range(dynamic[2], dynamic[2] + dynamic[5], 16):
        tag, value = struct.unpack_from("<qQ", data, offset)
        if tag == DT_NULL:
            break
        tags[tag] = value
    load = next(header for header in headers
                if header[0] == PT_LOAD and header[3] <= tags[DT_RELA] < header[3] + header[5])
    table = load[2] + tags[DT_RELA] - load[3]
    relative = [offset for offset in range(table, table + tags[DT_RELASZ], 24)
                if struct.unpack_from("<Q", data, offset + 8)[0] & 0xFFFFFFFF == R_AARCH64_RELATIVE]
    if len(relative) < 2:
        raise AssertionError("fixture needs an earlier relative relocation to precede the retargeted one")
    mutable = bytearray(data)
    struct.pack_into("<Q", mutable, relative[-1], target)
    changed = path.with_name(path.name + suffix)
    changed.write_bytes(mutable)
    changed.chmod(0o755)
    return changed


def aarch64_rust_target_installed() -> bool:
    """Whether the pinned toolchain has the AArch64 standard library."""
    rustup = shutil.which("rustup")
    if rustup is None:
        return False
    completed = subprocess.run(
        [rustup, "run", PINNED_TOOLCHAIN, "rustc", "--print", "target-libdir", "--target", TARGET],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False,
    )
    return completed.returncode == 0 and Path(completed.stdout.strip()).is_dir()


def shift_relro_start(executable: Path) -> None:
    """Leave the relocated word in the same 16K page but outside the first declared 4K page."""
    data = bytearray(executable.read_bytes())
    headers = program_headers(data)
    index = next(i for i, ph in enumerate(headers) if ph[0] == 0x6474E552)
    kind, flags, offset, va, pa, filesz, memsz, align = headers[index]
    if va % 65536 or min(filesz, memsz) <= 4096:
        raise AssertionError("expected 64K-aligned RELRO spanning multiple 4K pages")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    struct.pack_into("<IIQQQQQQ", data, phoff + index * 56, kind, flags, offset + 4096,
                     va + 4096, pa + 4096, filesz - 4096, memsz - 4096, align)
    executable.write_bytes(data)


def disable_core_dump() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class StaticPieLinkTests(unittest.TestCase):
    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "aarch64", "native AArch64")
    def test_owned_relro_follows_at_pagesz(self) -> None:
        from scripts import native_build_tools

        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            fixture = work / "probe.o"
            subprocess.run(toolchain_rustc() + [
                "--edition=2021", "--crate-type=lib", "--emit=obj", "--target", TARGET,
                "-C", "panic=abort", "-C", "relocation-model=pic",
                str(CRT_ROOT / "fixtures/aarch64_relro.rs"), "-o", fixture,
            ], check=True)
            for profile in ("compatibility", "hardened"):
                crt = work / profile
                subprocess.run([
                    sys.executable, CRT_ROOT / "build_x86_64.py", "--architecture", "aarch64",
                    "--hardening-profile", profile, "--out-dir", crt,
                ], check=True)
                for entry in ("_start", "page16k", "page64k", "invalid_page"):
                    with self.subTest(profile=profile, entry=entry):
                        exe = work / entry
                        subprocess.run([
                            native_build_tools.MOLD, "-pie", "-static", "--no-dynamic-linker",
                            "--no-undefined", "-z", "noexecstack", "-z", "relro", "-z", "now",
                            "-e", entry, crt / "rcrt1.o", crt / "crti.o", fixture, crt / "crtn.o", "-o", exe,
                        ], check=True)
                        inspect_static_pie(exe, packed_relr=False)
                        if entry == "invalid_page":
                            self.assertEqual(subprocess.run([exe], check=False).returncode, 127)
                            continue
                        if entry == "_start":
                            write = subprocess.run([exe, "write"], preexec_fn=disable_core_dump, check=False)
                            self.assertEqual(write.returncode, -signal.SIGSEGV)
                        shift_relro_start(exe)
                        self.assertEqual(subprocess.run([exe], check=False).returncode, 0)
                        write = subprocess.run([exe, "write"], preexec_fn=disable_core_dump, check=False)
                        writable = entry == "_start" and os.sysconf("SC_PAGESIZE") == 4096
                        self.assertEqual(write.returncode, 0 if writable else -signal.SIGSEGV)

    # These objects are built for the paused AArch64 target, which a host
    # without that target's standard library cannot compile.
    @unittest.skipUnless(aarch64_rust_target_installed(), "AArch64 Rust target is not installed")
    def test_rcrt1_links_as_dependency_free_static_pie(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            crt_output = work / "crt"
            build = subprocess.run(
                [sys.executable, str(BUILDER), "--out-dir", str(crt_output)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr.decode(errors="replace"))

            fixture_object = work / "static_pie_fixture.o"
            compile = subprocess.run(
                toolchain_rustc()
                + [
                    "--edition=2021",
                    "--crate-type=lib",
                    "--emit=obj",
                    "--target",
                    TARGET,
                    "-C",
                    "panic=abort",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "relocation-model=pic",
                    "--remap-path-prefix",
                    f"{ROOT}=/crabc",
                    str(FIXTURE),
                    "-o",
                    str(fixture_object),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(compile.returncode, 0, compile.stderr.decode(errors="replace"))

            variants = (
                ("rela", (), False),
                ("relr", ("--pack-dyn-relocs=relr",), True),
            )
            for name, relocation_arguments, packed_relr in variants:
                executable = work / ("static-pie-" + name)
                link = subprocess.run(
                    [
                        link_editor(),
                        "-pie",
                        "-static",
                        "--no-dynamic-linker",
                        "-e",
                        "_start",
                        *relocation_arguments,
                        str(crt_output / "rcrt1.o"),
                        str(crt_output / "crti.o"),
                        str(fixture_object),
                        str(crt_output / "crtn.o"),
                        "-o",
                        str(executable),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(
                    link.returncode,
                    0,
                    link.stderr.decode(errors="replace"),
                )
                inspect_static_pie(executable, packed_relr=packed_relr)
                if platform.system() == "Linux" and platform.machine() == "aarch64":
                    execute = subprocess.run(
                        [str(executable)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(
                        execute.returncode,
                        0,
                        execute.stderr.decode(errors="replace"),
                    )
                    if not packed_relr:
                        headers = program_headers(executable.read_bytes())
                        read_only = next(header for header in headers if header[0] == PT_LOAD and not header[1] & 2)
                        writable = [header for header in headers if header[0] == PT_LOAD and header[1] & 2][-1]
                        for target, suffix in (((read_only[3] + 7) & -8, ".read-only-target"),
                                               ((writable[3] + writable[6] + 7) & -8, ".past-writable-target")):
                            retargeted = subprocess.run(
                                [str(retarget_last_relative_relocation(executable, target, suffix))],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                            )
                            self.assertEqual(retargeted.returncode, 127,
                                             f"{suffix}: {retargeted.stderr.decode(errors='replace')}")


if __name__ == "__main__":
    unittest.main()
