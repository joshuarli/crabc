"""Exercise a private bitmap-backed Crabc static link in the pinned Linux arm64 VM."""

from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import build_x86_64_owned_sysroot as static


def main() -> None:
    arch = static.native_arch()
    if sys.platform != "linux" or arch["arch"] != "aarch64":
        raise SystemExit("requires native Linux arm64")
    work = ROOT / ".work" / arch["work_name"]
    (work / "tmp").mkdir(parents=True, exist_ok=True)
    env = static.deterministic_environment()
    env.update(CARGO_HOME=str(work / "cargo"), TMPDIR=str(work / "tmp"), CARGO_BUILD_JOBS="2")
    target = arch["target_triple"]
    rustup = static.pinned_rustup()
    runtime = static.pinned_rustc_sysroot(rustup) / "lib/rustlib" / target
    tools = runtime / "bin"

    def run(*cmd: str | Path, timeout: int | None = None) -> None:
        subprocess.run(cmd, cwd=ROOT, env=env, check=True, timeout=timeout)

    with tempfile.TemporaryDirectory(dir=work, prefix="bitmap-") as temp:
        stage = Path(temp)
        cargo = stage / "cargo"
        run(rustup, "run", static.PINNED_TOOLCHAIN, "cargo", "rustc", "-j2", "--locked", "--offline",
            "-p", "crabc-libc", "--lib", "--release", "--no-default-features",
            "--features", "owned-bitmap-allocator", "--target", target, "--target-dir", cargo,
            *static.STATIC_ARCHIVE_PROFILE,
            "--config", f'target.{target}.rustflags=["-Ztls-model=initial-exec","-Ctarget-feature=-outline-atomics"]',
            "--", "--cfg", "crabc_owned_static_sysroot", "-C", "relocation-model=pic", "-C", "panic=abort",
            "-Ztls-model=initial-exec", "-Zmerge-functions=disabled")
        library = stage / "libc.a"
        nm = str(tools / "llvm-nm")
        static.rebuild_libc_archive(
            cargo / target / "release/libc.a", library, llvm_ar=str(tools / "llvm-ar"),
            llvm_nm=nm, llvm_objcopy=str(tools / "llvm-objcopy"),
            stock_runtime_libdir=runtime / "lib", architecture=arch["arch"])
        symbols = static.archive_defined_symbols(nm, library)
        if any(name.startswith(("mi_", "_mi_")) for name in symbols):
            raise SystemExit("unexpected mimalloc provider")
        if not any(name.startswith("_R") and "crabc_allocator" in name for name in symbols):
            raise SystemExit("bitmap allocator absent")

        crt = stage / "crt"
        run(sys.executable, "crt/build_x86_64.py", "--architecture", arch["arch"], "--out-dir", crt)
        helpers = stage / "libcrabc-builtins.a"
        run(sys.executable, "builtins/build.py", "--output", helpers, "--llvm-ar", tools / "llvm-ar",
            "--llvm-nm", nm, "--llvm-readelf", "/usr/bin/readelf", "--ld-lld", "/usr/bin/mold")

        probes = (
            ("tests/fixtures/allocator_test", (), ((),)),
            ("tests/fixtures/native_mimalloc_shadow_abi_test", (), ((),)),
            ("tests/fixtures/allocator_observability_test", (), ((),)),
            ("tests/fixtures/native_mimalloc_tsd_rearm_test", (), ((),)),
            ("compat/x86_64/owned_mimalloc_startup_errno_probe", (), ((),)),
            ("compat/x86_64/owned_static_allocator_remote_probe", (), ((),)),
            ("compat/x86_64/owned_allocator_data_limit_probe", (), (("128",),)),
            ("compat/x86_64/owned_allocator_override_probe", (), ((),)),
            ("compat/x86_64/owned_allocator_override_probe", ("-DFULL_OVERRIDE",), ((),)),
            ("compat/x86_64/owned_native_allocator_fork_probe", (), (
                ("initial",), ("worker",), ("joined",), ("repeat",), ("underscore",),
                ("registration-retained",), ("synccall-create",))),
        )
        for probe, flags, scenarios in probes:
            obj = stage / "probe.o"
            run(arch["linker"], "-O2", "-fPIE", "-fno-builtin", "-nostdinc", "-isystem", "include",
                *flags, "-c", probe + ".c", "-o", obj)
            for entry, mode in (("crt1.o", "-no-pie"), ("rcrt1.o", "-pie")):
                binary = stage / "probe"
                run(arch["linker"], "-static", mode, "-Wl,--no-dynamic-linker", "-nostdlib",
                    crt / entry, crt / "crti.o", obj, "-Wl,--start-group", library, helpers,
                    "-Wl,--end-group", crt / "crtn.o", "-o", binary)
                elf = subprocess.check_output(["/usr/bin/readelf", "-hlWd", binary], env=env, text=True)
                kind = "EXEC" if mode == "-no-pie" else "DYN"
                if "INTERP" in elf or "(NEEDED)" in elf or not any(
                    line.split()[:2] == ["Type:", kind] for line in elf.splitlines()
                ):
                    raise SystemExit(f"{probe} was not linked as static {kind}")
                for args in scenarios:
                    print(entry, probe, *flags, *args, flush=True)
                    run(binary, *args, timeout=90)


if __name__ == "__main__":
    main()
