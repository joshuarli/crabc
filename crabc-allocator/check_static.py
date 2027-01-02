"""Exercise a private bitmap-backed Crabc static link in the pinned native Linux image."""

import argparse
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import build_x86_64_owned_sysroot as static
from compat.x86_64 import owned_static_sysroot_package as package
from compat.x86_64 import run_core_tests as child


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Example: %(prog)s --output .work/x86_64/sysroot. Ctrl-C cancels the current "
               "step and discards unpublished files (status 130). A second interrupt can force exit.",
    )
    parser.add_argument("--output", type=Path, metavar="NEW_DIRECTORY",
                        help="keep the tested static link inputs under NEW_DIRECTORY/usr/lib")
    output = parser.parse_args().output
    if output is not None:
        output = package.prospective_path(output, "sysroot output")
        if output.exists():
            parser.error(f"sysroot output already exists: {output}")
    arch = static.native_arch()
    x86 = arch["arch"] == "x86_64"
    if sys.platform != "linux":
        raise SystemExit("requires native Linux")
    work = ROOT / ".work" / arch["work_name"]
    (work / "tmp").mkdir(parents=True, exist_ok=True)
    env = static.deterministic_environment()
    env.update(CARGO_HOME=str(work / "cargo"), TMPDIR=str(work / "tmp"), CARGO_BUILD_JOBS="2")
    target = arch["target_triple"]
    rustup = static.pinned_rustup()
    runtime = static.pinned_rustc_sysroot(rustup) / "lib/rustlib" / target
    tools = runtime / "bin"

    def run(*cmd: str | Path, timeout: int | None = None) -> None:
        with subprocess.Popen(cmd, cwd=ROOT, env=env, start_new_session=True) as process:
            try:
                status = process.wait(timeout=timeout)
            except BaseException:
                child.terminate_owned_group(process)
                raise
            if status:
                raise subprocess.CalledProcessError(status, cmd)

    with tempfile.TemporaryDirectory(dir=work, prefix="bitmap-") as temp:
        stage = Path(temp)
        cargo = stage / "cargo"
        run(rustup, "run", static.PINNED_TOOLCHAIN, "cargo", "rustc", "-j2", "--locked", "--offline",
            "-p", "crabc-libc", "--lib", "--release", "--no-default-features",
            "--features", "x86-owned-static-runtime", "--target", target, "--target-dir", cargo,
            *static.STATIC_ARCHIVE_PROFILE,
            *(static.TARGET_TLS_CONFIG if x86 else (
                "--config",
                f'target.{target}.rustflags=["-Ztls-model=initial-exec","-Ctarget-feature=-outline-atomics"]')),
            "--", "--cfg", "crabc_owned_static_sysroot", "-C", "relocation-model=pic", "-C", "panic=abort",
            *(("-C", "code-model=small") if x86 else ()),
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
        run(sys.executable, "crt/build_x86_64.py", "--architecture", arch["arch"], "--out-dir", crt,
            "--llvm-objdump", tools / "llvm-objdump")
        helpers = stage / "libcrabc-builtins.a"
        if x86:
            run(sys.executable, "builtins/build_x86_64.py", "--output", helpers,
                "--provenance", stage / "builtins.json", "--verify-reproducible")
        else:
            run(sys.executable, "builtins/build.py", "--output", helpers, "--llvm-ar", tools / "llvm-ar",
                "--llvm-nm", nm, "--llvm-readelf", "/usr/bin/readelf", "--ld-lld", "/usr/bin/mold")

        probes = (
            ("tests/fixtures/allocator_test", (), ((),)),
            ("tests/fixtures/native_allocator_abi_test", (), ((),)),
            ("tests/fixtures/native_allocator_initial_remote_free_test", (), ((),)),
            ("tests/fixtures/allocator_observability_test", (), ((),)),
            ("tests/fixtures/native_allocator_tsd_rearm_test", (), ((),)),
            ("compat/x86_64/owned_allocator_startup_errno_probe", (), ((),)),
            ("compat/x86_64/owned_allocator_startup_probe", (), ((),)),
            ("compat/x86_64/owned_static_allocator_remote_probe", (), ((),)),
            ("compat/x86_64/owned_allocator_data_limit_probe", (), (("128",),)),
            ("compat/x86_64/owned_allocator_idle_probe", (), ((),)),
            ("compat/x86_64/owned_allocator_override_probe", (), ((),)),
            ("compat/x86_64/owned_allocator_override_probe", ("-DFULL_OVERRIDE",), ((),)),
            # With the default 300 creations synccall-create took a hosted runner five minutes. musl
            # is as slow on two processors. run_owned_native_allocator_fork.sh runs all of them.
            ("compat/x86_64/owned_native_allocator_fork_probe", ("-DCREATIONS=30",), (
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
                    # The limit is only for a real hang.
                    run(binary, *args, timeout=300)

        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=output.parent, prefix=".bitmap-") as directory:
                root = Path(directory) / "sysroot"
                for source in (library, helpers, *(crt / name for name in static.CRT_OBJECTS)):
                    static.copy_artifact(source, root / "usr/lib" / source.name)
                package.publish_noreplace(root, output, "sysroot output")
            print(f"Retained static link inputs in {output / 'usr/lib'}")


if __name__ == "__main__":
    try:
        with child.cancellation_handlers():
            main()
    except child.CoreTestInterrupted as error:
        print("Interrupted. Rerun to repeat qualification.", file=sys.stderr)
        signal.signal(error.signal_number, signal.SIG_DFL)
        signal.raise_signal(error.signal_number)
    except package.PackageError as error:
        raise SystemExit(str(error)) from error
