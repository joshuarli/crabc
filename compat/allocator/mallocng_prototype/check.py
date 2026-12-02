"""Exercise mallocng lifecycle behavior and replay the fixed allocator syscall costs."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "compat/perf"))
import run_x86_64 as perf

LOADER = "/lib/ld-crabc-x86_64.so.1"
BINARY = "/app/bin/workload"


def stage(work: Path, libc: Path, workload: Path) -> Path:
    work.mkdir()
    for directory in ("lib", "usr/lib", "app/bin", "app/lib"):
        (work / directory).mkdir(parents=True)
    installed = work / "usr/lib/libc.so"
    shutil.copy2(libc, installed)
    os.link(installed, work / LOADER[1:])
    (work / "lib/ld-musl-x86_64.so.1").symlink_to(Path(LOADER).name)
    shutil.copy2(workload, work / BINARY[1:])
    return work


def trace(work: Path, root: Path, name: str, args: list[str]) -> None:
    raw = work / f"{name}-{args[0]}.strace"
    with raw.with_suffix(".markers").open("xb") as markers:
        fd = markers.fileno()
        result = subprocess.run(
            ["/usr/bin/timeout", "-k", "2", "30", "/usr/bin/strace", "-f", "-qq", "-s", "4096",
             "-o", raw, "/usr/sbin/chroot", root, BINARY, *args],
            stdout=subprocess.PIPE, pass_fds=(fd,), check=True,
            env={"LC_ALL": "C", "CRABC_PERF_MARKER_FD": str(fd)},
        )
    if result.stdout != perf.EXPECTED_STDOUT:
        raise ValueError(f"{name} {args}: unexpected output {result.stdout!r}")
    data = raw.read_text()
    for label, summary in (("marked", perf.marker_summary(data, fd)),
                           ("whole", perf.whole_process_summary_from_workload_execve(data, BINARY, args, fd))):
        if summary["status"] != "ok":
            raise ValueError(f"{raw}: {summary}")
        counts = {call: detail["calls"] for call, detail in summary["calls"].items()}
        print(name, *args, label, sum(counts.values()), counts, flush=True)


def check(control: Path, prototype: Path, counts: Path, work: Path) -> None:
    work = work.resolve()
    if not work.is_relative_to(ROOT / ".work/x86_64"):
        raise ValueError("check output must be under .work/x86_64")
    work.mkdir(parents=True, exist_ok=False)
    controls = counts.resolve(strict=True) / "execution/roots"
    workload = controls / "crabc" / BINARY[1:]
    control = control.resolve(strict=True)
    roots = {"mimalloc": stage(work / "mimalloc", control / "usr/lib/libc.so", workload),
             "mallocng": stage(work / "mallocng", prototype / "usr/lib/libc.so", workload)}
    for name, root in {**roots, "musl": controls / "musl"}.items():
        for args in (["startup", "1"], ["allocator_64", "100000"], ["allocator_4k", "50000"]):
            trace(work, root, name, args)
    driver = control / "bin/crabc-cc-dynamic"
    dso = work / "libconstructor.so"
    subprocess.run([driver, "--dynamic-shared-object", "-fno-builtin", HERE / "constructor.c", "-o", dso], check=True)
    for root in roots.values():
        shutil.copy2(dso, root / "app/lib" / dso.name)
    for kind in ("pie", "non-pie"):
        for fixture, source, extra, args in [
            ("lifecycle", HERE / "lifecycle.c", ["--application-runpath", "/app/lib:/usr/lib", "--application-dso", str(dso)], []),
            ("interposition", ROOT / "compat/x86_64/owned_c_allocation_interposition_probe.c", [], ["asprintf"]),
        ]:
            binary = work / f"{fixture}-{kind}"
            subprocess.run([driver, f"--dynamic-{kind}", "-std=c11", "-fno-builtin", source, *extra, "-o", binary], check=True)
            for name, root in roots.items():
                shutil.copy2(binary, root / "app/bin" / binary.name)
                for entry in ([], [LOADER]):
                    command = ["/usr/bin/timeout", "-k", "2", "30", "/usr/sbin/chroot", root, *entry, f"/app/bin/{binary.name}", *args]
                    subprocess.run(command, env={"LC_ALL": "C"}, check=True)
                    print(name, binary.name, "direct" if entry else "kernel", "PASS", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, epilog="Example: %(prog)s --control-sysroot .work/x86_64/control --prototype-root .work/x86_64/prototype/root --counts-work .work/x86_64/counts --work .work/x86_64/comparison")
    parser.add_argument("--control-sysroot", required=True, type=Path, help="Installed dynamic control sysroot with the application compiler")
    parser.add_argument("--prototype-root", required=True, type=Path, help="Execution root printed by build.py")
    parser.add_argument("--counts-work", required=True, type=Path, help="Existing perf-c counts directory with both staged workload binaries")
    parser.add_argument("--work", required=True, type=Path, help="Fresh comparison output directory under .work/x86_64")
    options = parser.parse_args()
    check(options.control_sysroot, options.prototype_root, options.counts_work, options.work)
