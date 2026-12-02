"""Build a private x86-64 execution root for the mallocng comparison."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "compat/x86_64"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))
from compat.allocator.mallocng_prototype.source import build_allocator
from compat.x86_64 import crabc_cc_owned_dynamic as driver
import build_x86_64_owned_dynamic_sysroot as dynamic


def symbols(library: Path) -> set[tuple[str, str, str, str, bool]]:
    output = subprocess.check_output(["/usr/bin/readelf", "--dyn-syms", "-W", library], text=True)
    entries = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[0].removesuffix(":").isdigit():
            _, _, _, kind, binding, visibility, section, name = fields
            entries.add((name, kind, binding, visibility, section == "UND"))
    if not entries:
        raise ValueError(f"{library} has no named dynamic symbols")
    return entries

def build(control: Path, archive: Path, work: Path) -> Path:
    common = dynamic.common
    control = control.resolve(strict=True)
    work = work.resolve()
    if not work.is_relative_to(ROOT / ".work/x86_64") or not control.is_relative_to(ROOT / ".work/x86_64"):
        raise ValueError("the control product and prototype output must be under .work/x86_64")
    driver.validate_installation(control)
    stage = control.with_name(control.name + ".build")
    loader = stage / "ldso-localized.o"
    builtins = stage / "libcrabc-builtins.a"
    work.mkdir(parents=True, exist_ok=False)
    allocator = build_allocator(archive.resolve(strict=True), work / "allocator")
    tools = common.resolve_pinned_producer_tools()
    ar = common.producer_tool_path(tools, "llvm-ar")
    cargo = [tools["rustup"]["path"], "run", common.PINNED_TOOLCHAIN, "cargo"]
    environment = common.deterministic_environment()
    environment["CARGO_BUILD_JOBS"] = "1"
    compile_command = dynamic.release_libc_command(cargo, ["x86-owned-dynamic-runtime"], work, "crabc_mallocng_prototype")
    common.run(compile_command, environment=environment)
    runtime = work / "cargo" / common.TARGET / "release/libc.a"
    selected, _ = common.classify_libc_members(common.run([ar, "t", str(runtime)]).decode().splitlines())
    objects = work / "objects"
    objects.mkdir()
    common.run([ar, "x", str(runtime), *selected], cwd=objects)
    execution = work / "root"
    library = execution / "usr/lib"
    library.mkdir(parents=True)
    command = dynamic.shared_libc_link_command(
        common.native_build_tools.MOLD, dynamic.SHARED_LIBC_DYNAMIC_LIST, None,
        stage / "libc-errno-private.exports", stage / "libc-rust-private.exports",
        objects, selected, builtins, library,
    )
    index = command.index("--whole-archive")
    command[index:index] = [str(allocator), str(loader), "-e", "_start", f"--version-script={stage / 'merged-private.exports'}"]
    common.run(command)
    baseline = control / "usr/lib/libc.so"
    prototype = library / "libc.so"
    expected = symbols(baseline)
    actual = symbols(prototype)
    if expected != actual:
        raise ValueError(f"dynamic symbols differ: added {sorted(actual - expected)}, missing {sorted(expected - actual)}")
    loaders = execution / "lib"
    loaders.mkdir()
    os.link(prototype, loaders / "ld-crabc-x86_64.so.1")
    (loaders / "ld-musl-x86_64.so.1").symlink_to("ld-crabc-x86_64.so.1")
    return execution


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, epilog="Example: %(prog)s --control-sysroot .work/x86_64/control --musl-archive .work/tmp/musl.tar.gz --work .work/x86_64/prototype")
    parser.add_argument("--control-sysroot", required=True, type=Path, help="Installed dynamic control sysroot with its sibling .build stage")
    parser.add_argument("--musl-archive", required=True, type=Path, help="Archive matching the musl_native pin")
    parser.add_argument("--work", required=True, type=Path, help="Fresh prototype output directory under .work/x86_64")
    args = parser.parse_args()
    print(build(args.control_sysroot, args.musl_archive, args.work))
