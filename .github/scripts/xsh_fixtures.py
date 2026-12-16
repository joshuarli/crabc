#!/usr/bin/env python3
"""Replay release harnesses at Cargo's embedded paths in the XSH test image."""

import os
from pathlib import Path
import platform
import subprocess
import sys

from xsh_guest import REFLINK, guest
from xsh_pair import check_digest, check_source, test_image


arch = platform.machine()
provider = sys.argv[1]
root = Path.cwd() / ".work/xsh-forge-qualification"
source = root / "xsh"
stage = root / "replay"
evidence = root / provider
release = Path((stage / "release").read_text())
work = release.parents[2] / "xsh"
check_source(source, arch)
image, identity = test_image(source, arch)
subprocess.run(["sudo", "chown", str(os.getuid()), evidence], check=True)
for binary in ("xsh", "xsht", "xshi", "xsh-test-helper", "core_compat_extra", "linux_priv", "integration"):
    label = binary if binary in ("xsh", "xsht", "xshi", "xsh-test-helper") else "xsh-" + binary
    check_digest(stage / binary, (evidence / (label + ".sha256")).read_text().strip())

base = ["docker", "run", "--rm", "--init", "--platform", identity, "--workdir", str(work),
        "-v", f"{source}:{work}:ro", "-v", f"{stage}:{release}:ro",
        "--network", "none", "--tmpfs", "/tmp:nodev,exec,mode=1777"]
core = release / "core_compat_extra"
split = ("split::test_dev_zero", "split::test_number_by_bytes_dev_zero")
coverage = "runtime::coverage::xsh_native_tests"
failed = False


def run(label: str, options: list[str], command: list[str | Path],
        expected: tuple[str, ...] = (), refusal: bool = False, timeout: int = 1200) -> None:
    global failed
    path = evidence / (label + ".log")
    with path.open("wb") as log:
        name = f"xsh-{label}"
        try:
            status = subprocess.run([*base, "--name", name, *options, image, *command], stdout=log,
                                    stderr=subprocess.STDOUT, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], check=True)
            status = 124
    output = path.read_text(errors="replace")
    lines = output.splitlines()
    if refusal:
        valid = status == 101 and "BLOCKED:" in output and f"test {REFLINK} ... FAILED" in lines
    else:
        valid = status == 0 and "running 0 tests" not in lines and all(
            f"test {case} ... ok" in lines for case in expected)
    if not valid:
        print(output[-1800:], flush=True)
    print(label, status, valid, flush=True)
    failed |= not valid


priv = ["--privileged"]
run("xsh-core_compat_extra-privileged", priv,
    [core, "--ignored", "privilege::", "rm::", "cp::privileged::", "--skip", REFLINK])
run("xsh-core_compat_extra-quota", ["--cpus=0.01", "--memory=1g", "--user=1000:1000"],
    [core, "--test-threads=1", "--exact", *split], split)
(source / ".work").mkdir(exist_ok=True)
subprocess.run(["sudo", "modprobe", "loop"])
subprocess.run(["sudo", "losetup", "-f"])
run("xsh-linux_priv-privileged", [*priv, "--tmpfs", f"{work}/.work:nodev,exec"],
    ["sh", "-ec", """
device=$(losetup -f)
echo "loop fixture $device"
test -b "$device"
exec "$1" --ignored --show-output
""", "loop", release / "linux_priv"], ("linux_priv_loop_attach_list_and_detach_release_device",))
if "skipped:" in (evidence / "xsh-linux_priv-privileged.log").read_text(errors="replace"):
    failed = True

accelerated = Path("/dev/kvm").exists()
print(arch, "/dev/kvm", accelerated, flush=True)
pending = arch == "aarch64" and not accelerated
run("refusal-control", [], [core, "--ignored", "--exact", REFLINK], refusal=True)
if pending:
    run("xsh-core_compat_extra-reflink", [], [core, "--ignored", "--exact", REFLINK], (REFLINK,))
    print("Native ARM guest pending: /dev/kvm absent", flush=True)
else:
    try:
        if arch == "aarch64":
            subprocess.run(["sudo", "setfacl", "-m", f"u:{os.getuid()}:rw", "/dev/kvm"], check=True)
        failed |= not guest(source, stage, release, evidence / "xsh-core_compat_extra-reflink.log")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("guest failed", error, flush=True)
        failed = True

scratch = work / ".work/tmp/native-tests-1000-1000"
target = release.parent.name
forge = root / f"forge-0.2.1.nightly20261109-{target}"
python = Path(sys.executable).parent.parent
subprocess.run(["sudo", "chown", "-R", "1000:1000", source], check=True)
base = ["docker", "run", "--rm", "--init", "--platform", identity, "--workdir", str(work),
        "-v", f"{source}:{work}", "-v", f"{stage}:{release}:ro"]
run("xsh-integration-nested", [*priv, "--user=1000:1000", "-v", f"{python}:/opt/cpython:ro",
    "-v", f"{forge}:/opt/forge:ro", "-e", f"HOME={scratch}/home", "-e", f"TMPDIR={scratch}/tmp",
    "-e", f"XDG_CACHE_HOME={scratch}/home/.cache", "-e", "XSH_CODEGEN=llvm",
    "-e", "XSH_OS_STRESS_REPEAT=25", "-e", "XSH_FORGE=/opt/forge/bin/forge",
    "-e", "FORGE_HOME=/home/compat/forge-home", "-e", "FORGE_STORE=/home/compat/store",
    "-e", "FORGE_BACKEND=/opt/forge/lib/librustc_codegen_forge.so", "-e", f"TARGET={target}",
    "-e", f"CARGO_BUILD_TARGET={target}", "-e", "DIST_PROFILE=verification", "-e", "CARGO_INCREMENTAL=0"],
    ["sh", "-ec", """
export PATH="$1:/opt/cpython/bin:$PATH"
mkdir -m 700 -p "$HOME" "$TMPDIR" "$XDG_CACHE_HOME" "$FORGE_STORE"
touch "$HOME/../xsht-config.ini"
exec "$1/integration" --show-output --exact "$2"
""", "nested", release, coverage], (coverage,), timeout=5400)
sys.exit(int(failed))
