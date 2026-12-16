"""Run the XSH release Rust plan against Cargo's receipt-bound test binaries."""

from enum import StrEnum
import filecmp
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import time
import resource
import sys


class Provider(StrEnum):
    CRABC = "crabc"
    MUSL = "musl"


provider = Provider(sys.argv[1])
forge, target = sys.argv[2:]
release = Path(os.environ["CARGO_TARGET_DIR"]) / target / "release"
evidence = Path("/workspace/.work/xsh-forge-qualification") / provider
evidence.mkdir()
suites = {
    "xsh": ["integration", "ambient_fs_policy", "symbol_plateau", "core_compat_boundaries",
            "core_compat_extra", "fs_transfer", "linux_priv"],
    "xsh-allocator": ["allocator", "fork", "global"],
    "xsht": ["integration"],
    "xsh-fuzz": ["soundness"],
    "oxish-client": ["fifo", "hash_wipe", "policy", "protocol", "hostile", "authentication",
                     "descriptors", "review_probes", "wipe", "private_key_wipe"],
}


def verify(exe: Path, label: str) -> None:
    exe = exe.resolve(strict=True)
    if not exe.is_relative_to(release.resolve(strict=True)):
        raise ValueError(f"Cargo executable outside release: {exe}")
    for flag, forbidden in [("-lW", "INTERP"), ("-dW", "NEEDED")]:
        if forbidden in subprocess.check_output(["readelf", flag, exe], text=True):
            raise ValueError(f"dynamic executable: {exe}")
    suffix = ".crabc-owned-rust-link.json" if provider == Provider.CRABC else ".map"
    matches = []
    for candidate in release.rglob("*" + suffix):
        linked = Path(str(candidate).removesuffix(suffix))
        if linked.is_file() and filecmp.cmp(linked, exe, shallow=False):
            matches.append(candidate)
    if len(matches) != 1:
        raise ValueError(f"{label}: exact receipt count is {len(matches)}")
    if provider == Provider.CRABC:
        receipt = matches[0].read_bytes()
        if not receipt:
            raise ValueError(f"empty receipt: {exe}")
    else:
        receipt = subprocess.check_output(["grep", "-F", target + "/lib/self-contained/libc.a(", matches[0]])
    (evidence / (label + ".receipt")).write_bytes(receipt)
    with exe.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    print(label, digest, hashlib.sha256(receipt).hexdigest(), flush=True)
    (evidence / (label + ".sha256")).write_text(digest + "\n")


def build(package: str, tests: list[str]) -> dict[str, Path]:
    expected = set(tests)
    args = ["-p", package]
    if package in {"xsh", "oxish-client", "xsh-allocator"}:
        expected.add(package.replace("-", "_"))
        args.append("--lib")
    for test in tests:
        args.extend(["--test", test])
    cargo = evidence / (package + ".jsonl")
    with cargo.open("wb") as output:
        subprocess.run([forge, "test", "--no-run", "--locked", "--offline", "--no-store",
                        "--no-llvm-fallback", "--unwind", "--profile", "release", "-Zbuild-std=std",
                        "--target", target, "--message-format=json", *args], stdout=output, check=True)
    found = {}
    for line in cargo.read_text().splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        if row.get("reason") != "compiler-artifact" or not row.get("executable"):
            continue
        name = row["target"]["name"]
        exe = Path(row["executable"])
        if row["profile"]["test"]:
            if name in found or name not in expected:
                raise ValueError(f"unexpected or duplicate harness: {name}")
            verify(exe, f"{package}-{name}")
            found[name] = exe
    if set(found) != expected:
        raise ValueError(f"{package}: missing {expected - set(found)}")
    return found


subprocess.run([forge, "build", "--locked", "--offline", "--no-store", "--no-llvm-fallback",
                "--unwind", "--profile", "release", "-Zbuild-std=std", "--target", target,
                "-p", "xsh", "-p", "xsht", "-p", "xshi", "--bin", "xsh", "--bin", "xsht",
                "--bin", "xshi", "--bin", "xsh-test-helper"], check=True)
for program in ("xsh", "xsht", "xshi", "xsh-test-helper"):
    verify(release / program, program)

Path("target").mkdir(exist_ok=True)
home = Path.cwd().parent / "test-home"
home.mkdir()
subprocess.run(["addgroup", "-g", "1000", "xsh-test"], check=True)
subprocess.run(["adduser", "-D", "-H", "-u", "1000", "-G", "xsh-test", "-h", home, "xsh-test"], check=True)
user = pwd.getpwuid(1000)
group = grp.getgrgid(1000)
if user.pw_name != "xsh-test" or user.pw_gid != 1000 or group.gr_name != user.pw_name or Path(user.pw_dir) != home:
    raise RuntimeError(f"invalid XSH identity fixture: {user}, {group}")
subprocess.run(["id"], user=1000, group=1000, extra_groups=[], check=True)
subprocess.run(["chown", "-R", "1000:1000", home, Path.cwd()], check=True)
ordinary = os.environ | {"HOME": str(home), "TMPDIR": str(home), "PATH": f"{release}:" + os.environ["PATH"]}
stage = evidence.parent / "replay"
stage.mkdir()
(stage / "release").write_text(str(release))
for program in ("xsh", "xsht", "xshi", "xsh-test-helper"):
    shutil.copy2(release / program, stage / program)

identity = dict(user=1000, group=1000, extra_groups=[])
cargo = os.environ["FORGE_CARGO"]
metadata = [cargo, "metadata", "--format-version=1", "--locked", "--offline"]
try:
    probe = subprocess.run(["cargo", "metadata", "--format-version=1"], **identity, env=ordinary,
                           stdout=subprocess.DEVNULL, timeout=120)
    print("metadata before provisioning", probe.returncode, flush=True)
except subprocess.TimeoutExpired as error:
    print("metadata before provisioning", error, flush=True)
subprocess.run([cargo, "fetch", "--locked"], check=True)
subprocess.run(["chown", "-R", "1000:1000", os.environ["CARGO_HOME"]], check=True)
ordinary.update(CARGO=cargo, RUSTC=os.environ["FORGE_RUSTC"], CARGO_NET_OFFLINE="true")
provisioned = subprocess.run(metadata, **identity, env=ordinary, stdout=subprocess.DEVNULL)
coverage = "runtime::coverage::xsh_native_tests"
lint = "lint_performance::repository_lint_is_clean_within_wall_budget"
split = ("split::test_dev_zero", "split::test_number_by_bytes_dev_zero")
failed = provisioned.returncode != 0
for package, tests in suites.items():
    try:
        binaries = build(package, tests)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(package, error, flush=True)
        failed = True
        continue
    for name, exe in binaries.items():
        runs = [("ordinary", [])]
        if package == "xsh" and name in {"integration", "core_compat_extra", "linux_priv"}:
            shutil.copy2(exe, stage / name)
            if name == "linux_priv":
                continue
            separate = (coverage,) if name == "integration" else split
            inventory = subprocess.check_output([exe, "--list", "--format", "terse"], text=True).splitlines()
            for case in separate:
                if [line for line in inventory if case in line] != [case + ": test"]:
                    raise ValueError(f"expected one {case}")
            runs = [("ordinary", [arg for case in separate for arg in ("--skip", case)])]
        if package == "xsht" and name == "integration":
            runs = [("lint", ["--exact", lint, "--show-output"]), ("ordinary", ["--skip", lint])]
        for mode, flags in runs:
            label = f"{package}-{name}-{mode}"
            log = evidence / (label + ".log")
            if mode == "lint":
                start_cpu = Path("/proc/stat").read_text().splitlines()[0]
                time.sleep(1)
                print("lint idle control", start_cpu, Path("/proc/stat").read_text().splitlines()[0],
                      Path("/sys/fs/cgroup/cpu.max").read_text().strip(), flush=True)
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            start = time.monotonic()
            with log.open("wb") as output:
                try:
                    code = subprocess.run([exe, "--format", "pretty", *flags], stdout=output,
                                          **identity, env=ordinary, stderr=subprocess.STDOUT,
                                          timeout=1200).returncode
                except subprocess.TimeoutExpired:
                    code = 124
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            print(label, code, "wall", time.monotonic() - start, "user", after.ru_utime - before.ru_utime,
                  "system", after.ru_stime - before.ru_stime, "load", os.getloadavg(), flush=True)
            if mode == "lint" and f"test {lint} ... ok" not in log.read_text(errors="replace"):
                failed = True
                start = time.monotonic()
                with (evidence / "lint-profile.txt").open("wb") as profile:
                    try:
                        status = subprocess.run([release / "xsht", "lint"], **identity, env=ordinary,
                                                stdout=profile, stderr=subprocess.STDOUT, timeout=120).returncode
                    except subprocess.TimeoutExpired:
                        status = 124
                usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                print("lint diagnostic only", Path("/proc/stat").read_text().splitlines()[0], status, "wall", time.monotonic() - start,
                      "user", usage.ru_utime - after.ru_utime, "system", usage.ru_stime - after.ru_stime,
                      "cpus", len(os.sched_getaffinity(0)), "load", os.getloadavg(), flush=True)
            failed |= code != 0
sys.exit(int(failed))
