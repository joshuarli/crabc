"""Run the XSH release Rust plan against Cargo's receipt-bound test binaries."""

from enum import StrEnum
import filecmp
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import subprocess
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
case = "tests/xsh/stdlib/fs.xsh::test_fs_tree_metadata_install_and_locking"
runopts = dict(user=1000, group=1000, extra_groups=[], stderr=subprocess.STDOUT)
if target.startswith("x86_64"):
    exe = build("xsh-fuzz", ["soundness"])["soundness"]
    verify(release / "xsh-fuzz", "xsh-fuzz-worker")
    for i in range(40):
        args = [exe,"--exact","sandbox_kills_a_child_over_the_memory_limit","--nocapture"]
        if i >= 20:
            args = ["strace","-f","-e","trace=prlimit64,mmap,munmap,mprotect,brk,kill","-o",home/f"trace-{i}",*args]
        with (evidence/f"case-{i}.log").open("wb") as output:
            result = subprocess.run(args,**runopts,env=ordinary,stdout=output,timeout=90)
        print(i, result.returncode,flush=True)
        if i>=20:
            (evidence/f"trace-{i}").write_bytes((home/f"trace-{i}").read_bytes())
else:
    env = ordinary | {"XSH_CODEGEN":"llvm","CARGO_BIN_EXE_xsh":str(release/"xsh"),"CARGO_BIN_EXE_xsht":str(release/"xsht")}
    (home/"case.json").write_text(json.dumps([case]))
    print("home",home,env.get("XDG_CACHE_HOME"),flush=True)
    for i in range(6):
        current = env.copy()
        if i==4:
            current["XDG_CACHE_HOME"]="/root/.cache"
        if i==5:
            current["XDG_CACHE_HOME"]=str(home/".cache")
        with (evidence/f"fs-{i}.log").open("wb") as output:
            result=subprocess.run(["strace","-f","-e","trace=%file","-o",home/f"trace-{i}",release/"xsht","test","--exact-ids-file",home/"case.json"],**runopts,env=current,stdout=output,timeout=90)
        print(i,result.returncode,flush=True)
        (evidence/f"trace-{i}").write_bytes((home/f"trace-{i}").read_bytes())
    with (evidence/"nested.log").open("wb") as output, (evidence/"errors").open("wb") as errors:
        with subprocess.Popen(["strace","-f","-e","trace=mkdir,mkdirat,openat,chmod,fchmodat","-o",home/"calls",release/"xsht","test"],**runopts,env=env,stdout=output) as child:
            print("nested",child.wait(timeout=5400),flush=True)
        with (home/"calls").open("rb") as calls:
            for line in calls:
                if b"EACCES" in line or b"xsh-test/" in line or b"/.cache" in line:
                    errors.write(line)
