"""Boot only the receipt-bound reflink case in a disposable, diskless guest."""

from pathlib import Path
import hashlib
import os
import platform
import secrets
import shutil
import subprocess
import tempfile
import urllib.request

MIRROR = "https://mirror.17166969.xyz/current"
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.24"
REFLINK = "cp::privileged::test_cp_reflink_always_override"


def provision(root: Path, arch: str) -> None:
    lock = Path(__file__).with_name(f"reflink-{arch}.sha256")
    for line in lock.read_text().splitlines():
        digest, path = line.split()
        try:
            response = urllib.request.urlopen(f"{MIRROR}/sha256-{digest}.apk", timeout=60)
        except OSError:
            response = urllib.request.urlopen(f"{ALPINE}/{path}", timeout=60)
        with response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"incorrect guest package: {path}")
        subprocess.run(["tar", "-xzf", "-", "--no-same-owner"], cwd=root, input=data, check=True)


def boot(root: Path, source: Path, stage: Path, release: Path, log: Path) -> bool:
    arch = platform.machine()
    if arch == "aarch64":
        machine = ["-machine", "virt", "-accel", "kvm", "-cpu", "host"]
        console = "ttyAMA0"
    elif arch == "x86_64":
        machine = ["-machine", "pc", "-accel", "tcg", "-cpu", "max"]
        console = "ttyS0"
    else:
        raise ValueError(arch)
    nonce = secrets.token_hex(32)
    work = release.parents[2]
    dest = root / release.relative_to("/")
    dest.mkdir(parents=True)
    shutil.copy2(stage / "xsh", dest)
    shutil.copy2(stage / "core_compat_extra", root / "test")
    for name in ("core", "stdlib"):
        shutil.copytree(source / name, root / work.relative_to("/") / "xsh" / name, symlinks=True)
    for name in ("dev", "proc", "sys", "tmp", "run"):
        (root / name).mkdir(exist_ok=True)
    init = root / "init"
    init.write_text(f"""#!/bin/sh
set -eu
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
/bin/busybox mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t tmpfs -o nodev tmpfs /tmp
/sbin/modprobe loop
/sbin/modprobe btrfs
export XSH_DISPOSABLE_QEMU_NONCE={nonce}
cd {work}/xsh
if /test --ignored --exact {REFLINK}; then echo passed-{nonce}; fi
/bin/busybox poweroff -f
""")
    init.chmod(0o755)
    archive = root.parent / "initrd"
    with archive.open("wb") as output:
        files = b"".join(os.fsencode(p.relative_to(root)) + b"\0" for p in root.rglob("*"))
        subprocess.run(["cpio", "-0", "-o", "-H", "newc", "-R", "0:0"],
                       cwd=root, input=files, stdout=output, check=True)
    with log.open("wb") as output:
        result = subprocess.run([
            root / f"lib/ld-musl-{arch}.so.1", "--library-path", f"{root}/lib:{root}/usr/lib",
            root / f"usr/bin/qemu-system-{arch}", "-L", root / "usr/share/qemu", *machine,
            "-m", "2048", "-nodefaults", "-no-reboot", "-display", "none", "-serial", "stdio",
            "-nic", "none", "-rtc", "base=2020-01-01T00:00:00,clock=vm",
            "-kernel", root / "boot/vmlinuz-virt", "-initrd", archive,
            "-append", f"console={console} quiet panic=1 xsh_disposable_nonce={nonce}",
        ], stdout=output, stderr=subprocess.STDOUT, timeout=300)
    lines = log.read_text(errors="replace").splitlines()
    return result.returncode == 0 and f"passed-{nonce}" in lines and f"test {REFLINK} ... ok" in lines


def guest(source: Path, stage: Path, release: Path, log: Path) -> bool:
    with tempfile.TemporaryDirectory(dir=log.parent) as scratch:
        root = Path(scratch) / "root"
        root.mkdir()
        provision(root, platform.machine())
        return boot(root, source, stage, release, log)
