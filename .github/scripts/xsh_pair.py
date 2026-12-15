"""Prepare the same pinned XSH inputs for the sealed build and native replay."""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile


def check_source(source: Path) -> None:
    actual = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if platform.machine() != "x86_64" or actual != os.environ["XSH_REV"]:
        raise SystemExit(f"unexpected XSH input: {platform.machine()} {actual}")


def check_digest(path: Path, expected: str) -> None:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != expected:
        raise SystemExit(f"{path}: expected {expected}, got {digest}")
    print(digest, path, flush=True)


def prepare() -> None:
    root = Path(".work/xsh-forge-qualification")
    source = root / "xsh"
    check_source(source)
    lock = json.loads((source / ".github/tools.lock.json").read_text())["tools"]["forge"]
    tag = "release-f69f189183dca49437143aad9144c8ffb0cbc62e"
    asset = "forge-0.2.0.nightly20261109-x86_64-unknown-linux-musl.tar.xz"
    if lock["tag"] != tag:
        raise SystemExit(f"unexpected Forge tag {lock['tag']}")
    subprocess.run(["curl", "-fL", "--retry", "2", "-o", root / asset,
                    f"https://github.com/laputa-systems/forge/releases/download/{tag}/{asset}"], check=True)
    check_digest(root / asset, lock["assets"]["x86_64-unknown-linux-musl"]["sha256"])
    subprocess.run(["scripts/lanes/rust-check.sh", "cargo", "fetch", "--locked"], check=True)
    subprocess.run(["./scripts/dev-x86_64.sh", "owned-posix-static-products",
                    ".work/x86_64/xsh-forge-qualification"], check=True)


def replay() -> None:
    root = Path.cwd()
    source = root / "xsh"
    check_source(source)
    archive = root / "pair/paired.tar"
    check_digest(archive, os.environ["PAIR_SHA"])
    programs = ("xsh", "xsht", "xshi", "xsh-test-helper")
    expected = ["stage/SHA256SUMS"]
    for name in programs:
        expected.extend([f"stage/crabc/{name}", f"stage/musl/{name}", f"stage/receipts/{name}.json",
                         f"stage/receipts/{name}.musl"])
    with tarfile.open(archive) as tar:
        if sorted(member.name for member in tar if not member.isdir()) != sorted(expected):
            raise SystemExit("unexpected static pair inventory")
        tar.extractall(archive.parent, filter="data")
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=archive.parent / "stage", check=True)
    image, digest = (source / "dev/images.lock").read_text().splitlines()[:2]
    if image != "oci.17166969.xyz/xsh/test@sha256:dab9277ced46529d1845ade78b6b7e82761790f898fc2bdbf4114cbb26e401c5":
        raise SystemExit(f"unexpected XSH image {image}")
    check_digest(source / "Dockerfile.test", digest)
    subprocess.run(["docker", "pull", "--platform", "linux/amd64", image], check=True)
    identity = subprocess.check_output(["docker", "image", "inspect", "--format",
                                       "{{.Os}}/{{.Architecture}}", image], text=True).strip()
    if identity != "linux/amd64":
        raise SystemExit(f"unexpected XSH image platform {identity}")
    (root / "evidence").mkdir()
    (root / "evidence").chmod(0o777)
    (root / "forge-store").mkdir(exist_ok=True)
    python = Path(sys.executable).parent.parent
    forge = shutil.which("forge")
    if not forge:
        raise SystemExit("missing pinned Forge tool")
    result = subprocess.run([
        "docker", "run", "--rm", "--init", "--privileged", "--platform", identity, "--workdir", "/work",
        "-v", f"{source}:/work", "-v", f"{archive.parent}/stage:/stage:ro", "-v", f"{root}/evidence:/evidence",
        "-v", f"{Path(__file__).resolve().parent}:/qualification:ro", "-v", f"{python}:/opt/cpython:ro",
        "-v", f"{Path(forge).parent.parent}:/opt/forge-install:ro", "-v", f"{root}/forge-store:/forge-store",
        "-e", "HOST_UID=1000", "-e", "HOST_GID=1000", "-e", "DIST_PROFILE=verification", "-e", "CARGO_INCREMENTAL=0",
        "-e", "FORGE_HOME=/work/.work/tmp/forge-home", "-e", "FORGE_STORE=/forge-store",
        "-e", "XSH_FORGE=/opt/forge/bin/forge", "-e", "FORGE_BACKEND=/opt/forge/lib/librustc_codegen_forge.so",
        "-e", "TARGET=x86_64-unknown-linux-musl", "-e", "CARGO_BUILD_TARGET=x86_64-unknown-linux-musl",
        image, "/opt/cpython/bin/python3", "-B", "/qualification/xsh_native.py", os.environ["PROVIDER"], os.environ["SHARD"],
    ])
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    {"prepare": prepare, "replay": replay}[sys.argv[1]]()
