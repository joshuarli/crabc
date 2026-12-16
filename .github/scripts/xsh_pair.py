"""Prepare the same pinned XSH inputs for the sealed build and native replay."""

import hashlib
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile


def check_source(source: Path, arch: str) -> None:
    actual = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if platform.machine() != arch or actual != os.environ["XSH_REV"]:
        raise SystemExit(f"unexpected XSH input: {platform.machine()} {actual}")


def check_digest(path: Path, expected: str) -> None:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != expected:
        raise SystemExit(f"{path}: expected {expected}, got {digest}")
    print(digest, path, flush=True)


def prepare(arch: str) -> None:
    root = Path(".work/xsh-forge-qualification")
    source = root / "xsh"
    check_source(source, arch)
    subprocess.run(["scripts/lanes/rust-check.sh", "cargo", "fetch", "--locked"], check=True)
    subprocess.run(["./scripts/dev-x86_64.sh", "owned-posix-static-products",
                    f".work/{arch}/xsh-forge-qualification"], check=True)


def test_image(source: Path, arch: str) -> tuple[str, str]:
    image, digest = (source / "dev/images.lock").read_text().splitlines()[:2]
    if image != "oci.17166969.xyz/xsh/test@sha256:dab9277ced46529d1845ade78b6b7e82761790f898fc2bdbf4114cbb26e401c5":
        raise SystemExit(f"unexpected XSH image {image}")
    check_digest(source / "Dockerfile.test", digest)
    native = {"x86_64": "linux/amd64", "aarch64": "linux/arm64"}[arch]
    subprocess.run(["docker", "pull", "--platform", native, image], check=True)
    identity = subprocess.check_output(["docker", "image", "inspect", "--format",
                                       "{{.Os}}/{{.Architecture}}", image], text=True).strip()
    if identity != native:
        raise SystemExit(f"unexpected XSH image platform {identity}")
    return image, identity


def replay(arch: str) -> None:
    root = Path.cwd()
    source = root / "xsh"
    check_source(source, arch)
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
    image, identity = test_image(source, arch)
    (root / "evidence").mkdir()
    (root / "evidence").chmod(0o777)
    (root / "forge-store").mkdir(exist_ok=True)
    python = Path(sys.executable).parent.parent
    target = f"{arch}-unknown-linux-musl"
    forge = root / ".work/xsh-forge-qualification" / f"forge-0.2.1.nightly20261109-{target}"
    result = subprocess.run([
        "docker", "run", "--rm", "--init", "--privileged", "--platform", identity, "--workdir", "/work",
        "-v", f"{source}:/work", "-v", f"{archive.parent}/stage:/stage:ro", "-v", f"{root}/evidence:/evidence",
        "-v", f"{Path(__file__).resolve().parent}:/qualification:ro", "-v", f"{python}:/opt/cpython:ro",
        "-v", f"{forge}:/opt/forge-install:ro", "-v", f"{root}/forge-store:/forge-store",
        "-e", "HOST_UID=1000", "-e", "HOST_GID=1000", "-e", "DIST_PROFILE=verification", "-e", "CARGO_INCREMENTAL=0",
        "-e", "FORGE_HOME=/work/.work/tmp/forge-home", "-e", "FORGE_STORE=/forge-store",
        "-e", "XSH_FORGE=/opt/forge/bin/forge", "-e", "FORGE_BACKEND=/opt/forge/lib/librustc_codegen_forge.so",
        "-e", f"TARGET={target}", "-e", f"CARGO_BUILD_TARGET={target}",
        image, "/opt/cpython/bin/python3", "-B", "/qualification/xsh_native.py", os.environ["PROVIDER"], os.environ["SHARD"],
    ])
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    {"prepare": prepare, "replay": replay}[sys.argv[1]](sys.argv[2])
