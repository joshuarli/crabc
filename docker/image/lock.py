"""Regenerate docker/image/sources.lock.json from the pinned bases and upstreams.

The lock pins every byte the x86-64 core-evidence image consumes: the fleet
Alpine rootfs, the clang-stage minirootfs, the packages selected by apk's
offline transaction plan, the Rustup installer and Rust channel components,
the native musl oracle, kache, the Linux 5.10 UAPI source, and the Linux perf
source and stable patch. The builder image digest is recorded so the launcher
reads it from the lock instead of hard-coding it.

Regeneration is a deliberate network act. Each stage's candidate packages are
fetched by running the digest-pinned Alpine base, then an offline apk
simulation against that stage's existing rootfs selects the exact additions.
Each package's URL is confirmed by content, so a package served by a different
mirror than expected fails loudly instead of pinning a guess.

The document follows the shared build-repository contract (buildlib
schema_version 1). Every input carries `urls`: the two content-addressed
mirrors that docker/image/mirror.py publishes, then the upstream URL that served
the bytes. Upstream Alpine drops superseded package revisions, so the mirrors are
what keeps an old lock buildable.

Usage: lock.py --cache DIR [--output docker/image/sources.lock.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UPSTREAMS = ROOT / "compat/upstreams.toml"
TOOLCHAIN = ROOT / "rust-toolchain.toml"

MAIN_BASE = "oci.17166969.xyz/fleet/alpine@sha256:18e8d8bac0133eb0e38c6c29bf0ec278fab454b3af55de7326ef5b7afbddb793"
MAIN_RELEASE = "v3.24"
MAIN_VERSION = "3.24.2"
MAIN_ROOTFS_SHA256 = "ef21917d93e55c03ece559ea55143fb462d907d3f1afe7a74a21987f539b4bf3"
MAIN_ROOTFS_SIZE = 11650099
CLANG_BASE = "alpine@sha256:020dfcbaaf4cc1078bf2d9c7ba31a8466e334061dcd2f248001d68f79e52c000"
CLANG_RELEASE = "edge"
CLANG_VERSION = "20260805"

ALPINE_CDN = "https://dl-cdn.alpinelinux.org/alpine"
RUST_STATIC = "https://static.rust-lang.org"
BUILDLIB_URL = ("https://pypi.17166969.xyz/current/wheels/"
                "laputa_buildlib-0.1.0-py3-none-any.whl")
BUILDLIB_SHA256 = "edd102a1713c903f93e19b10036983d123dd76fa1b04a0e5f3c5070f00a95383"
BUILDLIB_VERSION = "0.1.0"
CPYTHON_VERSION = "3.15.1"
CPYTHON_TARGET = "x86_64-unknown-linux-musl"
CPYTHON_RELEASE = "release-fdb098969e501918275485685ef4298b4c9fb8e3"
CPYTHON_SHA256 = "ee00f50524ab7550bc5eff87a1516a47d54356a88485db766a5ffa008e6a3758"
CPYTHON_SIZE = 9315228
TOOLCHAIN_IMAGE = "ghcr.io/joshuarli/musl-toolchain"
TOOLCHAIN_INDEX_DIGEST = "sha256:f088acc11e8573ebee6a0b15c151c1f172ad5dfe902eea0d821830048035b8dd"
TOOLCHAIN_AMD64_MANIFEST_DIGEST = "sha256:e4ae0b7e4187a1421936db0f5a36b0d4948ff3143b9789d8802c23c6a58e73cb"
BUILDER = f"{TOOLCHAIN_IMAGE}@{TOOLCHAIN_INDEX_DIGEST}"
RUSTUP_LAYER_SHA256 = "fdf38cb56f4c4272a7710b3c505f320f8d2ef3b4ec2ea4e0d196dccc7bf67d8e"
RUSTUP_LAYER_SIZE = 5623756
RUSTUP_BINARY_SHA256 = "0691bd41354b5c16ab9d8b02ac50f81eb0ccd41ad13dcd8bcbefb02e39d0e462"
RUSTUP_BINARY_SIZE = 14264064
RUSTUP_LAYER_URL = ("https://ghcr.io/v2/joshuarli/musl-toolchain/blobs/sha256:"
                    f"{RUSTUP_LAYER_SHA256}")
RUSTUP_LAYER_MEMBER = "root/.cargo/bin/rustup"
CARGO_LAYER_SHA256 = "118d47e1c3abf7070b8439ad449a47b191d5bdf7a4dc4083d41bdc0e1a207685"
CARGO_LAYER_SIZE = 411611224
CARGO_BINARY_SHA256 = "5c5d38d69028715e8489b2fa59f9029afa96c22435fa09be2315c1201b4d86f2"
CARGO_BINARY_SIZE = 41023824
CARGO_LAYER_URL = ("https://ghcr.io/v2/joshuarli/musl-toolchain/blobs/sha256:"
                   f"{CARGO_LAYER_SHA256}")
CARGO_LAYER_MEMBER = ("root/.rustup/toolchains/nightly-2026-11-09-"
                      "x86_64-unknown-linux-musl/bin/cargo")
PERF_VERSION = "7.1.5"
PERF_PATCH_URL = "https://cdn.kernel.org/pub/linux/kernel/v7.x/patch-7.1.5.xz"
PERF_PATCH_SHA512 = "fc3cc487e2a633b9c2f0122a2dcdc3e515b4ad433c72372d7cf489b2c60ac186bc6b5ba9a1a7ea40683a5387c0300349ca6873d2938dc4ed2292e77f1743e01f"
PERF_KERNEL_URL = "https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.1.tar.xz"
PERF_KERNEL_SHA512 = "d4d9c45261813559341c67ea53d4a47f5a04d1ad15e3c2b8222a09b5483380d2bfd31b8c675e144db2eb91f560d6cb28f66187a5ea4f24f6dfb82a4ad48064cc"
MIRROR_TEMPLATES = (
    "https://oci-blobs.17166969.xyz/sha256/{sha256}",
    "https://github.com/joshuarli/crabc/releases/download/core-image-inputs/{sha256}",
)

MAIN_WORLD = ["bash", "binutils", "build-base", "clang",
              "curl", "git", "mold", "rsync", "elfutils-dev", "libcap-dev",
              "libtraceevent-dev", "zlib-dev", "zstd-dev",
              "aws-lc=5.0.0-r3", "bison", "flex", "patch", "strace", "tar", "xz"]
CLANG_WORLD = ["clang", "binutils", "make"]
RUST_COMPONENTS = [("rustc", "x86_64-unknown-linux-musl"),
                   ("cargo", "x86_64-unknown-linux-musl"),
                   ("rust-std", "x86_64-unknown-linux-musl"),
                   ("rust-src", "*"),
                   ("clippy-preview", "x86_64-unknown-linux-musl"),
                   ("llvm-tools-preview", "x86_64-unknown-linux-musl")]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def sha512_file(path: Path) -> str:
    digest = hashlib.sha512()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, destination: Path, *, user_agent: str = "crabc-lock/1") -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        response = urllib.request.urlopen(request, timeout=300)
    except urllib.error.HTTPError as error:
        if error.code != 401 or urllib.parse.urlsplit(url).hostname != "ghcr.io":
            raise
        challenge = error.headers.get("WWW-Authenticate", "")
        values = dict(re.findall(r'(realm|service|scope)="([^"]+)"', challenge))
        if "realm" not in values:
            raise SystemExit(f"GHCR did not provide a bearer challenge for {url}") from error
        token_url = values["realm"]
        query = urllib.parse.urlencode({key: values[key] for key in ("service", "scope")
                                        if key in values})
        if query:
            token_url += ("&" if "?" in token_url else "?") + query
        token_request = urllib.request.Request(token_url, headers={"User-Agent": user_agent})
        with urllib.request.urlopen(token_request, timeout=30) as token_response:
            token_value = json.load(token_response).get("token")
        if not isinstance(token_value, str) or not token_value:
            raise SystemExit("GHCR token response contained no bearer token")
        request.add_header("Authorization", f"Bearer {token_value}")
        response = urllib.request.urlopen(request, timeout=300)
    with response, destination.open("wb") as out:
        shutil.copyfileobj(response, out, 1 << 20)
    return destination


STAGED_PATH = "_staged_path"


def mirror_urls(sha256: str) -> list[str]:
    return [template.format(sha256=sha256) for template in MIRROR_TEMPLATES]


def make_entry(name: str, version: str, url: str, path: Path, *, role: str,
               purpose: str | None = None, extra: dict | None = None) -> dict:
    digest = sha256_file(path)
    item = {
        "name": name,
        "version": version,
        "sha256": digest,
        "size": path.stat().st_size,
        "urls": mirror_urls(digest) + [url],
        "filename": path.name,
        "role": role,
        STAGED_PATH: path,
    }
    if purpose:
        item["purpose"] = purpose
    if extra:
        item.update(extra)
    return item


def docker_run(image: str, mount: Path, script: str) -> None:
    subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64", "--memory=512m", "--cpus=1",
         "--network", "bridge",
         "-v", f"{mount}:{mount}", "--entrypoint", "/bin/sh", image, "-c", script],
        check=True)


def index_versions(release: str, repos: list[str], scratch: Path) -> dict[str, str]:
    """Map `name-version` to its repository base URL from the signed APKINDEX files."""
    scratch.mkdir(parents=True, exist_ok=True)
    versions: dict[str, str] = {}
    for repo in repos:
        base = f"{ALPINE_CDN}/{release}/{repo}"
        index = download(f"{base}/x86_64/APKINDEX.tar.gz", scratch / f"APKINDEX-{repo}.tar.gz",
                         user_agent="apk-tools")
        with tarfile.open(index, "r:gz") as archive:
            member = archive.getmember("APKINDEX")
            stream = archive.extractfile(member)
            if stream is None:
                raise SystemExit(f"{index}: APKINDEX member is unreadable")
            name = None
            for raw in stream.read().decode("utf-8").splitlines():
                if raw.startswith("P:"):
                    name = raw[2:].strip()
                elif raw.startswith("V:") and name is not None:
                    versions[f"{name}-{raw[2:].strip()}"] = base
                    name = None
    return versions


def fetch_closure(base: str, release: str, world: list[str], seed_rootfs: Path,
                  repos: list[str], scratch: Path) -> list[dict]:
    scratch.mkdir(parents=True, exist_ok=True)
    local_repos = index_versions(release, repos, scratch / "index")
    mount = scratch.resolve()
    seed = mount / "seed"
    seed.mkdir(parents=True, exist_ok=True)
    with tarfile.open(seed_rootfs, "r:gz") as archive:
        archive.extractall(seed, filter="tar")
    apks = mount / "apks"
    apks.mkdir(exist_ok=True)
    docker_run(base, mount, (
        "set -eu; "
        f"trap 'chmod -R a+rwX {mount}/seed/var/cache/apk {mount}/apks 2>/dev/null || true' EXIT; "
        f"apk --root {mount}/seed --repositories-file {mount}/seed/etc/apk/repositories "
        f"--keys-dir {mount}/seed/etc/apk/keys update >/dev/null 2>&1; "
        f"apk --root {mount}/seed --repositories-file {mount}/seed/etc/apk/repositories "
        f"--keys-dir {mount}/seed/etc/apk/keys fetch --recursive -o {mount}/apks "
        f"{' '.join(world)} >/dev/null 2>&1; "
        f"mkdir -p {mount}/apks/x86_64; "
        f"mv {mount}/apks/*.apk {mount}/apks/x86_64/; "
        f"apk index -o {mount}/apks/x86_64/APKINDEX.tar.gz "
        f"{mount}/apks/x86_64/*.apk >/dev/null 2>&1; "
        f"apk --root {mount}/seed --repositories-file /dev/null "
        f"--keys-dir {mount}/seed/etc/apk/keys --no-network --allow-untrusted "
        f"--repository {mount}/apks add --simulate "
        f"{' '.join(world)} > {mount}/apk-install.plan"))

    selected = apk_plan_packages((mount / "apk-install.plan").read_text(encoding="utf-8"))
    entries = []
    for apk in sorted(apks.rglob("*.apk")):
        package, version = split_package(apk.name[:-4])
        actual_name, actual_version, provides = apk_metadata(apk)
        if (actual_name, actual_version) != (package, version):
            raise SystemExit(f"APK filename disagrees with metadata: {apk.name}")
        if (package, version) not in selected:
            continue
        repository = local_repos.get(f"{package}-{version}")
        if repository is None:
            raise SystemExit(f"no {release} index advertises {apk.name}")
        entries.append(make_entry(f"apk-{release}-{apk.name}", version,
                                  f"{repository}/x86_64/{apk.name}", apk,
                                  role="apk", purpose=f"{package} for the {release} stage"))
    return entries


def apk_plan_packages(plan: str) -> set[tuple[str, str]]:
    """Extract the package identities apk's no-side-effect transaction will install."""
    packages = set()
    for action, name, version in re.findall(
            r"\(\s*\d+/\d+\)\s+(Installing|Upgrading|Downgrading)\s+"
            r"([A-Za-z0-9+_.~-]+)\s+\(([^)]+)\)", plan):
        if " -> " in version:
            version = version.rsplit(" -> ", 1)[1]
        packages.add((name, version))
    return packages


def split_package(name_version: str) -> tuple[str, str]:
    head, separator, tail = name_version.rpartition("-r")
    if not separator:
        raise SystemExit(f"cannot split package version from {name_version!r}")
    package, _, version = head.rpartition("-")
    return package, f"{version}-r{tail}"


def apk_metadata(path: Path) -> tuple[str, str, set[str]]:
    with tarfile.open(path, "r:gz") as archive:
        metadata = archive.extractfile(".PKGINFO")
        if metadata is None:
            raise SystemExit(f"{path}: APK has no .PKGINFO")
        fields: dict[str, list[str]] = {}
        for line in metadata.read().decode("utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                key = key.strip()
                fields.setdefault(key, []).append(value.strip())
    try:
        name, version = fields["pkgname"][0], fields["pkgver"][0]
    except (KeyError, IndexError) as error:
        raise SystemExit(f"{path}: APK metadata lacks package identity") from error
    return name, version, {provide for value in fields.get("provides", [])
                          for provide in value.split()}


def installed_apk_metadata(root: Path) -> tuple[set[tuple[str, str]], set[str]]:
    database = root / "lib/apk/db/installed"
    if not database.is_file():
        return set(), set()
    packages: set[tuple[str, str]] = set()
    provides: set[str] = set()
    for record in database.read_text(encoding="utf-8").split("\n\n"):
        fields: dict[str, list[str]] = {}
        for line in record.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                fields.setdefault(key, []).append(value.strip())
        if fields.get("P") and fields.get("V"):
            packages.add((fields["P"][0], fields["V"][0]))
        provides.update(provide for value in fields.get("p", []) for provide in value.split())
    return packages, provides


def pinned_dist_date(channel: str) -> str:
    """Return the ISO release date a nightly channel pins, e.g. nightly-2026-09-15."""
    try:
        return date.fromisoformat(channel[-10:]).isoformat()
    except ValueError as error:
        raise SystemExit(f"rust-toolchain channel pins no release date: {channel}") from error


def resolve_rust(channel: str, dist_date: str, scratch: Path) -> list[dict]:
    scratch.mkdir(parents=True, exist_ok=True)
    manifest_name = f"channel-rust-{channel.split('-', 1)[0]}.toml"
    manifest_url = f"{RUST_STATIC}/dist/{dist_date}/{manifest_name}"
    manifest = download(manifest_url, scratch / manifest_name)
    sidecar_url = f"{manifest_url}.sha256"
    sidecar = download(sidecar_url, scratch / f"{manifest_name}.sha256")
    if sidecar.read_text(encoding="utf-8").split()[0] != sha256_file(manifest):
        raise SystemExit("pinned channel manifest does not match its upstream checksum")
    document = tomllib.loads(manifest.read_text(encoding="utf-8"))

    entries = [
        make_entry("rust-channel-manifest", channel, manifest_url, manifest,
                   role="rust-dist", purpose="pinned Rust channel manifest",
                   extra={"channel": channel, "dist_date": dist_date}),
        make_entry("rust-channel-manifest-sha256", channel, sidecar_url, sidecar,
                   role="rust-dist", purpose="pinned channel manifest checksum",
                   extra={"channel": channel, "dist_date": dist_date}),
    ]
    seen = set()
    for package, target in RUST_COMPONENTS:
        node = document["pkg"][package]["target"][target]
        url = node["xz_url"]
        filename = url.rsplit("/", 1)[1]
        if filename in seen:
            continue
        seen.add(filename)
        blob = download(url, scratch / filename)
        if sha256_file(blob) != node["xz_hash"]:
            raise SystemExit(f"{filename}: served digest differs from the manifest hash")
        suffix = "" if target == "*" else f"-{target}"
        entries.append(make_entry(f"rust-{package}{suffix}", dist_date, url, blob,
                                  role="rust-dist", purpose=f"{package} component for {target}"))
    return entries


def resolve_upstreams(scratch: Path) -> list[dict]:
    pins = tomllib.loads(UPSTREAMS.read_text(encoding="utf-8"))
    scratch.mkdir(parents=True, exist_ok=True)
    musl = pins["musl_native"]
    musl_archive = download(musl["source"], scratch / "musl.tar.gz")
    kache = pins["kache_native"]
    kache_archive = download(kache["source"], scratch / "kache.tar.gz")
    uapi = pins["linux_5_10_uapi"]
    uapi_archive = download(uapi["source"], scratch / "linux.tar.xz")
    cpython_name = f"cpython-{CPYTHON_VERSION}-{CPYTHON_TARGET}.tar.xz"
    cpython_url = (f"https://github.com/laputa-systems/python-build/releases/download/"
                   f"{CPYTHON_RELEASE}/{cpython_name}")
    cpython_archive = download(cpython_url, scratch / cpython_name)
    cpython = make_entry("cpython", CPYTHON_VERSION, cpython_url, cpython_archive,
                         role="tool", purpose="OpenSSL-free native x86-64 Python runtime")
    if cpython["sha256"] != CPYTHON_SHA256 or cpython["size"] != CPYTHON_SIZE:
        raise SystemExit("CPython release archive differs from the reviewed pin")
    return [
        cpython,
        make_entry("musl", musl["version"], musl["source"], musl_archive,
                   role="source", purpose="pinned musl oracle source",
                   extra={"revision": musl["fallback_revision"]}),
        make_entry("kache", kache["version"], kache["source"], kache_archive,
                   role="tool", purpose="native Rust compile cache"),
        make_entry("linux-uapi", uapi["version"], uapi["source"], uapi_archive,
                   role="source", purpose="Linux 5.10 x86 UAPI headers",
                   extra={"install_arch": uapi["headers_install_arch"],
                          "header_count": uapi["exported_header_count"],
                          "header_manifest_sha256": uapi["exported_header_manifest_sha256"]}),
    ]


def resolve_perf_sources(scratch: Path) -> list[dict]:
    scratch.mkdir(parents=True, exist_ok=True)
    kernel = download(PERF_KERNEL_URL, scratch / "linux-7.1.tar.xz")
    patch = download(PERF_PATCH_URL, scratch / "patch-7.1.5.patch.xz")
    if sha512_file(kernel) != PERF_KERNEL_SHA512:
        raise SystemExit("Linux tools source differs from its Alpine checksum")
    if sha512_file(patch) != PERF_PATCH_SHA512:
        raise SystemExit("Linux stable patch differs from its Alpine checksum")
    return [
        make_entry("perf-linux-source", PERF_VERSION, PERF_KERNEL_URL, kernel,
                   role="source", purpose="Linux perf source for the pinned Alpine tool"),
        make_entry("perf-linux-patch", PERF_VERSION, PERF_PATCH_URL, patch,
                   role="source", purpose="Linux stable patch for the pinned perf source"),
    ]


def resolve_owned_toolchain_layers(scratch: Path) -> list[dict]:
    scratch.mkdir(parents=True, exist_ok=True)
    layers = []
    for name, filename, digest, size, url, member, purpose in (
        ("owned-rustup-layer", "rustup-layer.tar.gz", RUSTUP_LAYER_SHA256,
         RUSTUP_LAYER_SIZE, RUSTUP_LAYER_URL, RUSTUP_LAYER_MEMBER,
         "November fleet Rustls Rustup binary layer"),
        ("owned-cargo-layer", "cargo-layer.tar.gz", CARGO_LAYER_SHA256,
         CARGO_LAYER_SIZE, CARGO_LAYER_URL, CARGO_LAYER_MEMBER,
         "November fleet rebuilt Cargo binary layer"),
    ):
        layer = download(url, scratch / filename)
        if sha256_file(layer) != digest or layer.stat().st_size != size:
            raise SystemExit(f"{name} differs from the pinned fleet OCI layer")
        layers.append(make_entry(
            name, "nightly-2026-11-09", url, layer, role="source", purpose=purpose,
            extra={"oci_index_digest": TOOLCHAIN_INDEX_DIGEST,
                   "oci_manifest_digest": TOOLCHAIN_AMD64_MANIFEST_DIGEST,
                   "oci_media_type": "application/vnd.oci.image.layer.v1.tar+gzip",
                   "member": member,
                   "binary_sha256": (RUSTUP_BINARY_SHA256 if name == "owned-rustup-layer"
                                     else CARGO_BINARY_SHA256),
                   "binary_size": (RUSTUP_BINARY_SIZE if name == "owned-rustup-layer"
                                   else CARGO_BINARY_SIZE)}))
    return layers


def rootfs_entries(scratch: Path) -> tuple[list[dict], Path, Path]:
    scratch.mkdir(parents=True, exist_ok=True)
    main_url = ("https://oci.17166969.xyz/v2/fleet/alpine/blobs/sha256:"
                f"{MAIN_ROOTFS_SHA256}")
    clang_url = (f"{ALPINE_CDN}/{CLANG_RELEASE}/releases/x86_64/"
                 f"alpine-minirootfs-{CLANG_VERSION}-x86_64.tar.gz")
    main = download(main_url, scratch / "fleet-alpine-rootfs.tar.gz")
    if sha256_file(main) != MAIN_ROOTFS_SHA256 or main.stat().st_size != MAIN_ROOTFS_SIZE:
        raise SystemExit("fleet Alpine root filesystem layer differs from its OCI descriptor")
    clang = download(clang_url, scratch / "clang-rootfs.tar.gz")
    return ([
        make_entry("fleet-alpine-rootfs", MAIN_VERSION, main_url, main,
                   role="rootfs", purpose="fleet Alpine root filesystem with mbedTLS libcurl"),
        make_entry("alpine-minirootfs-clang", CLANG_VERSION, clang_url, clang,
                   role="rootfs", purpose="clang stage Alpine root filesystem"),
    ], main, clang)


def builder_entry() -> dict:
    digest = TOOLCHAIN_INDEX_DIGEST.split(":", 1)[1]
    return {
        "name": "python-builder",
        "version": "nightly-2026-11-09",
        "sha256": digest,
        "urls": [f"https://ghcr.io/v2/joshuarli/musl-toolchain/manifests/{TOOLCHAIN_INDEX_DIGEST}"],
        "role": "builder",
        "purpose": "fleet-owned Rustls Python runtime for build.py",
        "image": BUILDER,
        "oci_amd64_manifest_digest": TOOLCHAIN_AMD64_MANIFEST_DIGEST,
    }


def wheel_entry(scratch: Path) -> dict:
    scratch.mkdir(parents=True, exist_ok=True)
    wheel = download(BUILDLIB_URL, scratch / "laputa_buildlib-0.1.0-py3-none-any.whl")
    item = make_entry("laputa-buildlib", BUILDLIB_VERSION, BUILDLIB_URL, wheel,
                      role="tool", purpose="lock reader and verified fetch helpers")
    if item["sha256"] != BUILDLIB_SHA256:
        raise SystemExit("buildlib wheel digest differs from the reviewed pin")
    return item


def build_lock(scratch: Path) -> dict:
    inputs = [wheel_entry(scratch), builder_entry()]
    rootfs, main_rootfs, clang_rootfs = rootfs_entries(scratch)
    inputs += rootfs
    inputs += fetch_closure(MAIN_BASE, MAIN_RELEASE, MAIN_WORLD, main_rootfs,
                            ["main", "community"], scratch / "main")
    inputs += fetch_closure(CLANG_BASE, CLANG_RELEASE, CLANG_WORLD, clang_rootfs,
                            ["main", "community"], scratch / "clang")
    channel = tomllib.loads(TOOLCHAIN.read_text(encoding="utf-8"))["toolchain"]["channel"]
    inputs += resolve_rust(channel, pinned_dist_date(channel), scratch / "rust")
    inputs += resolve_owned_toolchain_layers(scratch / "owned-toolchain")
    inputs += resolve_perf_sources(scratch / "perf")
    inputs += resolve_upstreams(scratch / "upstreams")
    names = [item["name"] for item in inputs]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise SystemExit(f"duplicate lock input names: {duplicates}")
    return {"schema_version": 1, "inputs": inputs}


def stage_cache(inputs: list[dict], cache: Path) -> None:
    """Keep each downloaded input as cache/<name>/<filename>, the layout build.py and mirror.py read."""
    for item in inputs:
        source = item.pop(STAGED_PATH, None)
        if source is None:
            continue
        destination = cache / item["name"] / item["filename"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "docker/image/sources.lock.json")
    parser.add_argument("--cache", type=Path, required=True,
                        help="new directory that receives every locked input for mirror.py")
    args = parser.parse_args()
    if args.cache.exists():
        raise SystemExit(f"{args.cache} already exists; pass a new directory")
    scratch_root = ROOT / ".work/tmp"
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="crabc-lock-", dir=scratch_root) as directory:
        lock = build_lock(Path(directory))
        stage_cache(lock["inputs"], args.cache)
        args.output.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {args.output} ({len(lock['inputs'])} inputs) and {args.cache}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
