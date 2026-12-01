#!/usr/bin/env python3
"""Build and run the pinned zlib consumer through an installed x86-64 sysroot."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_name("manifest.toml")
DEFAULT_ARCHIVE = ROOT / ".work/x86_64/downstream-consumer/zlib-1.3.1.tar.gz"
ZLIB_SOURCES = (
    "adler32.c", "compress.c", "crc32.c", "deflate.c", "gzclose.c", "gzlib.c",
    "gzread.c", "gzwrite.c", "infback.c", "inffast.c", "inflate.c", "inftrees.c",
    "trees.c", "uncompr.c", "zutil.c",
)
EXAMPLE_LINES = (
    "uncompress(): hello, hello!",
    "gzread(): hello, hello!",
    "inflate(): hello, hello!",
    "large_inflate(): OK",
    "inflate with dictionary: hello, hello!",
)
COMPILE_FLAGS = (
    "-static-pie", "-O2", "-fno-builtin", "-DHAVE_UNISTD_H",
    "-D_POSIX_C_SOURCE=200809L",
)


class ConsumerError(RuntimeError):
    """An archive, product, build, or execution contract failure."""


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def physical_work_path(value: Path, label: str, *, fresh: bool = False) -> Path:
    absolute = Path(os.path.abspath(value))
    boundary = ROOT / ".work"
    if not absolute.is_relative_to(boundary):
        raise ConsumerError(f"{label} must be below the checkout .work directory: {absolute}")
    if ".." in value.parts:
        raise ConsumerError(f"{label} has parent traversal: {value}")
    if fresh:
        if absolute.exists() or absolute.is_symlink():
            raise ConsumerError(f"{label} must be fresh: {absolute}")
        absolute.parent.mkdir(parents=True, exist_ok=True)
        return absolute
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as error:
        raise ConsumerError(f"{label} is unavailable: {absolute}") from error
    if resolved != absolute:
        raise ConsumerError(f"{label} traverses a symlink: {absolute}")
    return resolved


def verify_archive(path: Path, pin: dict[str, str]) -> None:
    if path.is_symlink() or not path.is_file():
        raise ConsumerError(f"consumer source archive is not a regular file: {path}")
    if sha256(path) != pin["sha256"]:
        raise ConsumerError("consumer source archive differs from its pin")


def safe_extract(archive: Path, destination: Path) -> None:
    with tarfile.open(archive, "r:gz") as source:
        for member in source.getmembers():
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise ConsumerError(f"consumer archive contains an unsafe path: {member.name}")
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ConsumerError(f"consumer archive contains a link or special file: {member.name}")
            if member.isdir() or member.isfile():
                continue
            raise ConsumerError(f"consumer archive contains an unsupported entry: {member.name}")
        source.extractall(destination, filter="data")


def run(arguments: list[str], *, cwd: Path, timeout: float = 600.0) -> dict[str, object]:
    started = time.monotonic()
    environment = {"LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
    completed = subprocess.run(
        arguments, cwd=cwd, env=environment, capture_output=True, text=True, timeout=timeout,
    )
    return {
        "argv": arguments,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "duration_seconds": round(time.monotonic() - started, 3),
    }


def require_success(record: dict[str, object], description: str) -> None:
    if record["returncode"] != 0:
        raise ConsumerError(
            f"{description} failed with {record['returncode']}: {record['stderr'] or record['stdout']}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static-product", type=Path, required=True,
                        help="installed static product directory")
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE,
                        help="pinned consumer source archive")
    parser.add_argument("--work-dir", type=Path, required=True,
                        help="fresh output directory below .work")
    arguments = parser.parse_args()

    pin = tomllib.loads(MANIFEST.read_text(encoding="utf-8"))["zlib"]
    archive = Path(os.path.abspath(arguments.archive))
    verify_archive(archive, pin)
    product = physical_work_path(arguments.static_product, "static product")
    driver = product / "bin/crabc-cc"
    if driver.is_symlink() or not driver.is_file() or not os.access(driver, os.X_OK):
        raise ConsumerError(f"static product has no executable driver: {driver}")
    work = physical_work_path(arguments.work_dir, "consumer work directory", fresh=True)
    work.mkdir(parents=True)

    source = work / "src"
    source.mkdir()
    safe_extract(archive, source)
    source = source / f"zlib-{pin['version']}"
    if not source.is_dir():
        raise ConsumerError(f"consumer archive does not contain zlib-{pin['version']}")
    for name in ("example.c", "minigzip.c"):
        shutil.copyfile(source / "test" / name, source / name)

    report: dict[str, object] = {
        "schema": "crabc.x86_64-downstream-consumer/v1",
        "status": "started",
        "source": {
            "name": "zlib",
            "version": pin["version"],
            "url": pin["source_url"],
            "sha256": pin["sha256"],
            "license": pin["license"],
        },
        "product": {
            "path": str(product),
            "manifest_sha256": sha256(product / "share/crabc/manifest.json")
            if (product / "share/crabc/manifest.json").is_file() else None,
            "driver_sha256": sha256(driver),
        },
        "build": {},
        "execution": {},
        "artifacts": {},
    }
    try:
        for name in ZLIB_SOURCES:
            if not (source / name).is_file():
                raise ConsumerError(f"consumer source is missing {name}")
        for binary, entry in (("example", "example.c"), ("minigzip", "minigzip.c")):
            record = run(
                [str(driver), *COMPILE_FLAGS, entry, *ZLIB_SOURCES, "-o", binary],
                cwd=source,
            )
            report["build"][binary] = record
            require_success(record, f"building zlib {binary}")

        example = run([str(source / "example")], cwd=source)
        report["execution"]["example"] = example
        require_success(example, "running zlib example")
        missing = [line for line in EXAMPLE_LINES if line not in str(example["stdout"])]
        if missing:
            raise ConsumerError(f"zlib example output is missing: {missing}")

        payload = source / "roundtrip.bin"
        payload.write_bytes(bytes(range(256)) * 1024)
        payload_sha = sha256(payload)
        compress = run([str(source / "minigzip"), "roundtrip.bin"], cwd=source)
        report["execution"]["compress"] = compress
        require_success(compress, "compressing with minigzip")
        payload.unlink(missing_ok=True)
        if not (source / "roundtrip.bin.gz").is_file():
            raise ConsumerError("minigzip did not produce roundtrip.bin.gz")
        compressed_sha = sha256(source / "roundtrip.bin.gz")
        decompress = run([str(source / "minigzip"), "-d", "roundtrip.bin.gz"], cwd=source)
        report["execution"]["decompress"] = decompress
        require_success(decompress, "decompressing with minigzip")
        if sha256(payload) != payload_sha:
            raise ConsumerError("minigzip round trip changed the payload")
        report["execution"]["roundtrip_sha256"] = payload_sha
        report["artifacts"] = {
            "example": sha256(source / "example"),
            "minigzip": sha256(source / "minigzip"),
            "compressed_sha256": compressed_sha,
        }
        report["status"] = "pass"
    except (ConsumerError, OSError, subprocess.TimeoutExpired) as error:
        report["status"] = "fail"
        report["failure"] = str(error)
        (work / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"downstream consumer: FAIL ({error}); report: {work / 'report.json'}", file=sys.stderr)
        return 1
    (work / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(
        "downstream consumer: PASS "
        f"(zlib {pin['version']} example and minigzip through {product}; "
        f"report: {work / 'report.json'})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConsumerError as error:
        print(f"downstream consumer: FAIL ({error})", file=sys.stderr)
        raise SystemExit(1)
