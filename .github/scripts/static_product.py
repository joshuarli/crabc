"""Package and verify the static and shared Crabc sysroots published together."""

import hashlib
import io
import lzma
from pathlib import Path
import stat
import sys
import tarfile
from typing import Literal


def asset_name(arch: str, kind: Literal["static", "dynamic"] = "static") -> str:
    if arch not in {"x86_64", "aarch64"}:
        raise SystemExit(f"unsupported architecture: {arch}")
    return f"crabc-{kind}-{arch}-unknown-linux-musl"


def entries(product: Path, unwinder: Path) -> list[tuple[str, Path]]:
    found = [("unwind/libcrabc-unwind.a", unwinder)]
    for path in product.rglob("*"):
        found.append(((Path("sysroot") / path.relative_to(product)).as_posix(), path))
    for _, path in found:
        mode = path.lstat().st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise SystemExit(f"not a regular file or directory: {path}")
    return sorted(found)


def archive(name: str, members: list[tuple[str, Path]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as tar:
        directories = {name, f"{name}/sysroot", f"{name}/unwind"}
        for relative, path in members:
            if path.is_dir():
                directories.add(f"{name}/{relative}")
        listed = [(f"{name}/{relative}", path) for relative, path in members if not path.is_dir()]
        for member in sorted([*((d, None) for d in directories), *listed], key=lambda item: item[0]):
            info = tarfile.TarInfo(member[0])
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if member[1] is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
                continue
            data = member[1].read_bytes()
            info.size = len(data)
            info.mode = 0o755 if member[1].stat().st_mode & 0o111 else 0o644
            tar.addfile(info, io.BytesIO(data))
    return lzma.compress(buffer.getvalue(), preset=9)


def package(arch: str, work: Path, dist: Path) -> Path:
    name = asset_name(arch)
    data = archive(name, entries(work / "products/primary", work / "unwind/libcrabc-unwind.a"))
    return write_product(name, data, dist)


def package_dynamic(arch: str, runtime: Path, dist: Path) -> Path:
    name = asset_name(arch, "dynamic")
    data = runtime.read_bytes()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        if f"lib/ld-crabc-{arch}.so.1" not in tar.getnames():
            raise SystemExit(f"{runtime} lacks the {arch} Crabc interpreter")
    return write_product(name, lzma.compress(data), dist)


def write_product(name: str, data: bytes, dist: Path) -> Path:
    dist.mkdir(parents=True, exist_ok=True)
    output = dist / f"{name}.tar.xz"
    output.write_bytes(data)
    line = f"{hashlib.sha256(data).hexdigest()}  {output.name}\n"
    (dist / f"{output.name}.sha256").write_text(line)
    print(line, end="", flush=True)
    return output


def verify(dist: Path) -> None:
    lines = []
    for arch in ("aarch64", "x86_64"):
        for kind in ("static", "dynamic"):
            output = dist / f"{asset_name(arch, kind)}.tar.xz"
            line = (dist / f"{output.name}.sha256").read_text()
            if line != f"{hashlib.sha256(output.read_bytes()).hexdigest()}  {output.name}\n":
                raise SystemExit(f"{output.name} does not match its checksum")
            lines.append(line)
    (dist / "SHA256SUMS").write_text("".join(lines))


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["package", arch, work, dist]:
            package(arch, Path(work), Path(dist))
        case ["dynamic", arch, runtime, dist]:
            package_dynamic(arch, Path(runtime), Path(dist))
        case ["verify", dist]:
            verify(Path(dist))
        case _:
            raise SystemExit("usage: static_product.py package ARCH WORK DIST | dynamic ARCH RUNTIME.tar DIST | verify DIST")
