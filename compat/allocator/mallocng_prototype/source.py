from __future__ import annotations

from collections.abc import Mapping
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib


ROOT = Path(__file__).resolve().parents[3]
GLUE = Path(__file__).resolve().parent
BACKEND = "mallocng"
MEMBER = "mallocng.o"
COPYRIGHT = "share/crabc/mallocng.COPYRIGHT"
RUST_CFG = "crabc_mallocng_prototype"
CC = "/usr/bin/gcc"
GLUE_SOURCES = ("glue.h", "bridge.c", "donate_gaps.c")


def musl_pin(root: Path) -> dict[str, str]:
    return tomllib.loads((root / "compat/upstreams.toml").read_text())["musl_native"]


def pinned_archive(root: Path) -> Path:
    revision = musl_pin(root)["fallback_revision"]
    return root / "compat/allocator/.cache" / f"musl-native-{revision}.tar.gz"


def glue_digests(root: Path, *, static: bool = False) -> dict[str, str]:
    directory = GLUE.relative_to(ROOT)
    names = GLUE_SOURCES[:2] if static else GLUE_SOURCES
    return {(directory / name).as_posix(): hashlib.sha256((root / directory / name).read_bytes()).hexdigest()
            for name in names}


def validate_provenance(root: Path, state: Mapping[str, object], provenance: Mapping[str, object]) -> None:
    if state.get("allocator_backend") != BACKEND or provenance.get("allocator_backend") != BACKEND:
        raise ValueError("mallocng backend differs between dynamic state and provenance")
    if state.get("allocator_lifecycle_test_audit") is not False or state.get("allocator_promoted") is not False:
        raise ValueError("mallocng product must be unpromoted and built without lifecycle test audit")
    record = provenance.get("mallocng_allocator")
    if not isinstance(record, dict) or record.get("upstream") != musl_pin(root):
        raise ValueError("mallocng upstream provenance differs from the musl_native pin")
    if record.get("glue_sha256") != glue_digests(root):
        raise ValueError("mallocng glue provenance differs from the checkout")
    digest = record.get("member_sha256")
    members = provenance.get("selected_members")
    link = provenance.get("libc_shared_link_command")
    cfg = provenance.get("libc_command")
    if (record.get("member") != MEMBER or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(members, dict) or members.get(MEMBER) != digest
            or not isinstance(link, list) or link.count(f"$BUILD/objects/{MEMBER}") != 1
            or not isinstance(cfg, list) or RUST_CFG not in cfg):
        raise ValueError("mallocng object provenance differs from the dynamic linker inputs")
    if any(provenance.get(key) is not None for key in ("accepted_allocator", "native_allocator", "pinned_c_evidence")):
        raise ValueError("mallocng provenance claims another allocator")


def validate_dynamic_product_identity(root: Path, manifest: Mapping[str, object], files: Mapping[str, object],
                                      state: Mapping[str, object], provenance: Mapping[str, object],
                                      architecture: str) -> None:
    """Validate mallocng identity using only manifest-bound allocator records."""
    if architecture != "x86_64" or manifest.get("build_profile") != "release":
        raise ValueError("mallocng product must be a native x86-64 release")
    if manifest.get("allocator_backend") != BACKEND or COPYRIGHT not in files:
        raise ValueError("mallocng product lacks its manifest identity or pinned musl copyright notice")
    if ("share/crabc/dynamic-product-state.json" not in files
            or "share/crabc/libc-shared.provenance.json" not in files):
        raise ValueError("mallocng product lacks manifest-bound allocator state or provenance")
    validate_provenance(root, state, provenance)


def build_allocator(archive: Path, work: Path, *, environment: dict[str, str] | None = None,
                    dynamic: bool = True) -> Path:
    pin = musl_pin(ROOT)
    archive_bytes = archive.read_bytes()
    if hashlib.sha256(archive_bytes).hexdigest() != pin["sha256"]:
        raise ValueError("musl_native archive digest mismatch")
    root_name = "musl-" + pin["fallback_revision"]
    source = work / "musl"
    source.mkdir(parents=True, exist_ok=True)
    directories = {source}
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
        for member in tar:
            path = Path(member.name)
            if not member.isfile() or not path.parts or path.parts[0] != root_name:
                continue
            relative = Path(*path.parts[1:])
            if ".." in relative.parts:
                raise ValueError("invalid musl archive member")
            target = source / relative
            if target.parent not in directories:
                target.parent.mkdir(parents=True, exist_ok=True)
                directories.add(target.parent)
            contents = tar.extractfile(member)
            if contents is None:
                raise ValueError("unreadable musl archive member")
            with contents, target.open("wb") as output:
                shutil.copyfileobj(contents, output)

    generated = work / "include/bits"
    generated.mkdir(parents=True, exist_ok=True)
    with (generated / "alltypes.h").open("wb") as output:
        subprocess.run(
            ["sed", "-f", str(source / "tools/mkalltypes.sed"),
             str(source / "arch/x86_64/bits/alltypes.h.in"),
             str(source / "include/alltypes.h.in")],
            stdout=output, env=environment, check=True,
        )
    syscall = (source / "arch/x86_64/bits/syscall.h.in").read_text()
    (generated / "syscall.h").write_text(syscall + syscall.replace("__NR_", "SYS_"))
    shutil.copyfile(GLUE / "glue.h", source / "src/malloc/mallocng/glue.h")

    builtin = subprocess.check_output([CC, "-print-file-name=include"], env=environment, text=True).strip()
    flags = [
        "-std=c11", "-O2", "-fPIC", "-fno-builtin", "-nostdinc", "-fstack-protector-strong",
        "-isystem", builtin, "-I", str(work / "include"),
        "-I", str(source / "arch/x86_64"), "-I", str(source / "arch/generic"),
        "-I", str(source / "include"), "-I", str(source / "src/internal"),
    ]
    objects = []
    for name in ("malloc", "free", "realloc", "aligned_alloc", "malloc_usable_size", "donate"):
        obj = work / (name + ".o")
        subprocess.run([CC, *flags, "-fvisibility=hidden", "-c",
                        str(source / "src/malloc/mallocng" / (name + ".c")),
                        "-o", str(obj)], env=environment, check=True)
        objects.append(obj)
    bridge = work / "bridge.o"
    bridge_flags = [] if dynamic else ["-DCRABC_MALLOCNG_STATIC"]
    subprocess.run([CC, *flags, *bridge_flags, "-c", str(GLUE / "bridge.c"), "-o", str(bridge)], env=environment, check=True)
    objects.append(bridge)
    if dynamic:
        donor = work / "donate_gaps.o"
        subprocess.run([CC, *flags, "-c", str(GLUE / "donate_gaps.c"), "-o", str(donor)], env=environment, check=True)
        objects.append(donor)
    output = work / MEMBER
    subprocess.run(["/usr/bin/mold", "-r", "-o", str(output), *(str(obj) for obj in objects)], env=environment, check=True)
    return output
