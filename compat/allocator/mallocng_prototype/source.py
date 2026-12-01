from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib


ROOT = Path(__file__).resolve().parents[3]
GLUE = Path(__file__).resolve().parent


def build_allocator(archive: Path, work: Path) -> Path:
    pin = tomllib.loads((ROOT / "compat/upstreams.toml").read_text())["musl_native"]
    if hashlib.sha256(archive.read_bytes()).hexdigest() != pin["sha256"]:
        raise ValueError("musl_native archive digest mismatch")
    root_name = "musl-" + pin["fallback_revision"]
    source = work / "musl"
    source.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            path = Path(member.name)
            if not member.isfile() or not path.parts or path.parts[0] != root_name:
                continue
            relative = Path(*path.parts[1:])
            if ".." in relative.parts:
                raise ValueError("invalid musl archive member")
            target = source / relative
            target.parent.mkdir(parents=True, exist_ok=True)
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
            stdout=output, check=True,
        )
    syscall = (source / "arch/x86_64/bits/syscall.h.in").read_text()
    (generated / "syscall.h").write_text(syscall + syscall.replace("__NR_", "SYS_"))
    shutil.copyfile(GLUE / "glue.h", source / "src/malloc/mallocng/glue.h")

    cc = "/usr/bin/gcc"
    builtin = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()
    flags = [
        "-std=c11", "-O2", "-fPIC", "-fno-builtin", "-nostdinc",
        "-isystem", builtin, "-I", str(work / "include"),
        "-I", str(source / "arch/x86_64"), "-I", str(source / "arch/generic"),
        "-I", str(source / "include"), "-I", str(source / "src/internal"),
    ]
    objects = []
    for name in ("malloc", "free", "realloc", "aligned_alloc", "malloc_usable_size", "donate"):
        obj = work / (name + ".o")
        subprocess.run([cc, *flags, "-fvisibility=hidden", "-c",
                        str(source / "src/malloc/mallocng" / (name + ".c")),
                        "-o", str(obj)], check=True)
        objects.append(obj)
    bridge = work / "bridge.o"
    subprocess.run([cc, *flags, "-c", str(GLUE / "bridge.c"), "-o", str(bridge)], check=True)
    objects.append(bridge)
    donor = work / "donate_gaps.o"
    subprocess.run([cc, *flags, "-c", str(GLUE / "donate_gaps.c"), "-o", str(donor)], check=True)
    objects.append(donor)
    output = work / "mallocng.o"
    subprocess.run(["/usr/bin/mold", "-r", "-o", str(output), *(str(obj) for obj in objects)], check=True)
    return output
