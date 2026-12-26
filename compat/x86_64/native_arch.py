#!/usr/bin/env python3
"""Native harness architecture settings."""
from pathlib import Path
import subprocess
import shlex
import sys

if __package__:
    from .core_image import AARCH64_CORE_CONFIG_ID, AARCH64_CORE_REFERENCE, CORE_IMAGE_INSPECT_FORMAT, core_image_id
else:
    if __name__ == "__main__":
        # Qualification cases run with PYTHONSAFEPATH=1, which omits the script directory.
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    from core_image import AARCH64_CORE_CONFIG_ID, AARCH64_CORE_REFERENCE, CORE_IMAGE_INSPECT_FORMAT, core_image_id


def native_arch(machine=None):
    machine = machine or subprocess.check_output(["uname", "-m"], text=True).strip()
    aliases = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}
    if machine not in aliases:
        raise SystemExit(f"unsupported host architecture: {machine}")
    arch = aliases[machine]
    triple = f"{arch}-unknown-linux-musl"
    inspect_format = CORE_IMAGE_INSPECT_FORMAT
    if arch == "aarch64":
        # Classic Docker has no descriptor. Only normalize the registry-bound config.
        inspect_format = (
            '{{if eq .Id "' + AARCH64_CORE_CONFIG_ID + '"}}'
            '{{range .RepoDigests}}{{if eq . "' + AARCH64_CORE_REFERENCE + '"}}'
            + core_image_id(arch) + '{{end}}{{end}}{{else}}{{.Id}}{{end}}'
        )
    return {
        "arch": arch,
        "platform": "linux/amd64" if arch == "x86_64" else "linux/arm64",
        "image": core_image_id(arch),
        "image_inspect_format": inspect_format,
        "target_triple": triple,
        "linker_variable": f"CARGO_TARGET_{triple.upper().replace('-', '_')}_LINKER",
        "linker": f"/usr/local/bin/crabc-{arch}-mold-gcc",
        "oracle": f"/usr/local/bin/crabc-{arch}-musl-gcc",
        "oracle_prefix": f"{arch}-linux-musl",
        "musl_interpreter": f"/lib/ld-musl-{arch}.so.1",
        "musl_libc": f"/lib/libc.musl-{arch}.so.1",
        "work_name": arch,
    }


if __name__ == "__main__":
    if len(sys.argv) > 2:
        raise SystemExit("usage: native_arch.py [machine]")
    for key, value in native_arch(sys.argv[1] if len(sys.argv) == 2 else None).items():
        print(f"{key}={shlex.quote(value)}")
