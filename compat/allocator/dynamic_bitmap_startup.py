#!/usr/bin/env python3
"""Exercise a supplied bitmap dynamic product in the pinned x86-64 image."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} BITMAP_COMBINED_SYSROOT")
    product = Path(sys.argv[1]).resolve(strict=True)
    if not product.is_relative_to(ROOT / ".work"):
        raise SystemExit("product must be checkout-local")
    state = json.loads((product / "share/crabc/dynamic-product-state.json").read_text())
    if state["allocator_backend"] != "bitmap" or state["allocator_lifecycle_test_audit"]:
        raise SystemExit("product must select bitmap without lifecycle audit")
    scratch = ROOT / ".work/x86_64/tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bitmap-startup-", dir=scratch) as temporary:
        root = Path(temporary)
        (root / "lib").mkdir()
        (root / "usr/lib").mkdir(parents=True)
        (root / "fixtures").mkdir()
        loader = "ld-crabc-x86_64.so.1"
        shutil.copy2(product / "lib" / loader, root / "lib" / loader)
        shutil.copy2(product / "usr/lib/libc.so", root / "usr/lib/libc.so")
        for mode in ("pie", "non-pie"):
            executable = root / "fixtures" / mode
            subprocess.run([product / "bin/crabc-cc-dynamic", f"--dynamic-{mode}",
                            ROOT / "compat/allocator/dynamic_bitmap_startup.c", "-o", executable],
                           check=True, timeout=60)
            for entry in ("kernel", "direct"):
                command = ["chroot", str(root)]
                if entry == "direct":
                    command.append(f"/lib/{loader}")
                command.append(f"/fixtures/{mode}")
                result = subprocess.run(command, capture_output=True, timeout=20)
                if (result.returncode, result.stdout, result.stderr) != (0, b"CM", b""):
                    raise RuntimeError(f"{mode} {entry}: status={result.returncode} "
                                       f"stdout={result.stdout!r} stderr={result.stderr!r}")
                print(f"{mode} {entry}: CM, status 0")


if __name__ == "__main__":
    main()
