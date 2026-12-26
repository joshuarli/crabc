"""Run a header ABI gate on a copy of the project headers that a test may break."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]
ORACLE_CC = Path("/usr/local/bin/crabc-x86_64-musl-gcc")


class HeaderTree:
    def __init__(self, root: Path, name: str) -> None:
        self.root = root
        self.runner = root / f"compat/x86_64/run_{name}_header_abi.sh"
        shutil.copytree(ROOT / "include", root / "include")
        self.runner.parent.mkdir(parents=True)
        for source in (self.runner.name, f"{name}_header_abi_probe.c", f"{name}_header_abi_probe.cpp"):
            shutil.copy2(ROOT / "compat/x86_64" / source, self.runner.parent)
        # The gate first checks the pinned toolchain, which this copy doesn't change.
        (self.runner.parent / "run_musl_oracle.sh").write_text("exit 0\n", encoding="utf-8")

    def run(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(self.runner)], cwd=self.root, check=False, capture_output=True, text=True)

    @contextmanager
    def changed(self, header: str, old: str, new: str) -> Iterator[None]:
        path = self.root / "include" / header
        original = path.read_text(encoding="utf-8")
        if original.count(old) != 1:
            raise AssertionError(f"{header} must hold this text once: {old!r}")
        path.write_text(original.replace(old, new), encoding="utf-8")
        try:
            yield
        finally:
            path.write_text(original, encoding="utf-8")


@contextmanager
def header_tree(name: str) -> Iterator[HeaderTree]:
    with tempfile.TemporaryDirectory() as directory:
        yield HeaderTree(Path(directory).resolve(), name)
