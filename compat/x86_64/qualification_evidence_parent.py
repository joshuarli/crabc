#!/usr/bin/env python3
"""Select a physical checkout-local parent for retained producer evidence."""
from pathlib import Path
import os
import sys


def evidence_parent(root: Path, temporary: str) -> Path:
    value = os.environ.get("CRABC_QUALIFICATION_EVIDENCE_PARENT", temporary)
    raw = Path(value)
    if not value or ".." in raw.parts:
        raise ValueError("evidence parent must be a checkout-local directory")
    path = Path(os.path.abspath(raw))
    root = root.resolve(strict=True)
    if not path.is_relative_to(root / ".work") or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError("evidence parent must be a physical checkout .work directory")
    return path


if __name__ == "__main__":
    try:
        print(evidence_parent(Path(sys.argv[1]), sys.argv[2]))
    except (ValueError, OSError, IndexError) as error:
        raise SystemExit(f"qualification evidence parent: {error}") from error
