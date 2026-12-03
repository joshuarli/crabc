"""Hash physical regular files in a retained evidence tree."""

from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path


class HardlinkDigests:
    """Reuse a file's digest across aliases in one snapshot."""

    def __init__(self) -> None:
        # Exclude recent inode changes even on filesystems with coarse timestamps.
        self.cutoff_ns = time.time_ns() - 2_000_000_000
        self.values: dict[tuple[int, int, int, int, int], str] = {}


def _open_without_following(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)


def sha256(path: str | Path, hardlinks: HardlinkDigests | None = None) -> str:
    with open(path, "rb", opener=_open_without_following) as stream:
        descriptor = stream.fileno()
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(f"not a regular file: {path}")
        if (hardlinks is None or before.st_nlink == 1
                or max(before.st_mtime_ns, before.st_ctime_ns) >= hardlinks.cutoff_ns):
            return hashlib.file_digest(stream, "sha256").hexdigest()
        key = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        if key in hardlinks.values:
            return hardlinks.values[key]
        value = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(descriptor)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) == key[2:]:
            hardlinks.values[key] = value
        return value
