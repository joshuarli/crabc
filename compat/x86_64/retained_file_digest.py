"""Hash physical regular files in a retained evidence tree."""

from __future__ import annotations

import hashlib
import os
import stat
import time
from pathlib import Path


class FileDigests:
    """Reuse stable physical-file digests within one validation."""

    def __init__(self, *, hardlinks_only: bool) -> None:
        self.hardlinks_only = hardlinks_only
        # Exclude recent inode changes even on filesystems with coarse timestamps.
        self.cutoff_ns = time.time_ns() - 2_000_000_000
        self.values: dict[tuple[int, int, int, int, int], str] = {}


def _open_without_following(path: str, flags: int) -> int:
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)


def _key(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)


def sha256(path: str | Path, digests: FileDigests | None = None, metadata: os.stat_result | None = None) -> str:
    """Hash one regular file without following a final symlink.

    ``metadata`` is the caller's no-follow stat of ``path`` from the same walk.
    A stable inode already hashed in ``digests`` is then answered without
    reopening it; any other file is opened and checked as before.
    """
    if (digests is not None and metadata is not None and stat.S_ISREG(metadata.st_mode)
            and not (digests.hardlinks_only and metadata.st_nlink == 1)
            and max(metadata.st_mtime_ns, metadata.st_ctime_ns) < digests.cutoff_ns):
        known = digests.values.get(_key(metadata))
        if known is not None:
            return known
    with open(path, "rb", opener=_open_without_following) as stream:
        descriptor = stream.fileno()
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(f"not a regular file: {path}")
        if (digests is None or (digests.hardlinks_only and before.st_nlink == 1)
                or max(before.st_mtime_ns, before.st_ctime_ns) >= digests.cutoff_ns):
            return hashlib.file_digest(stream, "sha256").hexdigest()
        key = _key(before)
        if key in digests.values:
            return digests.values[key]
        value = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(descriptor)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) == key[2:]:
            digests.values[key] = value
        return value
