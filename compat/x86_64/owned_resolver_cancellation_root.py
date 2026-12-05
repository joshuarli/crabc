#!/usr/bin/env python3
"""Run a cancellation probe in a private root with a read-only /proc descriptor."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess


def execute_in_root(execution: Path, argv: list[str], *, timeout: float,
                    environment: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    chroot = shutil.which('chroot')
    command = ['chroot', str(execution), *argv]
    if chroot is None:
        return subprocess.CompletedProcess(command, 1, b'', b'chroot is unavailable for DNS cancellation execution\n')
    proc_fd = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY)
    try:
        return subprocess.run([chroot, *command[1:]], capture_output=True, timeout=timeout,
                              pass_fds=(proc_fd,), restore_signals=False,
                              env={**(os.environ if environment is None else environment),
                                   'CRABC_TEST_PROC_FD': str(proc_fd)})
    finally:
        os.close(proc_fd)
