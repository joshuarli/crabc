#!/usr/bin/env python3
"""Run a cancellation probe in a private root with a read-only /proc descriptor."""
from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import shutil
import subprocess


def execute_in_root(execution: Path, argv: list[str], *, timeout: float,
                    environment: dict[str, str] | None = None,
                    on_timeout: Callable[[int], None] | None = None) -> subprocess.CompletedProcess[bytes]:
    chroot = shutil.which('chroot')
    command = ['chroot', str(execution), *argv]
    if chroot is None:
        return subprocess.CompletedProcess(command, 1, b'', b'chroot is unavailable for DNS cancellation execution\n')
    proc_fd = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY)
    try:
        options = {'pass_fds': (proc_fd,), 'restore_signals': False,
                   'env': {**(os.environ if environment is None else environment),
                           'CRABC_TEST_PROC_FD': str(proc_fd)}}
        if on_timeout is None:
            return subprocess.run([chroot, *command[1:]], capture_output=True, timeout=timeout, **options)
        return _run_observing_timeout([chroot, *command[1:]], timeout, on_timeout, **options)
    finally:
        os.close(proc_fd)


def _run_observing_timeout(argv: list[str], timeout: float, on_timeout: Callable[[int], None],
                           **options: object) -> subprocess.CompletedProcess[bytes]:
    """Mirror subprocess.run(capture_output=True), calling on_timeout before the kill."""
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                on_timeout(process.pid)
            finally:
                process.kill()
                process.wait()
            raise
        except BaseException:
            process.kill()
            raise
        return subprocess.CompletedProcess(process.args, process.poll(), stdout, stderr)


def _read(path: str) -> str:
    try:
        with open(path, 'rb') as handle:
            return handle.read().decode(errors='replace')
    except Exception as error:
        return f'error: {type(error).__name__}: {error}'


def _process_tree(pid: int) -> list[int]:
    parents: dict[int, list[int]] = {}
    for entry in os.listdir('/proc'):
        if entry.isdigit():
            stat = _read(f'/proc/{entry}/stat')
            fields = stat.rpartition(')')[2].split()
            if not stat.startswith('error:') and len(fields) > 1 and fields[1].isdigit():
                parents.setdefault(int(fields[1]), []).append(int(entry))
    tree = [pid]
    for current in tree:
        tree.extend(sorted(parents.get(current, ())))
    return tree


def _thread_lines(task: str) -> list[str]:
    status = _read(f'{task}/status')
    stat = _read(f'{task}/stat')
    lines = [f'    comm: {_read(task + "/comm").strip()}']
    if status.startswith('error:'):
        lines.append(f'    status: {status}')
    else:
        lines += [f'    status.{line.strip()}' for line in status.splitlines()
                  if line.split(':', 1)[0] in ('State', 'voluntary_ctxt_switches', 'nonvoluntary_ctxt_switches')]
    fields = stat.rpartition(')')[2].split()
    if stat.startswith('error:') or len(fields) < 13:
        lines.append(f'    stat: {stat.strip()}')
    else:
        lines.append(f'    stat: state={fields[0]} utime={fields[11]} stime={fields[12]}')
    for name in ('syscall', 'wchan', 'schedstat'):
        lines.append(f'    {name}: {_read(task + "/" + name).strip()}')
    return lines


def record_process_tree(pid: int, output: Path, elapsed: float) -> None:
    """Write the launched process tree's thread states; diagnostics never raise."""
    lines = [f'elapsed_monotonic_seconds: {elapsed:.6f}', f'loadavg: {_read("/proc/loadavg").strip()}']
    try:
        for process in _process_tree(pid):
            lines += [f'process {process}',
                      f'  cmdline: {_read(f"/proc/{process}/cmdline").replace(chr(0), " ").strip()}']
            try:
                tasks = sorted(os.listdir(f'/proc/{process}/task'), key=int)
            except Exception as error:
                lines.append(f'  task: error: {type(error).__name__}: {error}')
                continue
            for tid in tasks:
                lines.append(f'  thread {tid}')
                lines += _thread_lines(f'/proc/{process}/task/{tid}')
    except Exception as error:
        lines.append(f'error: {type(error).__name__}: {error}')
    try:
        output.write_text('\n'.join(lines) + '\n')
    except Exception:
        pass
