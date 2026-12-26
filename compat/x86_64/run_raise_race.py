#!/usr/bin/env python3
"""Run libc-test's raise-race once cleanly, setting aside the race in the test.

The pinned test checks its `child` flag once and then waits for 100 fork
signals. A fork signal that lands after the check starts a child that nobody
will signal again:

- a child forked before the last signal spins on `while (c1 < 100)` forever,
  and its parent waits for it forever;
- the child of the last signal goes on to the parent's wait loop and prints
  100 `wait failed` lines, while its parent still exits 0.

Pinned musl does both on a busy machine. This runner recognizes exactly those
two states, ends the attempt and starts again. It passes only when an attempt
exits 0 without either of them. Any other hang, exit or output fails at once.

usage: run_raise_race.py ROOT EVIDENCE_PREFIX ARGUMENT...
The last ARGUMENT is the test's path in ROOT, which becomes the root directory.
"""
from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import sys
import time

ATTEMPTS = 20
DEADLINE = 30.0
RAISES = 1000
FORKS = 100
LATE_CHILD_OUTPUT = re.compile(
    rb"(?P<line>[^\n]*raise-race\.c:49: wait failed: No child process\n)(?P=line){99}")
PR_SET_CHILD_SUBREAPER = 36
SOURCE = b"raise-race.c"


def test_symbols(executable: Path) -> tuple[int, dict[str, tuple[int, int]]]:
    """Return the lowest load address and raise-race.c's own (address, size) pairs."""
    data = executable.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        raise SystemExit(f"raise-race: not a little-endian ELF64 file: {executable}")
    program_offset, section_offset = struct.unpack_from("<QQ", data, 32)
    program_size, program_count, section_size, section_count = struct.unpack_from("<4H", data, 54)
    loads = [struct.unpack_from("<IIQQ", data, program_offset + index * program_size) for index in range(program_count)]
    base = min(address for kind, _, _, address in loads if kind == 1) & ~0xfff
    sections = [struct.unpack_from("<IIQQQQII", data, section_offset + index * section_size)
                for index in range(section_count)]
    symbols: dict[str, tuple[int, int]] = {}
    for _, kind, _, _, offset, size, link, _ in sections:
        if kind != 2:
            continue
        names = sections[link][4]
        source = b""
        for entry in range(offset, offset + size, 24):
            name, info, _, _, value, extent = struct.unpack_from("<IBBHQQ", data, entry)
            text = data[names + name:data.index(b"\0", names + name)]
            if info & 15 == 4:
                source = text
            elif source == SOURCE and text in (b"c0", b"c1", b"child", b"start"):
                symbols[text.decode()] = (value, extent)
    if set(symbols) != {"c0", "c1", "child", "start"}:
        raise SystemExit(f"raise-race: missing test symbols in {executable}: found {sorted(symbols)}")
    return base, symbols


class Attempt:
    """One run of the test in its own session, with every process it leaves."""

    def __init__(self, root: Path, arguments: list[str], prefix: str) -> None:
        self.executable = root / arguments[-1].lstrip("/")
        self.base, self.symbols = test_symbols(self.executable)
        self.output, self.errors = Path(prefix + ".stdout"), Path(prefix + ".stderr")
        chroot = shutil.which("chroot")
        command = [chroot, str(root), *arguments] if chroot else None
        if command is None:
            raise SystemExit("raise-race: chroot is not available")
        self.status: int | None = None
        self.pid = os.fork()
        if self.pid == 0:
            try:
                os.setsid()
                os.dup2(os.open(self.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644), 1)
                os.dup2(os.open(self.errors, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644), 2)
                os.execve(command[0], command, {"PATH": os.environ["PATH"]})
            finally:
                os._exit(127)

    def reap(self) -> None:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if pid == 0:
                return
            if pid == self.pid:
                self.status = os.waitstatus_to_exitcode(status)

    def members(self) -> list[int]:
        """Processes of this attempt's session, the test itself first."""
        found = []
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    fields = (entry / "stat").read_text().rpartition(")")[2].split()
                except OSError:
                    continue
                if int(fields[3]) == self.pid:
                    found.append(int(entry.name))
        return sorted(found, key=lambda pid: pid != self.pid)

    def counters(self, pid: int) -> tuple[int, int, int, int] | None:
        """Read (load bias, c0, c1, child), or nothing while the test isn't mapped."""
        try:
            maps = Path(f"/proc/{pid}/maps").read_text().splitlines()
            starts = [int(line.split("-")[0], 16) for line in maps
                      if line.endswith(f" {self.executable}")]
            if not starts:
                return None
            bias = min(starts) - self.base
            values = []
            with open(f"/proc/{pid}/mem", "rb", buffering=0) as memory:
                for name in ("c0", "c1", "child"):
                    memory.seek(bias + self.symbols[name][0])
                    values.append(struct.unpack("<i", memory.read(4))[0])
        except (OSError, struct.error):
            return None
        return bias, values[0], values[1], values[2]

    def in_wait_loop(self, pid: int, bias: int, deadline: float) -> bool:
        """Did SIGSTOP catch this process in the test's own start()?

        A stopped process that is not in a system call reports its program
        counter. One that waits or spins inside libc isn't in start().
        """
        address, extent = self.symbols["start"]
        while time.monotonic() < deadline:
            if Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] == "T":
                where = Path(f"/proc/{pid}/syscall").read_text().split()
                return len(where) == 3 and where[0] == "-1" and address <= int(where[2], 16) - bias < address + extent
            time.sleep(0.005)
        return False

    def stuck_on_late_children(self) -> bool:
        """The test only waits, and everything it waits for is a late child.

        A late child has finished its raises and spins in `while (c1 < 100)`.
        """
        members = self.members()
        if len(members) < 2 or members[0] != self.pid:
            return False
        own = self.counters(self.pid)
        if own is None or own[1:] != (RAISES, FORKS, 0):
            return False
        children = {}
        for pid in members[1:]:
            state = self.counters(pid)
            if state is None or state[1] != RAISES or not 0 < state[2] < FORKS or state[3] != 1:
                return False
            children[pid] = state[0]
        # Stop them together: up to 99 spinning processes share the CPUs.
        try:
            for pid in children:
                os.kill(pid, signal.SIGSTOP)
            deadline = time.monotonic() + 5
            if all(self.in_wait_loop(pid, bias, deadline) for pid, bias in children.items()):
                return True
            for pid in children:
                os.kill(pid, signal.SIGCONT)
        except OSError:
            pass
        return False

    def end(self) -> int:
        """Kill and reap whatever is left. Return how many processes that was."""
        left = 0
        while members := self.members():
            left = max(left, len(members))
            for pid in members:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            self.reap()
            time.sleep(0.005)
        return left

    def run(self) -> tuple[str, int]:
        started = time.monotonic()
        inspect_at = started + 0.5
        while True:
            self.reap()
            if self.status is not None:
                break
            now = time.monotonic()
            if now >= inspect_at:
                if self.stuck_on_late_children():
                    self.end()
                    return "late-child-spins", 124
                inspect_at = now + 0.5
            if now - started >= DEADLINE:
                self.end()
                return "failed", 124
            time.sleep(0.01)
        status = self.status
        if self.end():
            return "failed", status or 1
        if status < 0:
            return "failed", 128 - status
        if status == 0 and not self.errors.read_bytes() and LATE_CHILD_OUTPUT.fullmatch(self.output.read_bytes()):
            return "late-child-waits", 0
        return ("complete" if status == 0 else "failed"), status


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    root, prefix, arguments = Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3:]
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise SystemExit("raise-race: cannot adopt orphaned children")
    record = []
    for number in range(1, ATTEMPTS + 1):
        started = time.monotonic()
        outcome, status = Attempt(root, arguments, prefix).run()
        record.append({"attempt": number, "outcome": outcome, "exit_status": status,
                       "seconds": round(time.monotonic() - started, 2)})
        Path(prefix + ".attempts.json").write_text(json.dumps(record, indent=2) + "\n")
        if not outcome.startswith("late-child"):
            return status
        print(f"raise-race attempt {number}: the test's own late-fork race ({outcome}); starting again", file=sys.stderr)
        for suffix in (".stdout", ".stderr"):
            os.replace(prefix + suffix, f"{prefix}.attempt-{number}{suffix}")
            Path(prefix + suffix).touch()
    print(f"raise-race: no conclusive run in {ATTEMPTS} attempts", file=sys.stderr)
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
