"""Count hash initializations in exact relinked code outside the PMU run."""
import collections
import os
from pathlib import Path
import re
import subprocess
import struct
import gdb

elf = Path(os.environ["DIAGNOSTIC_ELF"])
symbol_rows = subprocess.check_output(["/usr/bin/nm", "-a", elf], text=True).splitlines()
offsets = {}
for kind in ("lookup_result_at", "word_resolution"):
    (sym,) = [line.split()[-1] for line in symbol_rows
              if "x86_64_general_relocation" in line and kind in line]
    dump = subprocess.check_output(["/usr/bin/objdump", "-d", f"--disassemble={sym}", elf], text=True)
    rows = []
    for line in dump.splitlines():
        fields = line.split("\t")
        if len(fields) >= 3:
            rows.append((int(fields[0].strip().rstrip(":"), 16), fields[2]))
    (gnu,) = [address for address, op in rows if re.search(r"mov\s+\$0x1505,", op)]
    (sysv_loop,) = [i for i, (_, op) in enumerate(rows) if re.search(r"shl\s+\$0x4,", op)]
    assert rows[sysv_loop - 2][1].startswith("xor") and rows[sysv_loop - 1][1].startswith("xor")
    offsets[kind, "GNU"] = gnu
    offsets[kind, "SysV"] = rows[sysv_loop - 2][0]

data = elf.read_bytes()
assert data[:6] == b"\x7fELF\x02\x01"
entry, = struct.unpack_from("<Q", data, offset=24)
base = int(gdb.parse_and_eval("$pc")) - entry
assert base > 0 and base % 4096 == 0

counts = collections.Counter()
class CountBreakpoint(gdb.Breakpoint):
    def __init__(self, label, offset):
        self.label = label
        super().__init__(f"*{base + offset:#x}", internal=True)
    def stop(self):
        counts[self.label] += 1
        return False

for (kind, hash_style), offset in offsets.items():
    CountBreakpoint((kind, hash_style), offset)
    print(f"Interpreted base {base:#x}; {kind} {hash_style} initialization {offset:#x}")
gdb.execute("continue")
for kind, hash_style in offsets:
    print(f"{elf.name}: {kind} {hash_style}={counts[kind, hash_style]}")
assert sum(counts.values()) > 0
