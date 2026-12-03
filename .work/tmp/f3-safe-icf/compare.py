"""Check address identity and decode ELF64 RELR on the isolated relinks."""
from collections import defaultdict
from itertools import combinations
import hashlib
from pathlib import Path
import re
import struct

def symbols(label):
    tables = defaultdict(dict)
    table = None
    for line in Path(f"{label}.symbols.txt").read_text().splitlines():
        if line.startswith("Symbol table "):
            table = line.split("'")[1]
        fields = line.split()
        if table and len(fields) >= 8 and fields[0].endswith(":") and fields[3] == "FUNC" and fields[6].isdigit():
            name = fields[7]
            addr = int(fields[1], 16)
            if table == ".dynsym":
                assert name not in tables[table]
                tables[table][name] = addr
            else:
                key = (name, fields[4], fields[5])
                tables[table].setdefault(key, set()).add(addr)
    return tables

def relr(label):
    sections = Path(f"{label}.sections.txt").read_text()
    matches = re.findall(r"^\s*\[[^\]]+\]\s+\.relr\.dyn\s+RELR\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)\s", sections, re.M)
    (position, extent), = [(int(off, 16), int(size, 16)) for off, size in matches]
    artifact = Path(f"{label}.so").read_bytes()
    words = [entry for (entry,) in struct.iter_unpack("<Q", artifact[position:position + extent])]
    address = None
    targets = []
    for entry in words:
        if entry & 1 == 0:
            targets.append(entry)
            address = entry + 8
        else:
            assert address is not None
            targets.extend(address + i * 8 for i in range(63) if (entry >> (i + 1)) & 1)
            address += 63 * 8
    pretty = Path(f"{label}.relocations.txt").read_text()
    encoded, decoded = map(int, re.search(r"'\.relr\.dyn'[^\n]+contains (\d+) entries which relocate (\d+) locations", pretty).groups())
    assert (encoded, decoded) == (len(words), len(targets))
    return len(artifact), hashlib.sha256(artifact).hexdigest(), len(words), len(set(targets)), len({t // 4096 for t in targets})

base, cand = (symbols(label) for label in ("baseline", "safe"))
for label in ("baseline", "safe"):
    print(label, "{:d} bytes, hash {}, {:d} RELR entries, {:d} targets, {:d} destination pages".format(*relr(label)))

# Compare aliases rather than absolute addresses, which can shift after every folded section.
before, after = base[".dynsym"], cand[".dynsym"]
assert before.keys() == after.keys()
aliases = defaultdict(list)
for name, addr in after.items():
    aliases[addr].append(name)
changed = [(f"{addr:#x}", n1, f"{before[n1]:#x}", n2, f"{before[n2]:#x}")
           for addr, names in aliases.items() for n1, n2 in combinations(sorted(names), 2) if before[n1] != before[n2]]
assert any({n1, n2} == {"strcmp", "strcoll"} for _, n1, _, n2, _ in changed)
print("Defined .dynsym function names:", len(before))
print("Previously distinct public function pairs sharing a safe-link address:", len(changed))
for row in sorted(changed):
    print(*row)
print("Selected private symbol identities, baseline to safe:")
for table in (base[".symtab"], cand[".symtab"]):
    for key, addresses in table.items():
        if key[0].endswith(("18panic_bounds_check", "9panicking5panic")) and key[1] == "LOCAL":
            print(key, [hex(addr) for addr in sorted(addresses)])
