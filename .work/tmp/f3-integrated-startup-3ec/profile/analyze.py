import bisect, collections, json, re, struct, subprocess, sys
from pathlib import Path

root, lane = Path(sys.argv[1]), sys.argv[2]
record = json.loads((root / (lane + '.json')).read_text())
mappings = []
files = {}
for line in record['maps'].splitlines():
    parts = line.split(None, 5)
    if len(parts) != 6 or 'x' not in parts[1] or not parts[5].startswith('/work/roots/'):
        continue
    start, end = (int(x, 16) for x in parts[0].split('-'))
    path = root / parts[5].removeprefix('/work/')
    raw = path.read_bytes()
    phoff = struct.unpack_from('<Q', raw, 32)[0]
    entsize, count = struct.unpack_from('<HH', raw, 54)
    offset = int(parts[2], 16)
    loads = []
    for i in range(count):
        typ, flags, off, va, _, filesz, memsz, align = struct.unpack_from('<IIQQQQQQ', raw, phoff + i * entsize)
        if typ == 1 and flags & 1 and (off & ~4095) == offset:
            loads.append((off, va))
    if len(loads) != 1: raise RuntimeError(f'ELF mapping ambiguous: {line} {loads}')
    off, va = loads[0]
    mappings.append((start, end, offset, off, va, path))
    if path in files: continue
    syms = []
    data = subprocess.check_output(['nm', '-n', '-S', '--defined-only', '-C', str(path)], text=True)
    for item in data.splitlines():
        m = re.match(r'^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([tTwW])\s+(.*)$', item)
        if m:
            addr, size = int(m[1],16), int(m[2],16)
            if size: syms.append((addr, addr+size, m[4]))
    syms.sort()
    rep = set()
    out = subprocess.check_output(['objdump','-d',str(path)], text=True)
    for item in out.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s+.*\b(?:rep|repz|repnz|repe|repne)\b', item)
        if m: rep.add(int(m[1],16))
    files[path] = (syms, [x[0] for x in syms], rep)

by = collections.Counter()
by_corrected = collections.Counter()
reps = collections.Counter()
for address, count in record['counts'].items():
    rip = int(address)
    region = next((x for x in mappings if x[0] <= rip < x[1]), None)
    if region is None:
        by['[other]'] += count
        by_corrected['[other]'] += count
        continue
    start, _, mapped, off, va, path = region
    pc = va + mapped + rip - start - off
    symbols, starts, rep = files[path]
    i = bisect.bisect_right(starts, pc) - 1
    name = symbols[i][2] if i >= 0 and pc < symbols[i][1] else '[no symbol]'
    key = path.name + ' ' + name
    repeats = record['repeats'].get(address, 0) if pc in rep else 0
    by[key] += count
    by_corrected[key] += count-repeats
    reps[key] += repeats
print('lane', lane, 'raw', sum(by.values()), 'rep_correction', sum(reps.values()), 'corrected', sum(by_corrected.values()), 'other_repeat', sum(record['repeats'].values())-sum(reps.values()))
for key, count in by_corrected.most_common(45):
    print(f'{count:7d} raw={by[key]:7d} rep={reps[key]:6d} {key}')
