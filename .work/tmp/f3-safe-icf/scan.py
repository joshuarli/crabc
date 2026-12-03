"""Inspect address-significance metadata on the retained shared libc link input."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

product = Path("/product")
staging = Path("/inputs")
retained = json.loads((product / "share/crabc/libc-shared.provenance.json").read_text())
command = retained["libc_shared_link_command"]
assert command[0] == "/usr/bin/mold"
assert "--gc-sections" in command
assert all("icf" not in arg for arg in command)
assert command[-2:] == ["-o", "$BUILD/installed/usr/lib/libc.so"]
assert retained["allocator_backend"] == "accepted-c"
report = {}
sections_header = re.compile(r"^[ \t]*\[[ \t]*(\d+)\][ \t]+(\.\S+)[ \t]+(\S+)[ \t]+(.*)$", re.M)

def inspect(label, path):
    def get(*argv):
        return subprocess.check_output(argv, text=True)
    raw = get("/usr/bin/readelf", "-SW", str(path))
    addrsig = [s.split()[-3] for _, name, _, s in sections_header.findall(raw) if name == ".llvm_addrsig"]
    code = sum(1 for _, _, _, s in sections_header.findall(raw) if "X" in s.split()[-4])
    assert len(addrsig) <= 1
    if addrsig:
        state = "usable" if int(addrsig[0]) else "unlinked"
    else:
        state = "absent"
    return {"name": label, "state": state, "exec_sections": code, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

objects = [arg.removeprefix("$BUILD/") for arg in command if arg.startswith("$BUILD/") and arg.endswith(".o")]
assert len(objects) == len(set(objects))
ar = staging / "libcrabc-builtins.a"
members = subprocess.check_output(["/usr/bin/ar", "t", str(ar)], text=True).splitlines()
assert members == ["crabc-builtins.o"]
extracted = Path("builtins.o")
extracted.write_bytes(subprocess.check_output(["/usr/bin/ar", "p", str(ar), members[0]]))
for name in objects:
    report[name] = inspect(name, staging / name)
    if name.startswith("objects/"):
        expected = retained["selected_members"][Path(name).name]
        assert report[name]["sha256"] == expected
report[members[0]] = inspect(members[0], extracted)
print(json.dumps(report, indent=2, sort_keys=True))
summary = Counter((d["state"], bool(d["exec_sections"])) for d in report.values())
print(summary, flush=True)
