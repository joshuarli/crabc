from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys

root = Path("/workspace")
product = root / ".work/x86_64/f3-dns-clock-product"
stage = Path(str(product) + ".build")
work = root / ".work/x86_64/f3-link-closure"
work.mkdir(exist_ok=True)
library = product / "usr/lib/libc.so"
args = json.loads((product / "share/crabc/libc-shared.provenance.json").read_text())["libc_shared_link_command"]
args = [arg.replace("$SOURCE", str(root)).replace("$BUILD", str(stage)) for arg in args]
assert args[-2] == "-o"
def symbols(path):
    syms = subprocess.check_output(["readelf", "--dyn-syms", "-W", str(path)], text=True)
    return {tuple(cols[3:6] + cols[7:8]) for line in syms.splitlines() if len(cols:=line.split()) >= 8 and cols[0].rstrip(":").isdigit()}
baseline = symbols(library)
for name, flags in (("relink", []), ("gc-sections", ["--gc-sections"])):
    out = work / name
    subprocess.run([*args[:-1], str(out), *flags], check=True)
    rel = subprocess.check_output(["readelf", "-rW", str(out)], text=True)
    actual = symbols(out)
    print(name, "file-bytes", out.stat().st_size, "matches-installed", out.read_bytes() == library.read_bytes(), "relative-offsets", re.findall(r"(\d+) offsets", rel), "symbolic-relocations", rel.count("R_X86_64_"), "missing-dynsyms", len(baseline-actual), "new-dynsyms", len(actual-baseline))
