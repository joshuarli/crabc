"""Replay the retained production link with one optional safe ICF switch."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

output = Path("/diag")
installed = Path("/product/usr/lib/libc.so")
provenance = Path("/product/share/crabc/libc-shared.provenance.json")
record = json.loads(provenance.read_text())
command = record["libc_shared_link_command"]
assert command[0] == "/usr/bin/mold" and "--gc-sections" in command
assert command[-2:] == ["-o", "$BUILD/installed/usr/lib/libc.so"]
base = [arg.replace("$BUILD", "/inputs").replace("$SOURCE", "/src") for arg in command[:-1]]
for arg in base:
    if arg.startswith(("/inputs/", "/src/")) or "=/" in arg:
        assert Path(arg.split("=", 1)[-1]).is_file(), arg
commands = {
    "baseline": [*base, str(output / "baseline.so")],
    "safe": [*base[:1], "--icf=safe", "--print-icf-sections", *base[1:], str(output / "safe.so")],
}
(output / "link-commands.json").write_text(json.dumps(commands, indent=2) + "\n")
for label, argv in commands.items():
    run = subprocess.run(argv, capture_output=True)
    for stream in ("stdout", "stderr"):
        (output / f"{label}.link.{stream}").write_bytes(getattr(run, stream))
    run.check_returncode()
    assert not run.stderr
    if label == "baseline":
        assert Path(argv[-1]).read_bytes() == installed.read_bytes(), "baseline relink differs"
    artifact = Path(argv[-1])
    print(label, artifact.stat().st_size, hashlib.sha256(artifact.read_bytes()).hexdigest())
    for args, name in [(("-lW",), "program-headers"), (("-SW",), "sections"), (("-rW",), "relocations"),
                       (("-sW",), "symbols"), (("-dW",), "dynamic")]:
        raw = subprocess.check_output(["/usr/bin/readelf", *args, str(artifact)], text=True)
        (output / f"{label}.{name}.txt").write_text(raw)
        if name == "relocations":
            match = re.search(r"'.relr.dyn'[^\n]+contains (\d+) entries which relocate (\d+) locations", raw)
            print(label, "RELR entries and decoded targets", *match.groups())
safe_log = (output / "safe.link.stdout").read_text()
print(safe_log.splitlines()[-1])
equal = (output / "baseline.so").read_bytes() == (output / "safe.so").read_bytes()
print("Relinks are byte-identical:", equal)
for suffix in ("program-headers", "sections", "relocations", "symbols", "dynamic"):
    base = (output / f"baseline.{suffix}.txt").read_bytes()
    safe = (output / f"safe.{suffix}.txt").read_bytes()
    print(suffix, "byte-identical display", base == safe)
