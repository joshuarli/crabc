from pathlib import Path
import hashlib
import json
import subprocess

workspace = Path("/workspace")
experiment = workspace / ".work/x86_64/experiment"
stage = experiment / "installed.build"
manifest = json.loads((experiment / "installed/share/crabc/loader.provenance.json").read_bytes())
for name, style in (("base", "sysv"), ("both", "both")):
    output = Path("/ab") / f"{name}.so"
    argv = [arg.replace("$SOURCE", str(workspace)).replace("$BUILD", str(stage))
            for arg in manifest["merged_link"]["argv"]]
    for original, replacement in (
        (str(stage / "ldso-localized.o"), str(experiment / "candidate-localized.o")),
        (str(stage / "installed/usr/lib/libc.so"), str(output)),
        ("--hash-style=sysv", f"--hash-style={style}"),
    ):
        assert argv.count(original) == 1
        argv[argv.index(original)] = replacement
    subprocess.run(argv, cwd=workspace, check=True)
    print(name, hashlib.sha256(output.read_bytes()).hexdigest(), output.stat().st_size, flush=True)
assert (Path("/ab/base.so").read_bytes() == (experiment / "initial.so").read_bytes())
