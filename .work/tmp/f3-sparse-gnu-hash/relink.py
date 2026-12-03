"""Reuse the exact retained linker inputs to test two hash formats."""
import hashlib
import json
from pathlib import Path
import subprocess

work = Path("/evidence")
provenance = json.loads(Path("/baseline/share/crabc/loader.provenance.json").read_text())
original = provenance["merged_link"]["argv"]
assert original[0] == "/usr/bin/mold" and original.count("--hash-style=sysv") == 1
assert "-z" in original and original.count("$BUILD/ldso-localized.o") == 1
assert original[-2:] == ["-o", "$BUILD/installed/usr/lib/libc.so"]

commands = {}
for lane, loader, expected in [
    ("base", "/retained/ldso-localized.o", "/old/control.so"),
    ("filter", "/test/ldso-localized.o", "/old/negative.so"),
]:
    for style in ("sysv", "both"):
        label = f"{lane}-{style}"
        output = work / f"{label}.so"
        argv = [
            loader if arg == "$BUILD/ldso-localized.o"
            else str(output) if arg == "$BUILD/installed/usr/lib/libc.so"
            else f"--hash-style={style}" if arg == "--hash-style=sysv"
            else arg.replace("$SOURCE", "/workspace").replace("$BUILD", "/retained")
            for arg in original
        ]
        commands[label] = argv
        subprocess.run(argv, check=True, cwd="/workspace")
        digest = hashlib.sha256(output.read_bytes()).hexdigest()
        print(label, output.stat().st_size, digest)
        if style == "sysv":
            assert output.read_bytes() == Path(expected).read_bytes(), label
        for flags, name in [
            ("-dW", "dynamic"), ("-lW", "program"), ("-sW", "symbols"), ("-SW", "sections"),
            ("-rW", "relocations"),
        ]:
            result = subprocess.run(["/usr/bin/readelf", flags, str(output)], capture_output=True, check=True)
            assert not result.stderr
            (work / f"{label}.{name}").write_bytes(result.stdout)
(work / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
