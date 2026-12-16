import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

provider, index = sys.argv[1], int(sys.argv[2])
assert provider in {"crabc", "musl"} and 0 <= index <= 4
base = Path("/stage") / provider
work, evidence = Path("/work"), Path("/evidence")
scratch = work / ".work/tmp/native-tests-1000-1000"
scratch.mkdir(parents=True)
home, temp = scratch / "home", scratch / "tmp"
home.mkdir(mode=0o700)
temp.mkdir(mode=0o700)
(scratch / "xsht-config.ini").touch()
shutil.copytree("/opt/forge-install", "/opt/forge", symlinks=True)
subprocess.run(["getent", "passwd", "1000"], check=True)
assert Path("/usr/share/zoneinfo/America/Los_Angeles").stat().st_size
subprocess.run(["chown", "-R", "1000:1000", work, "/forge-store"], check=True)
os.setgroups([])
os.setresgid(1000, 1000, 1000)
os.setresuid(1000, 1000, 1000)
assert os.getresuid() == (1000,) * 3 and os.getresgid() == (1000,) * 3 and not os.getgroups()
env = os.environ | {"HOME": str(home), "TMPDIR": str(temp), "XDG_CACHE_HOME": str(home / ".cache"),
                    "PATH": f"{base}:/opt/cpython/bin:" + os.environ["PATH"],
                    "XSH_CODEGEN": "llvm", "XSH_OS_STRESS_REPEAT": "25"}
inventory = json.loads(subprocess.check_output([base / "xsht", "test", "--list-json"], cwd=work, env=env, text=True))
assert inventory and all(isinstance(i, str) for i in inventory) and len(inventory) == len(set(inventory))
inventory.sort()
if index == 4:
    from xsh_observe import observe
    observe(work, evidence, base, env, inventory[1::4])
    raise SystemExit(0)
selected = inventory[index::4]
assert selected
(evidence / "inventory.json").write_text(json.dumps(inventory))
(evidence / "selected.json").write_text(json.dumps(selected))
try:
    result = subprocess.run([base / "xsht", "test", "--exact-ids-file", evidence / "selected.json",
                             "--events-jsonl", evidence / "events.jsonl"], cwd=work, env=env, timeout=1050)
    rc = result.returncode
except subprocess.TimeoutExpired:
    rc = 124
(evidence / "status.json").write_text(json.dumps({"provider": provider, "shard": index, "exit": rc}))
raise SystemExit(rc)
