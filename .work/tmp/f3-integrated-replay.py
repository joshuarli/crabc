import json
import os
from pathlib import Path
import subprocess
import time

source = Path.cwd()
revision = "f85ce9d6b54f4357821f0c6de3c5d18079a3a969"
product = "811fb1b2d01f61e95a57468a8a3eefcb8d244107622a4e7e380770ebd3e389d4"
image = "sha256:b243d937bf906259565a2e3e1b4162a6d1162a5209405995b12a62a9beccd394"
retained = Path.home() / "qualification-evidence/crabc" / revision
native = Path(".work/x86_64")
work = native / "feature-complete"
replay = source.with_name("f3-readonly-replay-" + revision[:9])
dispatcher = "./scripts/dev-x86_64.sh"

def run(argv, **options):
    print("+", " ".join(map(str, argv)), flush=True)
    return subprocess.run(argv, check=True, **options)

def identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        return fields[19] if fields[0] != "Z" else None
    except FileNotFoundError:
        return None

def require_revision():
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != revision:
        raise RuntimeError("integrated checkout revision changed")
    run(["git", "diff", "--quiet", "HEAD"])

require_revision()
pids = (4473, 4474, 4475, 16923)
observed = {pid: identity(pid) for pid in pids}
print("waiting for original qualification, release supervisor and integrated dynamic prefix", observed, flush=True)
while any(tick is not None and identity(pid) == tick for pid, tick in observed.items()):
    time.sleep(30)
require_revision()
prefix = json.loads((work / "summary.json").read_bytes())
if prefix.get("error") or prefix["source"]["revision"] != revision:
    raise RuntimeError(f"integrated prefix requires review: {prefix.get('error')}")
run([dispatcher, "qualification-candidate", "--work", work, "--profile", "correctness", "--inputs", native / "inputs.json"])
summary = json.loads((work / "summary.json").read_bytes())
if not summary["complete"] or not summary["fresh"] or summary["source"] != {"revision": revision, "content_sha256": product}:
    raise RuntimeError("correctness did not return a fresh receipt for the pinned product")
chain = next(row for row in summary["steps"] if row["step"] == "qualification-chain")
receipt, = chain["outputs"].values()
archive = retained / "correctness-evidence.tar.gz"
if replay.exists() or archive.exists():
    raise FileExistsError("use independent replay paths for a retry")
docker = ["docker", "run", "--rm", "--read-only", "--network", "none", "--cpus", "1",
          "--memory", "384m", "--memory-swap", "384m", "--workdir", "/workspace"]
pending = retained / "correctness-evidence.partial"
with pending.open("xb") as stream:
    run([*docker, "-v", f"{source}:/workspace:ro", image, "tar", "--exclude=.work/tmp",
         "--exclude=.work/x86_64/tmp", "-czf", "-", ".work", "compat/allocator/.cache",
         "compat/corpus/.cache", "compat/lua/.cache"], stdout=stream)
pending.rename(archive)
run(["git", "init", replay])
run(["git", "-C", replay, "fetch", retained / "source.bundle", "HEAD"])
run(["git", "-C", replay, "checkout", "--detach", revision])
with (replay / ".git/info/exclude").open("a") as exclusions:
    exclusions.write("\n.work/\n")
run([*docker, "-v", f"{replay}:/workspace", "-v", f"{archive}:/evidence.tar.gz:ro",
     image, "tar", "-xzf", "/evidence.tar.gz"])
temp = replay / native / "tmp"
if temp.exists() and any(temp.iterdir()):
    raise RuntimeError("restored global scratch is populated")
with (retained / "promotion-replay.log").open("xb") as stream:
    run([dispatcher, "promotion-closure", "--qualification-receipt", receipt],
        cwd=replay, stdout=stream, stderr=subprocess.STDOUT)
print("independent read-only promotion replay passed", receipt, flush=True)
