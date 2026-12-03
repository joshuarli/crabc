from pathlib import Path
import json
import subprocess

root=Path.cwd()
rev=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
if rev!="1e70c368b58c0a1aed42cca22422a3e1e1ea5074":
    raise RuntimeError("unexpected source")
work=root/".work/x86_64/feature-complete"
steps=[work/"steps"/name for name in ("79-lua-static","80-lua-dynamic","81-lua-admission","82-publish-lua-source-build")]
old="7f8545efda255baf1b156237f08595d25d9e8609"
for step in steps:
    record=json.loads((step/"record.json").read_bytes())
    if record["status"]!="complete" or record["source"]["revision"]!=old or step.with_suffix(".previous-"+old[:9]).exists():
        raise RuntimeError(f"unexpected prior step {step}")
for step in steps:
    step.rename(step.with_suffix(".previous-"+old[:9]))
def run(cmd,tag):
    out=(root/".work/tmp"/f"f3-{tag}-{rev[:9]}.log").open("x")
    return subprocess.Popen(cmd,start_new_session=True,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT)
candidate=run(["./scripts/dev-x86_64.sh","qualification-candidate","--work",".work/x86_64/feature-complete","--profile","correctness","--inputs",".work/x86_64/inputs.json"],"candidate")
planner=run(["python3","-B",".work/tmp/f3-plan-after-correctness.py",str(candidate.pid)],"planner")
release=run(["python3","-B",".work/tmp/f3-run-admitted-full.py",str(planner.pid)],"release")
print(candidate.pid,planner.pid,release.pid)
