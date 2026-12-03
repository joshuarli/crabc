from pathlib import Path
import subprocess
import sys
root=Path.cwd()
if subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()!="f134b5766e49e16995bc0f8ed292f5e4793c0738":
    sys.exit("unexpected source")
def launch(cmd,label):
    log=(root/".work/tmp"/("f3-"+label+"-f134b5766.log")).open("x")
    return subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
candidate=launch(["./scripts/dev-x86_64.sh","qualification-candidate","--work",".work/x86_64/feature-complete","--profile","correctness","--inputs",".work/x86_64/inputs.json"],"candidate")
planner=launch(["python3","-B",".work/tmp/f3-plan-after-correctness.py",str(candidate.pid)],"planner")
release=launch(["python3","-B",".work/tmp/f3-run-admitted-full.py",str(planner.pid)],"release")
print(candidate.pid,planner.pid,release.pid)
