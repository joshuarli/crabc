from pathlib import Path
import subprocess
import sys

root = Path.cwd()
revision = subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
if revision != "1e70c368b58c0a1aed42cca22422a3e1e1ea5074":
    sys.exit("unexpected trial revision")
dest = root/".work/tmp"
def launch(command, label):
    log = (dest / f"f3-{label}-{revision[:9]}.log").open("x")
    return subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT)

trial = launch(["sh", ".work/tmp/f3-accounting-trial.sh"], "accounting-trial")
print("accounting trial", trial.pid, flush=True)
trial_status = trial.wait()
if trial_status:
    sys.exit(f"accounting trial exited {trial_status}")
candidate = launch(["./scripts/dev-x86_64.sh", "qualification-candidate", "--work",
                    ".work/x86_64/feature-complete", "--profile", "correctness",
                    "--inputs", ".work/x86_64/inputs.json"], "candidate")
planner = launch(["python3", "-B", ".work/tmp/f3-plan-after-correctness.py", str(candidate.pid)], "planner")
full = launch(["python3", "-B", ".work/tmp/f3-run-admitted-full.py", str(planner.pid)], "release")
print("candidate", candidate.pid, "planner", planner.pid, "release", full.pid, flush=True)
