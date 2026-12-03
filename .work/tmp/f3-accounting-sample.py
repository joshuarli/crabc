import collections
import json
from pathlib import Path
import runpy
import signal
import sys
import time

root = Path.cwd()
samples = collections.Counter()
start = time.monotonic()
def sample(signum, frame):
    stack = []
    while frame:
        path = Path(frame.f_code.co_filename)
        if path.is_relative_to(root) and path != Path(__file__).resolve():
            stack.append(path.name + ":" + frame.f_code.co_name)
        frame = frame.f_back
    samples[tuple(stack)] += 1
    if sum(samples.values()) % 15 == 0:
        print("SAMPLE", round(time.monotonic()-start), [(n," <- ".join(s[:9])) for s,n in samples.most_common(4)], file=sys.stderr, flush=True)
signal.signal(signal.SIGALRM, sample)
signal.setitimer(signal.ITIMER_REAL, 1, 1)
script = root/"compat/x86_64/run_qualification_gate.py"
sys.argv = [str(script),"capability.accounting"]
try:
    runpy.run_path(str(script),run_name="__main__")
finally:
    signal.setitimer(signal.ITIMER_REAL,0)
    print("PROFILE",json.dumps([{"stack":s,"samples":n} for s,n in samples.most_common()]),file=sys.stderr,flush=True)
