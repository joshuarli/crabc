"""Compare sleep readiness conditions with a fixed inherited stack limit."""

from collections import Counter
import os
from pathlib import Path
import platform
import resource
import signal
import time


def sample(readiness: str, env: dict[str, str]) -> tuple:
    pid = os.fork()
    if not pid:
        try:
            time.sleep(0.001)
            os.execve("/bin/sleep", ["sleep", "10"], env)
        finally:
            os._exit(99)
    try:
        with Path(f"/proc/{pid}/comm").open("rb", buffering=0) as comm:
            deadline = time.monotonic() + 3
            while os.pread(comm.fileno(), 32, 0) != b"sleep\n":
                if time.monotonic() >= deadline:
                    raise TimeoutError("sleep comm")
        if readiness == "sleeping":
            while Path(f"/proc/{pid}/stat").read_text().split()[2] != "S":
                if time.monotonic() >= deadline:
                    raise TimeoutError("sleep state")
                time.sleep(0.001)
        old = resource.prlimit(pid, resource.RLIMIT_STACK, (115, 215))
        now = resource.prlimit(pid, resource.RLIMIT_STACK)
        time.sleep(0.02 if env else 0.003)
        return old, now, resource.prlimit(pid, resource.RLIMIT_STACK)
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)


print(platform.uname(), flush=True)
resource.setrlimit(resource.RLIMIT_STACK, (16777216, resource.RLIM_INFINITY))
for env, count in [({}, 300), ({f"KEY{i}": "1" for i in range(50000)}, 40)]:
    for readiness in ("comm", "sleeping"):
        print(len(env), readiness, Counter(sample(readiness, env) for _ in range(count)), flush=True)
