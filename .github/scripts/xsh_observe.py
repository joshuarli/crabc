"""Paired diagnostics outside the four scored native shards."""

import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import time


def status(pid: int) -> dict[str, str]:
    try:
        data = Path(f"/proc/{pid}/status").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return {}
    return dict(line.split(":\t", 1) for line in data.splitlines()
                if line.partition(":")[0] in {"State", "CoreDumping", "SigCgt", "SigIgn", "SigBlk", "VmSize", "VmRSS"})


def observe_sleep(work: Path, base: Path, env: dict[str, str], sig: signal.Signals) -> dict:
    with subprocess.Popen([base / "xsh", work / "core/sleep.xsh", "100"], cwd=env["TMPDIR"],
                          env=env | {"LC_ALL": "C"}, start_new_session=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as child:
        try:
            start = time.monotonic()
            while time.monotonic() - start < 2:
                before = status(child.pid)
                bit = 1 << (sig - 1)
                if (before.get("State", "").startswith("S")
                        and not (int(before["SigCgt"], 16) | int(before["SigIgn"], 16)) & bit
                        and any(not int(status(int(task.name)).get("SigBlk", "ffffffffffffffff"), 16) & bit
                                for task in Path(f"/proc/{child.pid}/task").iterdir())):
                    break
                if child.poll() is not None:
                    raise RuntimeError(f"sleep exited early: {child.returncode}")
                time.sleep(.01)
            else:
                raise RuntimeError(f"sleep never reached default disposition for {sig.name}: {before}")
            start = time.monotonic()
            child.send_signal(sig)
            deadline = None
            dumping = False
            while child.poll() is None:
                now = status(child.pid)
                elapsed = time.monotonic() - start
                dumping |= now.get("CoreDumping") == "1"
                if elapsed >= 2 and deadline is None:
                    deadline = now
                if elapsed >= 30:
                    raise TimeoutError(f"{base.name} {sig.name}: {now}")
                time.sleep(.01)
            return dict(provider=base.name, signal=sig.name, reserve=env.get("MIMALLOC_ARENA_RESERVE"),
                        before=before, core_dumping=dumping,
                        at_two_seconds=deadline, seconds=time.monotonic() - start, exit=child.returncode)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def observe(work: Path, evidence: Path, base: Path, env: dict[str, str], selected: list[str]) -> None:
    print("RLIMIT_CORE", resource.getrlimit(resource.RLIMIT_CORE), flush=True)
    print("core_pattern", Path("/proc/sys/kernel/core_pattern").read_text().strip(), flush=True)
    providers = (base, base.parent / ("musl" if base.name == "crabc" else "crabc"))
    case = "core/tests/test-btop-cli.xsh::test_btop_live_source_syscall_trace_has_no_child_process"
    (evidence / "case.json").write_text(json.dumps([case]))
    (evidence / "load.json").write_text(json.dumps(selected))
    failed = False
    with (evidence / "load.log").open("wb") as log, subprocess.Popen(
        [base / "xsht", "test", "--exact-ids-file", evidence / "load.json", "--events-jsonl", evidence / "load.jsonl"],
        cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
    ) as load:
        try:
            with (evidence / "observations.jsonl").open("w") as observations:
                for iteration in range(100):
                    for provider in providers if iteration % 2 == 0 else reversed(providers):
                        if load.poll() is not None:
                            raise RuntimeError("load ended before the paired observations")
                        current = env | {"PATH": f"{provider}:/opt/cpython/bin:" + os.environ["PATH"]}
                        if iteration < 4:
                            for sig in (signal.SIGTERM, signal.SIGBUS, signal.SIGSEGV):
                                row = observe_sleep(work, provider, current, sig)
                                print(json.dumps(row), file=observations, flush=True)
                                failed |= row["exit"] != -sig
                            control = current | {"MIMALLOC_ARENA_RESERVE": "512MiB"}
                            row = observe_sleep(work, provider, control, signal.SIGBUS)
                            print(json.dumps(row), file=observations, flush=True)
                            failed |= row["exit"] != -signal.SIGBUS
                        result = subprocess.run([provider / "xsht", "test", "--exact-ids-file", evidence / "case.json"],
                                                cwd=work, env=current, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                                timeout=60, text=True, errors="replace")
                        print(json.dumps(dict(provider=provider.name, iteration=iteration, exit=result.returncode,
                                              output=result.stdout)), file=observations, flush=True)
                        failed |= result.returncode != 0
            code = load.wait(timeout=1050)
            print("load exit", code, flush=True)
            failed |= code != 0
        finally:
            if load.poll() is None:
                os.killpg(load.pid, signal.SIGKILL)
                load.wait()
    if failed:
        raise SystemExit("paired observations failed")
