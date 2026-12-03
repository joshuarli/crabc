from pathlib import Path
import subprocess

import run_x86_64 as perf

root = Path("/work")
output = root / "syscalls"
output.mkdir()
workload = "/app/bin/workload"
for mode, iterations in (("allocator_64", "100000"), ("allocator_4k", "50000")):
    receipts = {}
    for implementation in ("musl", "crabc"):
        args = [mode, iterations]
        label = f"{implementation}-{mode}"
        trace = output / (label + ".strace")
        with (output / (label + ".markers")).open("xb") as markers:
            fd = markers.fileno()
            result = subprocess.run(
                ["/usr/bin/timeout", "-k", "2", "30", "/usr/bin/strace", "-f", "-qq", "-s", "4096",
                 "-o", trace, "/usr/sbin/chroot", root / "roots" / implementation, workload, *args],
                capture_output=True, pass_fds=(fd,), check=True,
                env={"LC_ALL": "C", "CRABC_PERF_MARKER_FD": str(fd)},
            )
        assert result.stdout == perf.EXPECTED_STDOUT and not result.stderr
        data = trace.read_text()
        marked = perf.marker_summary(data, fd)
        whole = perf.whole_process_summary_from_workload_execve(data, workload, args, fd)
        assert marked["status"] == whole["status"] == "ok"
        receipts[implementation] = [{call: detail["calls"] for call, detail in report["calls"].items()}
                                    for report in (marked, whole)]
        print(label, "marked", receipts[implementation][0], "whole", receipts[implementation][1], flush=True)
    assert receipts["crabc"] == receipts["musl"]
    if mode == "allocator_64":
        assert not receipts["crabc"][0]
