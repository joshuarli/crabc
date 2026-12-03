from pathlib import Path
import os
import select
import subprocess
import sys
import re
for argument in sys.argv[1:]:
    root = Path(argument).resolve(strict=True)
    ready_read, ready_write = os.pipe()
    resume_read, resume_write = os.pipe()
    with subprocess.Popen(["/usr/sbin/chroot", root, "/app/bin/workload", "allocator_live", "128", "262144",
                           str(ready_write), str(resume_read)], pass_fds=(ready_write, resume_read),
                          stdout=subprocess.PIPE, env={"LC_ALL": "C"}) as child:
        os.close(ready_write)
        os.close(resume_read)
        try:
            if not select.select([ready_read], [], [], 20)[0] or os.read(ready_read, 1) != b"R":
                raise ValueError("live allocator workload did not signal")
            lines = Path(f"/proc/{child.pid}/smaps_rollup").read_text()
            pss = re.search(r"^Pss:\s+(\d+) kB$", lines, re.M)
            libs = sorted((root / "lib").glob("ld-*.so.1"))
            print(root.name, "live PSS", pss.group(1), "KiB; interpreter", libs[0].stat().st_size, "bytes", flush=True)
            os.write(resume_write, b"C")
            if child.communicate(timeout=10)[0] != b"ok\n" or child.returncode != 0:
                raise ValueError("workload did not finish")
        finally:
            os.close(resume_write)
            os.close(ready_read)
            if child.poll() is None:
                child.kill()
