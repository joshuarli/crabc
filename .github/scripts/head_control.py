import hashlib
from pathlib import Path
import resource
import subprocess
import tarfile
from collections import Counter

pair = Path("pair/paired.tar")
with pair.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == "982c6270db7b49ae279f73d0419bcfa465a664c7845519d17036f66fe043c070"
with tarfile.open(pair) as archive:
    archive.extractall(filter="data")
subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd="stage", check=True)
resource.setrlimit(resource.RLIMIT_CORE, (0,0))
core = Path("xsh/core").resolve()
for provider in ("musl","crabc"):
    exe = Path("stage",provider,"xsh").resolve()
    def run(limit, arg, trace=False):
        cmd = ["prlimit", f"--as={limit*1024}", exe, core/"tests/support/uu-launch.xsh", '{"caller_keys":[],"umask":null}', exe, core/"head.xsh", "--", arg]
        if trace:
            cmd = ["strace","-f","-e","trace=mmap,brk,execve,mprotect"] + cmd
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,timeout=10)
        if trace and result.returncode:
            print(provider,limit,arg,result.returncode,result.stderr.decode(errors="replace")[-1300:],flush=True)
        return result.returncode
    limits = list(range(5000,50001,5000))+list(range(100000,1000001,50000))
    startup = Counter(next(n for n in limits if run(n,"-c-1")==0) for _ in range(20))
    print(provider,"startup",startup,flush=True)
    for limit in sorted({min(startup)+8000,max(startup)+8000, max(startup)+64000}):
        for arg in ("-c-1","--bytes=-9223372036854775807","--bytes=-18446744073709551616000"):
            counts = Counter(run(limit,arg) for _ in range(150))
            print(provider,limit,arg,counts,flush=True)
            if counts[0] < 150:
                for i in range(50):
                    if run(limit,arg,True):
                        break
