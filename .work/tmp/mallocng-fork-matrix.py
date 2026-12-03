import pathlib
import subprocess
import shutil
import sys
p=pathlib.Path
work=p(sys.argv[1]).resolve(strict=True)
control=p(sys.argv[2]).resolve(strict=True)
counts=p(sys.argv[3]).resolve(strict=True)
source="compat/x86_64/owned_native_allocator_fork_probe.c"
app=work/"native-fork.o"
driver=control/"bin/crabc-cc-dynamic"
subprocess.run([driver,"--dynamic-pie","-std=c11","-fno-builtin","-c",source,"-o",app],check=True)
subprocess.run([driver,"--dynamic-pie",app,"-o",work/"fork-crabc"],check=True)
subprocess.run(["/usr/local/bin/crabc-x86_64-musl-gcc","-pie",app,"-o",work/"fork-musl"],check=True)
oracle = work/"fork-oracle"
(oracle/"lib").mkdir(parents=True)
shutil.copy2(counts/"execution/roots/musl/lib/ld-musl-x86_64.so.1",oracle/"lib/ld-musl-x86_64.so.1")
shutil.copy2(work/"fork-musl",oracle/"fork")
for name in ("mimalloc","mallocng"):
    shutil.copy2(work/"fork-crabc",work/name/"fork")
for case in ("initial","worker","joined","registration-retained","repeat","underscore","synccall-create"):
    reference=None
    for name,root in (("musl",oracle),("mimalloc",work/"mimalloc"),("mallocng",work/"mallocng")):
        out=work/f"fork-{name}-{case}"
        with out.open("wb") as f:
            result=subprocess.run(["/usr/bin/timeout","-k","2","75","/usr/sbin/chroot",root,"/fork",case],env={"LC_ALL":"C"},stdout=f,stderr=subprocess.STDOUT)
        actual=out.read_bytes()
        if name=="musl" and result.returncode==0:
            reference=actual
        print(name,case,result.returncode,"matched" if actual==reference else repr(actual[-150:]),flush=True)
