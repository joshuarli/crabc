import sys
from pathlib import Path
from statistics import median
root=Path.cwd()
sys.path.insert(0,str(root/"compat/perf"))
import run_x86_64 as perf
base=root/".work/x86_64"
controls=base/"mallocng-control-counts"
launcher=perf.TimingLauncher(Path(perf.evidence.TIMING_LAUNCHER_SOURCE),controls/"build/harness/x86_64_timing_launcher",[],{})
cohort=base/"mallocng-both-sizes"
roots={"musl":controls/"execution/roots/musl","mallocng":cohort/"mallocng","mimalloc":cohort/"mimalloc"}
for name in ("mallocng","mimalloc"):
    perf.create_dev_null(roots[name])
out=base/"mallocng-allocation-instructions-staged"
out.mkdir()
for row,count in (("allocator_64",100000),("allocator_4k",50000)):
    totals={}
    for scale in (1,2,3):
        for name,tree in roots.items():
            n=scale*count
            values=perf.counts_trial("perf",root,launcher,tree,"/app/bin/workload",[row,str(n)],out/row/name/str(n),30)
            print(row,name,n,values,flush=True)
            totals[name,n]=median(values)
    for name in roots:
        print(row,name,"incremental instructions/pair",(totals[name,3*count]-totals[name,count])/(2*count),flush=True)
