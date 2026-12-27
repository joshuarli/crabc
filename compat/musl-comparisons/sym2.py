import sys; sys.argv=['x','musl','crabc/lib/ld-musl-x86_64.so.1']
import io,contextlib
with contextlib.redirect_stdout(io.StringIO()): exec(open('sym.py').read())
M=syms(['musl/lib/ld-musl-x86_64.so.1','musl/lib/ld-musl-x86_64.so.1'])['musl/lib/ld-musl-x86_64.so.1'][1]
by=collections.defaultdict(set); all=set()
for p,(u,d) in R.items():
    if 'ld-musl' in p: continue
    m={s for s in u if s in M and s not in L}
    if m: by[os.path.relpath(p,root)]=m; all|=m
for p,m in sorted(by.items()): print(p,':',*sorted(m))
open('shim/need.txt','w').write('\n'.join(sorted(all))+'\n')
