import subprocess,os,sys,collections
root=sys.argv[1]; libc=sys.argv[2]
elfs=[]
for d,_,fs in os.walk(root):
    for f in fs:
        p=os.path.join(d,f)
        if os.path.islink(p) or not os.path.isfile(p): continue
        with open(p,'rb') as h:
            if h.read(4)==b'\x7fELF': elfs.append(p)
def syms(ps):
    out=subprocess.run(['readelf','-W','--dyn-syms',*ps],capture_output=True,text=True,errors='replace').stdout
    cur=ps[0]; r=collections.defaultdict(lambda:(set(),set()))
    for l in out.splitlines():
        if l.startswith('File: '): cur=l[6:]; continue
        t=l.split()
        if len(t)>=8 and t[0].endswith(':') and t[0][:-1].isdigit():
            n=t[7].split('@')[0]
            if t[6]=='UND':
                if t[4]!='WEAK': r[cur][0].add(n)
            else: r[cur][1].add(n)
    return r
R=syms(elfs); prov=set()
for p,(u,d) in R.items():
    if 'ld-musl' not in p: prov|=d
L=syms([libc,libc])[libc][1]; miss=collections.defaultdict(set)
for p,(u,d) in R.items():
    if 'ld-musl' in p: continue
    for s in u-prov-L: miss[s].add(os.path.relpath(p,root))
for s,ps in sorted(miss.items(),key=lambda x:-len(x[1])): print(s,len(ps),*sorted(ps)[:6])
print(len(elfs),'elfs')
