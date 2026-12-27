import os,subprocess,sys,concurrent.futures as cf,re
ex=[];so=[]
for d in ('/bin','/sbin','/usr','/lib'):
    for p,ds,fs in os.walk(d):
        for f in fs:
            q=os.path.join(p,f)
            if os.path.islink(q): continue
            try:
                with open(q,'rb') as h: b=h.read(4096)
            except OSError: continue
            if b[:4]!=b'\x7fELF' or b[16]!=3 and b[16]!=2: continue
            if 'ld-musl' in q or 'ld-crabc' in q: continue
            n=int.from_bytes(b[56:58],'little'); t=[int.from_bytes(b[64+56*i:68+56*i],'little') for i in range(n)]
            if 2 not in t: continue
            (ex if 3 in t and '.so' not in f else so).append(q)
def run(c):
    try: r=subprocess.run(c,capture_output=True,timeout=60,env={'PATH':'/bin','LD_PRELOAD':'/usr/lib/libshim.so'},cwd='/tmp',stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired: return 'timeout'
    e=r.stderr.decode(errors='replace').strip().split('\n'); o=re.sub(r' \(0x[0-9a-f]+\)','',r.stdout.decode(errors='replace'))
    o='\n'.join(sorted(l for l in o.split('\n') if 'ld-musl' not in l and 'libc.' not in l))
    return f"{r.returncode} {' / '.join(sorted(set(e))[:3])} {hash(o)&0xffff if r.returncode==0 else ''}"
with cf.ThreadPoolExecutor(4) as x:
    a=list(x.map(lambda q:run(['/lib/ld-musl-x86_64.so.1','--list',q]),sorted(ex)))
    b=list(x.map(lambda q:run(['/work/dl',q]),sorted(so)))
with open('/work/all.txt','w') as f:
    for q,r in zip(sorted(ex),a): f.write(f"X {q} {r}\n")
    for q,r in zip(sorted(so),b): f.write(f"L {q} {r}\n")
print(len(ex),len(so))
