# resolve and fetch Alpine packages with their dependencies, checking the index's control digest
import sys,re,os,subprocess,hashlib,base64,zlib,concurrent.futures as cf
base='https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/'
pk={};prov={}
for rec in open('dl/idx/APKINDEX',encoding='utf-8').read().split('\n\n'):
    d={l[0]:l[2:] for l in rec.split('\n') if l[1:2]==':'}
    if 'P' not in d: continue
    pk[d['P']]=d; prov.setdefault(d['P'],[]).append(d['P'])
    for p in d.get('p','').split(): prov.setdefault(re.split('[=<>~]',p)[0],[]).append(d['P'])
want=[];seen=set();miss=[]
def add(n):
    if n in seen: return
    seen.add(n); want.append(n)
    for q in pk[n].get('D','').split():
        if q[0]=='!': continue
        q=re.split('[=<>~]',q)[0]; c=prov.get(q)
        if not c: miss.append(q); continue
        if any(x in seen for x in c): continue
        add(q if q in c else sorted(c,key=lambda x:(-int(pk[x].get('k','0')),len(x)))[0])
for n in sys.argv[1:]:
    if n in pk: add(n)
    else: print("unknown",n)
print(len(want),'packages',sum(int(pk[n]['I']) for n in want)>>20,'MiB installed; missing',miss)
if os.environ.get('DRY'): print(' '.join(sorted(want))); sys.exit()
def get(n):
    f=f"{n}-{pk[n]['V']}.apk"; o='dl/apks/'+f
    if not os.path.exists(o):
        subprocess.run(['curl','-sf','--retry','3','-m','300',base+f,'-o',o+'.p'],check=True); os.rename(o+'.p',o)
    b=open(o,'rb').read(); d=zlib.decompressobj(31); d.decompress(b); r=d.unused_data; e=zlib.decompressobj(31); e.decompress(r); ctl=r[:len(r)-len(e.unused_data)]
    assert 'Q1'+base64.b64encode(hashlib.sha1(ctl).digest()).decode()==pk[n]['C'],f
    return f
os.makedirs('dl/apks',exist_ok=True)
with cf.ThreadPoolExecutor(6) as x: fs=list(x.map(get,want))
open(os.environ.get('LIST','list'),'w').write('\n'.join(fs)+'\n')
