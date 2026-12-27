import subprocess,resource,sys,os
os.chdir('/tmp'); open('a.c','w').write('#include <stdio.h>\nint main(){printf("hi\\n");}\n'); open('w','w').write('\n'.join(str(i*7919%1000003) for i in range(300000)))
C={'true':['true'],'sh':['sh','-c','for i in 1 2 3; do :; done; echo a|cat'],'python':['python3','-c','import json,threading;t=[threading.Thread(target=int) for _ in range(8)];[x.start() for x in t];[x.join() for x in t]'],'pylist':['python3','-c','a=[str(i) for i in range(600000)];del a;b=[i*2 for i in range(900000)]'],'perl':['perl','-e','my %h;$h{$_}=1 for 1..200000'],'gcc':['gcc','-O2','a.c','-o','a.x'],'sort':['sort','-n','w'],'awk':['gawk','{a[$1]=NR}END{print length(a)}','w'],'xz':['xz','-1','-T1','-c','w'],'sqlite':['sqlite3',':memory:','create table t(a);with recursive c(x) as(select 1 union all select x+1 from c where x<200000) insert into t select x from c;select count(*) from t'],'lua':['lua5.4','-e','t={} for i=1,3e5 do t[i]=tostring(i) end'],'ruby':['ruby','-e','a=(1..200000).map(&:to_s);puts a.size'],'jq':['jq','-n','[range(200000)]|length'],'git':['git','--version'],'curl':['curl','--version'],'vim':['vim','-es','-c','q'],'bash':['bash','-c','a=();for((i=0;i<20000;i++));do a+=($i);done;echo ${#a[@]}']}
def ok(c,k,v):
    def pre():
        resource.setrlimit(k,(v,v)); resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try: r=subprocess.run(c,stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,preexec_fn=pre,timeout=20)
    except Exception as e: return False,'exc '+str(e)[:50]
    return r.returncode==0,(r.returncode,r.stderr.decode(errors='replace').strip()[-70:])
w=sys.argv[1]
for n,c in C.items():
    if w in('as','data'):
        k=resource.RLIMIT_AS if w=='as' else resource.RLIMIT_DATA
        lo,hi=0,1<<20  # KiB
        last=None; sig=set()
        while hi-lo>max(128,hi//40):
            m=(lo+hi)//2; o,x=ok(c,k,m<<10)
            if o: hi=m
            else:
                lo=m; last=x
                if isinstance(x,tuple) and x[0]<0: sig.add(x[0])
        print(n,w,hi>>10,'MiB',last,sorted(sig),flush=True)
    else:
        print(n,[ (v,ok(c,resource.RLIMIT_NOFILE,v)) if 0 else (v,ok(c,resource.RLIMIT_NOFILE,v)[0]) for v in (3,4,5,6,8,12)],flush=True)
