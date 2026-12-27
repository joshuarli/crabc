# second workload: heavier and longer use; prints answers, writes times and peak memory to /work/times2
export LANG=C.UTF-8; cd /work; rm -rf t2; mkdir t2; cd t2; rm -f /work/times2
t(){ local n=$1 a=$EPOCHREALTIME; shift; echo "== $n"; python3 - "$n" "$@" <<'P'
import sys,subprocess,resource,time
n=sys.argv[1]; a=time.time(); r=subprocess.run(sys.argv[2:],stdin=subprocess.DEVNULL); e=time.time()-a; u=resource.getrusage(resource.RUSAGE_CHILDREN)
print("rc",r.returncode,flush=True); open('/work/times2','a').write(f"{n} wall {e:.2f} cpu {u.ru_utime+u.ru_stime:.2f} MiB {u.ru_maxrss>>10}\n")
P
}
t py_objects python3 -c 'import random;random.seed(1);d={}
for i in range(600000): d[random.randrange(10**9)]=str(i)*3
print(len(d),sum(map(len,d.values())));s=sorted(d);print(s[0],s[-1]);l=[[j for j in range(20)] for i in range(100000)];print(len(l));del d,l,s;print("ok")'
t py_threads python3 -c 'import threading,queue,hashlib
q=queue.Queue();o=[]
def w():
    while (x:=q.get()) is not None: o.append(hashlib.sha256(bytes(x)*50000).hexdigest())
T=[threading.Thread(target=w) for _ in range(16)]
[x.start() for x in T];[q.put(i%200+1) for i in range(1500)];[q.put(None) for _ in T];[x.join() for x in T]
print(len(o),hashlib.sha256("".join(sorted(o)).encode()).hexdigest())'
t py_mp python3 -c 'import multiprocessing as m
def f(x): return sum(i*i for i in range(x))
if __name__=="__main__":
    m.set_start_method("fork")
    with m.Pool(6) as p: print(sum(p.imap_unordered(f,range(1500),chunksize=3)))
    print(sum(m.Pool(3).map(len,["x"*i for i in range(3000)])))'
t py_asyncio python3 -c 'import asyncio
async def h(r,w):
    while (l:=await r.readline()): w.write(l.upper()); await w.drain()
    w.close()
async def c(p,i):
    r,w=await asyncio.open_connection("127.0.0.1",p);n=0
    for k in range(60):
        w.write(b"m%d-%d\n"%(i,k)); n+=len(await r.readline())
    w.close(); return n
async def main():
    s=await asyncio.start_server(h,"127.0.0.1",0);p=s.sockets[0].getsockname()[1]
    print(sum(await asyncio.gather(*[c(p,i) for i in range(150)]))); s.close()
asyncio.run(main())'
t py_files python3 -c 'import os,tempfile,shutil,csv,json,zipfile,tarfile,sqlite3,glob
d=tempfile.mkdtemp()
for i in range(3000): open(f"{d}/f{i:05}","w").write("line\n"*(i%50))
print(sum(os.stat(e).st_size for e in os.scandir(d)),len(glob.glob(d+"/f0*1")))
with tarfile.open(d+".tgz","w:gz") as t: t.add(d,"x")
print(len(tarfile.open(d+".tgz").getnames()));shutil.rmtree(d)
w=csv.writer(open("a.csv","w"));[w.writerow([i,i/3,"é\"x"]) for i in range(60000)]
print(sum(float(r[1]) for r in csv.reader(open("a.csv"))));json.dump(list(range(300000)),open("a.json","w"));print(sum(json.load(open("a.json"))))
c=sqlite3.connect(":memory:");c.execute("create table t(a,b)");c.executemany("insert into t values(?,?)",((i,str(i)) for i in range(200000)));print(c.execute("select sum(a),max(b) from t").fetchone())'
t py_spawn python3 -c 'import subprocess;print(sum(subprocess.run(["true"]).returncode for _ in range(400)), len(subprocess.run("seq 1 300000",shell=True,capture_output=True).stdout))'
t gcc_big bash -c 'python3 -c "
print(\"#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\")
for i in range(1500): print(f\"static int f{i}(int x){{int s=0;for(int i=0;i<x;i++){{s+=i*{i}%7;if(s&{i})s^=i;}}return s;}}\")
print(\"int main(){long s=0;\"+\"\".join(f\"s+=f{i}(100);\" for i in range(1500))+\"printf(\\\"%ld\\\\n\\\",s);}\")" > big.c; gcc -O2 big.c -o big && ./big; sha256sum < big'
t node_heap node -e 'let m=new Map();for(let i=0;i<8e5;i++)m.set("k"+i,{i,s:"v"+i});let s=0;for(const v of m.values())s+=v.i;console.log(m.size,s);const b=[];for(let i=0;i<200;i++)b.push(Buffer.alloc(1<<20,i));console.log(b.reduce((a,x)=>a+x[5],0));const a=new Promise(r=>setTimeout(r,50));a.then(()=>console.log("t"));console.log(JSON.parse(JSON.stringify([...m.values()].slice(0,1e5))).length)'
t perl_text perl -e 'my %h;for my $i(1..400000){my $k=($i*7919)%50021;$h{"w$k"}.=chr(65+$i%26)}my $n=0;for(sort keys %h){$n+=length $h{$_} if /7/}print "$n\n";my $t="the quick brown fox "x50000;my $c=()=$t=~/\bq\w+k\b/g;$t=~s/(\w+) (\w+)/$2 $1/g;print $c," ",substr($t,0,30),"\n"'
t sort_big bash -c 'seq 1 1500000 | awk "{print (\$1*7919)%1000003, \$1}" > s.txt; sort -n s.txt | sha1sum; sort --parallel=4 -S 20M -k2,2r s.txt | sha1sum; cut -d" " -f1 s.txt | sort | uniq -c | sort -rn | head -1; wc s.txt; grep -c 77 s.txt; sed s/7/x/g s.txt | md5sum; tac s.txt | md5sum'
t xz_t bash -c 'seq 1 900000 > z; xz -T4 -k z; zstd -q -T4 z -o z.zst; xz -dc z.xz | sha1sum; zstd -qdc z.zst | sha1sum; bzip2 -k z; bzip2 -dc z.bz2 | sha1sum'
t git_big bash -c 'git init -q -b main g; cd g; git config user.email a@b; git config user.name a; for i in $(seq 1 3000); do echo $i > f$i; done; git add .; GIT_AUTHOR_DATE="@1700000000 +0000" GIT_COMMITTER_DATE="@1700000000 +0000" git commit -qm a; git rev-parse HEAD; git status --short | wc -l; git repack -adq --threads=4; git fsck 2>&1 | tail -1; git grep --threads=4 -c 99 | wc -l'
t lua_big lua5.4 -e 'local t={} for i=1,2e6 do t[i]=i*i%1013 end local s=0 for i=1,#t do s=s+t[i] end print(s) local p={} for i=1,2e5 do p[#p+1]=tostring(i) end print(#table.concat(p)) local n=0 for w in table.concat(p," "):gmatch("%d+9") do n=n+1 end print(n)'
t ruby_big ruby -e 'a=(1..500000).map{|i| (i*7919)%1000003}; puts a.sort.first(3).inspect, a.map(&:to_s).join.size; h=Hash.new(0); a.each{|x| h[x%997]+=x}; puts h.values.sum; puts (1..200).inject(:*).to_s.size; puts "a,b;"*3 =~ /b/'
