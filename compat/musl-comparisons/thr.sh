# thr.sh GROUP: seconds of wall time (or rate) for work that mostly runs in the library or many threads
export HOME=/tmp LC_ALL=C TMPDIR=/tmp; cd /tmp; mkdir -p thr; cd thr
t(){ n=$1; shift; b=999999; for i in 1 2 3; do s=$(date +%s%N); "$@" >/dev/null 2>&1 </dev/null || { echo "$n FAILED $?"; return; }; e=$(( ($(date +%s%N)-s)/1000000 )); [ $e -lt $b ] && b=$e; done; echo "$n $b ms"; }
[ -f w.txt ] || python3 - <<'P'
import random
random.seed(1)
w=[''.join(random.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(random.randint(2,9))) for _ in range(5000)]
open('w.txt','w').write('\n'.join(' '.join(random.choice(w) for _ in range(12)) for _ in range(250000)))
open('n.csv','w').write('\n'.join('%d,%s,%.6f'%(random.randrange(10**6),random.choice(w),random.random()*1000) for _ in range(200000))+'\n')
import json
json.dump([{'k':random.choice(w),'v':[random.random() for _ in range(5)]} for _ in range(60000)],open('j.json','w'))
P
case $1 in
a) t sort sort w.txt; t sort4 sort --parallel=4 -S 50M w.txt; t sortn sort -t, -k3,3n n.csv; t awk gawk '{for(i=1;i<=NF;i++)c[$i]++}END{for(k in c)print k,c[k]}' w.txt; t busyawk awk -F, '{s+=$3*$1}END{printf "%.3f\n",s}' n.csv; t perl perl -ne 'for(split){$c{$_}++}END{print scalar keys %c}' w.txt; t rg rg -c 'ab.*(cd|ef)' w.txt; t grep grep -cE 'ab.*(cd|ef)' w.txt; t sed sed -E 's/([a-z]+) ([a-z]+)/\2 \1/g' w.txt; t jq jq 'map(.v|add)|add' j.json; t wc wc w.txt; t tr sh -c 'tr a-z A-Z <w.txt | uniq -c | cut -c1-20';;
b) t xz4 xz -T4 -1 -k -c w.txt; t zstd4 zstd -T4 -9 -c w.txt; t bzip2 bzip2 -c n.csv; t tar tar cf - /usr/include /usr/lib/python3*; t pyjson python3 -c "import json;[json.dumps(json.load(open('j.json'))) for _ in range(2)]"; t pyfloat python3 -c "print(sum(float(l.split(',')[2]) for l in open('n.csv') for _ in range(3)))"; t pythr python3 -c "
import threading,queue
q=queue.Queue();r=queue.Queue()
def f():
  while (x:=q.get()) is not None: r.put(x)
T=[threading.Thread(target=f) for _ in range(8)];[x.start() for x in T];[q.put(i) for i in range(60000)];[r.get() for _ in range(60000)];[q.put(None) for _ in T]"; t node node -e "let a=[];for(let i=0;i<3e5;i++)a.push({i,s:'x'+i});JSON.parse(JSON.stringify(a));a.sort((x,y)=>x.s<y.s?-1:1)"; t ruby ruby -e 'a=(1..400000).map{|i|(i*7919%1000003).to_s};a.sort;h=Hash.new(0);a.each{|x|h[x[0,3]]+=1}'; t lua lua5.4 -e 't={} for i=1,1e6 do t[i]=tostring(i*1.5) end table.sort(t) table.concat(t)';;
c) t sqlite sqlite3 :memory: "create table t(a,b);with recursive c(x) as (select 1 union all select x+1 from c where x<600000) insert into t select x,'v'||(x*7919%1000003) from c;create index i on t(b);select count(distinct b),sum(length(b)) from t;"; printf '%s\n' '#include <stdio.h>' '#include <vector>' '#include <map>' '#include <string>' '#include <regex>' 'int main(){std::map<std::string,std::vector<int>>m;m["a"].push_back(1);std::regex r("a+");printf("%zu\n",m.size()+std::regex_match("aa",r));}' > a.cc; t gxx g++ -O1 -c a.cc -o /dev/null; t clang clang++ -O1 -c a.cc -o /dev/null; echo 'use std::collections::*;fn main(){let mut m:HashMap<String,Vec<u32>>=HashMap::new();for i in 0..9{m.entry(i.to_string()).or_default().push(i);}println!("{:?}",m.len());}' > a.rs; t rustc rustc -O a.rs -o ar; t git sh -c 'rm -rf g; mkdir g; cd g; git init -q .; cp -r /usr/lib/python3*/json /usr/lib/python3*/asyncio /usr/lib/python3*/email .; git add -A; git -c user.name=a -c user.email=a@b commit -qm x; git gc -q; git log -p | wc'; t magick magick -size 1500x1500 plasma: -blur 0x3 -resize 50% x.png; t ffmpeg ffmpeg -y -f lavfi -i testsrc=d=3:s=640x360 -c:v mpeg4 x.avi; t java java -Xmx300m -XX:TieredStopAtLevel=1 -version; t erl erl -noshell -eval 'P=self(),[spawn(fun()->P!X end)||X<-lists:seq(1,100000)],[receive _->ok end||_<-lists:seq(1,100000)],halt().'; t openssl openssl genrsa 2048;;
d) valkey-server --port 7001 --save '' --daemonize yes >/dev/null; sleep 1; for o in "-c 50 -n 200000 -t set,get,lpush,mset" "-c 50 -n 1000000 -P 16 -t set,get"; do valkey-benchmark -p 7001 -q $o | tr '\r' '\n' | grep 'per second'; done; valkey-cli -p 7001 shutdown nosave;;
esac
