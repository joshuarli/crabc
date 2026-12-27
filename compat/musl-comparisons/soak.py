# soak.py SECONDS: keep servers busy at a fixed pace and print their memory, threads and open files as they go
import subprocess,sys,os,time,threading,socket,http.client,random,hashlib,signal
T=int(sys.argv[1]); W='/work/soak'; subprocess.run(['rm','-rf',W]); os.makedirs(W+'/www'); os.chdir(W)
open('www/i','w').write('x'*20000); P={}; stop=time.time()+T; cnt={}; err={}
def sv(n,*a): P[n]=subprocess.Popen(a,stdout=open(n+'.log','w'),stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
open('ng.conf','w').write('daemon off; user root; worker_processes 2; error_log %s/ng.err; pid %s/ng.pid; events{} http{ access_log off; client_body_temp_path %s/b; proxy_temp_path %s/p; fastcgi_temp_path %s/f; uwsgi_temp_path %s/u; scgi_temp_path %s/s; gzip on; gzip_types text/plain application/octet-stream; server{ listen 127.0.0.1:19001; location /{ root %s/www; } location /n{ proxy_pass http://127.0.0.1:19002; } } }'%((W,)*8))
sv('nginx','nginx','-c',W+'/ng.conf')
open('n.js','w').write('''const h=require("http"),z=require("zlib"),c=require("crypto");h.createServer((q,r)=>{z.gzip(Buffer.alloc(50000,q.url),(e,b)=>r.end(c.createHash("sha1").update(b).digest("hex")))}).listen(19002,"127.0.0.1")''')
sv('node','node','n.js')
sv('valkey','valkey-server','--port','19003','--save','20 1','--dir',W,'--appendonly','yes')
sv('memcached','memcached','-u','root','-l','127.0.0.1','-p','19004','-t','4','-m','64')
open('py.py','w').write('''
import socketserver,http.server,json,sqlite3,re,threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        d=sqlite3.connect(":memory:"); d.execute("create table t(a,b)"); d.executemany("insert into t values(?,?)",[(i,str(i)*20) for i in range(300)])
        b=json.dumps(d.execute("select a,b from t where b like '%7%' order by b").fetchall()).encode(); d.close(); re.compile("(a|b)*c"+s.path[1:9])
        s.send_response(200); s.send_header("Content-Length",str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(s,*a): pass
class S(socketserver.ThreadingMixIn,http.server.HTTPServer): daemon_threads=True
S(("127.0.0.1",19005),H).serve_forever()''')
sv('python','python3','py.py')
open('rb.rb','w').write('''require "socket";require "digest";s=TCPServer.new("127.0.0.1",19006);loop{c=s.accept;Thread.new(c){|k| l=k.gets.to_s;a=(1..2000).map{|i| "#{l}#{i}"};k.write Digest::SHA1.hexdigest(a.sort.join);k.close}}''')
sv('ruby','ruby','rb.rb')
open('J.java','w').write('''import com.sun.net.httpserver.*;import java.net.*;import java.util.*;public class J{public static void main(String[] a)throws Exception{var s=HttpServer.create(new InetSocketAddress("127.0.0.1",19007),0);s.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());s.createContext("/",x->{var m=new TreeMap<String,byte[]>();for(int i=0;i<500;i++)m.put(x.getRequestURI().toString()+i,new byte[200]);var b=(""+m.size()).getBytes();x.sendResponseHeaders(200,b.length);x.getResponseBody().write(b);x.close();});s.start();}}''')
sv('java',__import__('glob').glob('/usr/lib/jvm/java-*/bin/java')[0],'-Xmx64m','J.java')
sv('mosquitto','mosquitto','-p','19008')
time.sleep(6)
def rq(p,path):
    c=http.client.HTTPConnection('127.0.0.1',p,timeout=20); c.request('GET',path,headers={'Accept-Encoding':'gzip'}); r=c.getresponse().read(); c.close(); return r
def raw(p,b,n=65536):
    s=socket.create_connection(('127.0.0.1',p),20); s.sendall(b); r=s.recv(n); s.close(); return r
def val():
    s=socket.create_connection(('127.0.0.1',19003),20)
    for i in range(200):
        k=random.randrange(5000); v='v'*random.randrange(2000); s.sendall(f'SET k{k} {v or 1}\r\nLPUSH l{k%50} {v[:50] or 1}\r\nLTRIM l{k%50} 0 100\r\nGET k{k}\r\n'.encode())
        b=b''
        while b.count(b'\r\n')<5: b+=s.recv(65536)
    s.close()
def mem():
    s=socket.create_connection(('127.0.0.1',19004),20)
    for i in range(200):
        k=random.randrange(50000); v='v'*random.randrange(1,3000); s.sendall(f'set k{k} 0 0 {len(v)}\r\n{v}\r\nget k{k}\r\n'.encode()); b=b''
        while not b.endswith(b'END\r\n'): b+=s.recv(65536)
    s.close()
J={'nginx':(lambda:rq(19001,'/i'),.004),'ngnode':(lambda:rq(19001,'/n%d'%random.randrange(99)),.03),'valkey':(val,.1),'memcached':(mem,.1),'python':(lambda:rq(19005,'/%d'%random.randrange(10**6)),.03),'ruby':(lambda:raw(19006,b'a%d\n'%random.randrange(999)),.03),'java':(lambda:rq(19007,'/%d'%random.randrange(999)),.02),'mosquitto':(lambda:raw(19008,bytes.fromhex('100d00044d5154540402003c000161')+bytes.fromhex('30050001746869')*50+b'\xe0\x00'),.01)}
def lp(n,f,d):
    while time.time()<stop:
        try: f(); cnt[n]=cnt.get(n,0)+1
        except Exception as e: err[n]=err.get(n,0)+1; err[n+'!']=repr(e)[:80]; time.sleep(.2)
        time.sleep(d)
for n,(f,d) in J.items():
    for _ in range(2): threading.Thread(target=lp,args=(n,f,d),daemon=True).start()
def tree(p):
    r=[p]
    try:
        for t in os.listdir(f'/proc/{p}/task'): r+=[x for c in open(f'/proc/{p}/task/{t}/children').read().split() for x in tree(int(c))]
    except OSError: pass
    return r
def st(p):
    m=th=fd=0
    for q in tree(p):
        try:
            m+=sum(int(l.split()[1]) for l in open(f'/proc/{q}/smaps_rollup') if l.startswith(('Private_Dirty','Swap:'))); th+=len(os.listdir(f'/proc/{q}/task')); fd+=len(os.listdir(f'/proc/{q}/fd'))
        except OSError: pass
    return m,th,fd
s0=time.time(); k=0
while time.time()<stop:
    print(int(time.time()-s0),*('%s:%d/%d/%d'%(n,*st(p.pid)) for n,p in P.items()),flush=True); time.sleep(min(max(T/60,5),60))
time.sleep(1); print('count',sorted(cnt.items())); print('errors',err); print('dead',[n for n,p in P.items() if p.poll() is not None])
for p in P.values(): p.terminate()
for n,p in P.items():
    try: p.wait(10)
    except Exception: print('did not end',n); p.kill()
