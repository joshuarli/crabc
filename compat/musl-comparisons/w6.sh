export HOME=/work LANG=C.UTF-8; cd /work; rm -rf t6; mkdir t6; cd t6
t(){ n=$1; shift; o=$(timeout ${T:-20} "$@" 2>&1 </dev/null | head -c 20000); r=$?; echo "[$n] $(printf '%s\n' "$o" | head -${L:-6} | cut -c1-160)"; }
t qemuimg sh -c 'qemu-img create -q -f qcow2 a.qcow2 64M && qemu-img convert -O raw a.qcow2 b.raw && qemu-img info --output=json a.qcow2 | grep -c format; qemu-img compare a.qcow2 b.raw; qemu-img bench -c 200 -t none a.qcow2 2>&1 | grep -c "Run completed"'
t qemu sh -c 'timeout 12 qemu-system-x86_64 -machine q35,accel=tcg -m 64 -display none -serial none -monitor stdio -S <<Q | tr "\r" "\n" | grep -v "(qemu)" | grep "status\|model\|RIP\|CR0"
info status
info cpus
info registers
quit
Q' 
t qemuboot sh -c 'timeout 15 qemu-system-x86_64 -accel tcg -m 64 -display none -no-reboot -chardev file,id=d,path=dbg -device isa-debugcon,iobase=0x402,chardev=d -device isa-debug-exit & sleep 6; kill $!; wait; grep -c . dbg | awk "{print (\$1>20)}"; grep -m3 -i "seabios\|cpu mhz\|No bootable" dbg | sed "s/mhz=.*//"'
T=60 L=14 t R Rscript -e 'set.seed(1); x<-rnorm(1000); print(summary(lm(x~seq_along(x)))$coef); print(det(matrix(runif(100),10))); print(eigen(crossprod(matrix(1:9,3)))$values); cat(format(as.Date("2026-12-27"),"%A %d %B"),"\n"); m<-parallel::mclapply(1:4,function(i) i^2,mc.cores=2); print(unlist(m)); print(nchar("žluť")); print(sprintf("%5.2f",pi))'
T=60 t Rpdf Rscript -e 'pdf("p.pdf"); plot(1:10); invisible(dev.off()); png("p.png"); hist(1:10); invisible(dev.off()); cat(file.exists("p.pdf"), file.size("p.png"))'
cat > a.ts <<'D'
const s = Deno.serve({port: 18080, onListen(){}}, () => new Response("hi"));
console.log(await (await fetch("http://127.0.0.1:18080/")).text()); await s.shutdown();
const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("abc")); console.log(new Uint8Array(h).slice(0,4));
await Deno.writeTextFile("x.txt","1"); console.log(await Deno.readTextFile("x.txt"), new Intl.DateTimeFormat("en-GB",{dateStyle:"full",timeZone:"UTC"}).format(0));
const w = new Worker(URL.createObjectURL(new Blob(["postMessage(6*7)"],{type:"text/javascript"})),{type:"module"}); w.onmessage=(e)=>{console.log(e.data); w.terminate();};
D
T=40 t deno deno run -A --no-lock a.ts
t dotnet dotnet --list-runtimes
t node node -e 'const {Worker}=require("worker_threads");const h=require("http").createServer((q,r)=>r.end("ok")).listen(18081,()=>require("http").get("http://127.0.0.1:18081",r=>{r.on("data",d=>console.log(""+d));r.on("end",()=>h.close())}));new Worker("require(\"worker_threads\").parentPort.postMessage(require(\"zlib\").gzipSync(\"a\".repeat(1e5)).length)",{eval:true}).on("message",console.log)'
cat > u.conf <<'U'
server:
 interface: 127.0.0.1@15353
 username: ""
 chroot: ""
 directory: "/work/t6"
 pidfile: ""
 num-threads: 3
 local-zone: "t." static
 local-data: "a.t. A 1.2.3.4"
U
t unboundck unbound-checkconf u.conf
t unbound sh -c 'unbound -d -c u.conf >/dev/null 2>&1 & sleep 1; dig +short -p 15353 @127.0.0.1 a.t; dig -p 15353 @127.0.0.1 b.t | grep -o "status: [A-Z]*"; kill $!; wait'
cat > n.conf <<'U'
options { directory "/work/t6"; listen-on port 15354 { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none; recursion no; session-keyfile none; };
controls { };
zone "z" { type primary; file "z.db"; };
U
printf '$TTL 60\n@ IN SOA a.z. b.z. 1 60 60 60 60\n IN NS a.z.\na IN A 5.6.7.8\nt IN TXT "x y"\n' > z.db
t named sh -c 'named-checkconf n.conf; named-checkzone z z.db; named -g -c n.conf >named.log 2>&1 & sleep 2; dig +short -p 15354 @127.0.0.1 a.z t.z TXT; dig +short -p 15354 @127.0.0.1 z AXFR | wc -l; kill %1 2>/dev/null; kill $!; wait'
t memcached sh -c 'memcached -u root -l 127.0.0.1 -p 11311 -t 4 & sleep 1; printf "set a 0 0 3\r\nabc\r\nget a\r\nincr a 1\r\nquit\r\n" | nc -w2 127.0.0.1 11311; kill $!; wait'
t varnish sh -c 'printf "vcl 4.1;\nbackend default { .host = \"127.0.0.1\"; .port = \"18082\"; }\n" > v.vcl; varnishd -C -f v.vcl -n /work/t6/v 2>&1 | grep -c "VGC_function"; mkdir -p www; echo page > www/index.html; python3 -m http.server -b 127.0.0.1 -d www 18082 >/dev/null 2>&1 & hp=$!; varnishd -j none -F -n /work/t6/v -a 127.0.0.1:18083 -f v.vcl -s malloc,10m > v.log 2>&1 & sleep 3; curl -s http://127.0.0.1:18083/; curl -sI http://127.0.0.1:18083/ | grep -i "^via\|^HTTP"; kill $! $hp; wait'
t mosquitto sh -c 'printf "listener 11883 127.0.0.1\nallow_anonymous true\nuser root\n" > m.conf; mosquitto -c m.conf >/dev/null 2>&1 & p=$!; sleep 1; cat > s.py <<P
import socket
s=socket.create_connection(("127.0.0.1",11883)); s.sendall(bytes.fromhex("100d00044d5154540402003c000161")); print(s.recv(4).hex())
s.sendall(bytes.fromhex("8206000100017400")); print(s.recv(5).hex()); s.sendall(bytes.fromhex("30050001746869")); print(s.recv(7).hex())
P
python3 s.py; kill $p; wait $p; echo $?'
t openvpn sh -c 'openvpn --genkey secret k && wc -l < k; openvpn --version | head -1 | cut -c1-14; openvpn --show-ciphers | wc -l; openvpn --test-crypto --secret k --cipher AES-256-CBC --allow-deprecated-insecure-static-crypto 2>&1 | tail -1 | sed "s/^....-..-.. ..:..:.. //"'
t samba sh -c 'mkdir -p sh sm; echo data > sh/f; printf "[global]\n private dir=/work/t6/sm\n lock directory=/work/t6/sm\n state directory=/work/t6/sm\n cache directory=/work/t6/sm\n pid directory=/work/t6/sm\n ncalrpc dir=/work/t6/sm/n\n map to guest=Bad User\n guest account=root\n smb ports=14450\n interfaces=lo\n bind interfaces only=yes\n load printers=no\n log file=/work/t6/sm/log\n[pub]\n path=/work/t6/sh\n guest ok=yes\n read only=no\n" > smb.conf; testparm -s smb.conf 2>/dev/null | grep -c "="; smbd -F -s smb.conf --no-process-group >/dev/null 2>&1 & p=$!; sleep 3; smbclient -s smb.conf -N -p 14450 //127.0.0.1/pub -c "get f g; put /etc/passwd pw; ls" 2>&1 | grep -v blocks | awk "{print \$1,\$2,\$3}"; cmp f g 2>&1; cat g; kill $p; wait $p 2>/dev/null; ls sh'
t exim exim -bV
t eximrun sh -c 'printf "primary_hostname = h.t\nexim_user=root\nexim_group=root\nspool_directory=/work/t6/ex\nlog_file_path=/work/t6/ex-%%slog\nbegin routers\nl:\n driver=accept\n transport=f\nbegin transports\nf:\n driver=appendfile\n file=/work/t6/mbox\n user=root\n" > ex.conf; exim -C /work/t6/ex.conf -bv a@h.t; exim -C /work/t6/ex.conf -be "\${uc:abc} \${md5:x} \${sg{abcd}{b}{X}}"'
t cups sh -c 'cupsd -t 2>&1 | head -3; lpstat -r; ls /usr/lib/cups/filter 2>/dev/null | head -3; echo "%!PS" > q.ps; cupstestppd - </dev/null 2>&1 | head -2'
t poppler sh -c 'pdftotext p.pdf - | head -3 | tr -d "\f"; pdftoppm -r 50 -png p.pdf o; md5sum o*.png'
t tshark sh -c 'python3 -c "
import struct
p=bytes.fromhex(\"ffffffffffff0000000000010800\")+bytes.fromhex(\"4500001c00010000401100007f0000017f000001\")+bytes.fromhex(\"0035003500080000\")
open(\"a.pcap\",\"wb\").write(struct.pack(\"<IHHiIII\",0xa1b2c3d4,2,4,0,0,65535,1)+struct.pack(\"<IIII\",1,0,len(p),len(p))+p)"; tshark -r a.pcap -T fields -e ip.src -e udp.port 2>/dev/null; tshark -G protocols 2>/dev/null | wc -l; tcpdump -nr a.pcap 2>/dev/null'
t podman sh -c 'podman --version; podman --storage-driver vfs --root /work/t6/pr --runroot /work/t6/prr info --format "{{.Host.OCIRuntime.Name}} {{.Store.GraphDriverName}}" 2>&1 | tail -1; crun --version | head -1; runc --version | head -1; conmon --version | head -1'
t tor sh -c 'tor --list-fingerprint --orport 9 --nickname x --datadirectory /work/t6/tor --contactinfo x 2>&1 | grep -c "^x "; tor --hash-password a 2>/dev/null | wc -c; tor --verify-config -f /dev/null --datadirectory /work/t6/tor 2>&1 | tail -1'
t syncthing sh -c 'syncthing generate --home /work/t6/st 2>&1 | grep -c "device ID\|Generating\|calculated" ; ls st'
t borg sh -c 'export BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=yes; borg init -e none b.r && borg create b.r::a sh && borg list --short b.r && borg extract --stdout b.r::a sh/f && borg check b.r; echo $?'
t meson sh -c 'mkdir -p me && cd me && printf "project(\"x\",\"c\")\nexecutable(\"x\",\"x.c\")\n" > meson.build && echo "int main(){return 0;}" > x.c && meson setup b >/dev/null 2>&1 && samurai -C b >/dev/null 2>&1; echo $?'
t mold sh -c 'echo "int main(){return 3;}" > mo.c; gcc -fuse-ld=mold mo.c -o mo; ./mo; echo $?; ccache gcc -c mo.c -o mo.o; echo $?'
t nim sh -c 'echo "import std/[strutils,sequtils,threadpool]
proc f(x:int):int = x*x
let r = spawn f(7)
echo toSeq(1..5).mapIt(\$it).join(\",\"), \" \", ^r" > ni.nim; nim c --threads:on --hints:off --warnings:off --nimcache:nc -r ni.nim'
t crystal sh -c 'printf "ch=Channel(Int32).new\n3.times{|i| spawn{ ch.send(i*i)}}\nputs (0...3).map{ch.receive}.sum\nputs \"é\".upcase, Time.unix(0).to_utc\n" > c.cr; CRYSTAL_CACHE_DIR=/work/t6/cc crystal run c.cr'
t cobol sh -c 'printf "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. H.\n       DATA DIVISION.\n       WORKING-STORAGE SECTION.\n       01 A PIC 9(4)V99 VALUE 12.5.\n       PROCEDURE DIVISION.\n           COMPUTE A = A * 3\n           DISPLAY \"R \" A.\n           STOP RUN.\n" > h.cob; cobc -x h.cob -o h && ./h'
t gp sh -c 'echo "print(factor(2^97-1)); print(zeta(3)); print(ellinit([0,-1,1,-10,-20]).disc)" | gp -q'
t lua sh -c 'lua5.4 -e "print(string.format(\"%.3f\",math.sin(1)), os.date(\"!%c\",0), #string.rep(\"a\",1e6))"; luajit -e "local ffi=require\"ffi\"; ffi.cdef\"int getpid(void); double sin(double);\"; local s=0; for i=1,1e7 do s=s+i%7 end print(s, ffi.C.getpid()>0, ffi.C.sin(1))"'
t groff sh -c 'printf ".TH A 1\n.SH NAME\na \\\\- b\n" | groff -man -Tutf8 | head -4; printf ".TH A 1\n.SH NAME\na \\\\- b\n" | mandoc -Tlint -W all | head -3'
t gawk gawk 'BEGIN{print strftime("%Y",0,1), length("žž"), toupper("ž"), substr("abc",2); "date -u -d @0 +%Y"|getline x; print x; print PROCINFO["version"]!=""; n=split("c a b",a); asort(a); print a[1]a[2]a[3]; printf "%\x27d\n", 1234567}'
t nft sh -c 'nft -c -f - <<N
table inet t { chain c { type filter hook input priority 0; tcp dport 22 accept; }; }
N
echo $?; nft describe tcp dport | head -2; iptables --version; iptables -L 2>&1 | head -2'
t crypt sh -c 'truncate -s 20M lk; echo pw | cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --pbkdf-force-iterations 1000 lk -; echo $?; cryptsetup luksDump lk | grep -c Cipher; echo pw | cryptsetup open --test-passphrase lk -; echo $?; cryptsetup benchmark -c aes-xts 2>&1 | grep -c aes'
t fs sh -c 'truncate -s 300M x.img; mkfs.xfs -q x.img; echo $?; xfs_repair -n x.img >/dev/null 2>&1; echo $?; truncate -s 200M b.img; mkfs.btrfs -q b.img; echo $?; btrfs check b.img 2>&1 | tail -1; parted -s x.img mklabel gpt mkpart a 1MiB 100MiB print 2>&1 | tail -3; smartctl --scan; echo $?'
t postfix sh -c 'postconf -d mail_version; postconf -c /etc/postfix myhostname 2>&1 | cut -c1-10; postmap -q x inline:{x=y}; echo $?'
t haproxy sh -c 'printf "defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:18084\n default_backend b\nbackend b\n http-request return status 200 content-type text/plain string hap\n" > h.cfg; haproxy -c -f h.cfg; haproxy -db -f h.cfg & sleep 1; curl -s http://127.0.0.1:18084/; echo; kill $!; wait'
t chrony sh -c 'chronyd -v | head -1; chronyd -p -f /dev/null; echo $?; chronyc -v | head -1 | cut -c1-20'
t helix sh -c 'hx --version; kak -version; git clone -q /nonexist 2>&1 | tail -1; just --version; echo "a: ; @echo hi" > j; just -f j a 2>&1|head -2; bat --version; starship --version | head -1; delta --version; eza --version | sed -n 2p; hyperfine -N -r 3 true 2>&1 | grep -c Range'
t gpg sh -c 'export GNUPGHOME=/work/t6/gp; mkdir -m700 gp; gpg --batch --passphrase "" --quick-gen-key a@b rsa2048 2>&1 | grep -c revocation; echo hi | gpg --batch -se -r a@b --trust-model always 2>/dev/null | gpg --batch -d 2>/dev/null; gpgsm --version | head -1; gpgconf --kill all'
t nss sh -c 'mkdir nd; certutil -N -d nd --empty-password; echo $?; certutil -S -d nd -n x -s CN=x -t CTu,, -x -z /etc/passwd -m 1; echo $?; certutil -L -d nd | tail -1; openssl speed -seconds 1 sha256 2>&1 | grep -c "^sha256"'
t newsboat sh -c 'newsboat -v | head -1; mutt -v | head -1; irssi --version; msmtp --version | head -1; echo "hello" | mutt -F /dev/null -e "set crypt_use_gpgme=no" -f /dev/null -e "exec quit" 2>&1 | wc -l'
t wpa sh -c 'wpa_passphrase ssid password; wpa_supplicant -v | head -1'
