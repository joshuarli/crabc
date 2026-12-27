export HOME=/work LANG=C.UTF-8; cd /work; rm -rf t7; mkdir t7; cd t7
t(){ n=$1; shift; o=$(timeout ${T:-20} "$@" 2>&1 </dev/null | head -c 20000); echo "[$n] $(printf '%s\n' "$o" | head -${L:-6} | cut -c1-160)"; }
case $1 in
a)
mkdir www; echo hello > www/index.html; M=$(ls -d /usr/lib/apache2 /usr/libexec/apache2 2>/dev/null | head -1)
for mpm in event worker prefork; do printf '%s\n' "ServerRoot /work/t7" "Listen 127.0.0.1:18180" "ServerName x" "PidFile /work/t7/$mpm.pid" "ErrorLog /work/t7/$mpm.log" "LoadModule mpm_${mpm}_module $M/mod_mpm_$mpm.so" "LoadModule authz_core_module $M/mod_authz_core.so" "LoadModule unixd_module $M/mod_unixd.so" "LoadModule dir_module $M/mod_dir.so" "LoadModule status_module $M/mod_status.so" "LoadModule deflate_module $M/mod_deflate.so" "LoadModule filter_module $M/mod_filter.so" "User nobody" "Group nobody" "DocumentRoot /work/t7/www" "DirectoryIndex index.html" "Mutex pthread" > $mpm.conf
t apache-$mpm sh -c "chmod 755 /work /work/t7; httpd -f /work/t7/$mpm.conf; sleep 1; curl -s http://127.0.0.1:18180/; ab -q -n 3000 -c 20 http://127.0.0.1:18180/index.html | grep -E 'Complete|Failed'; httpd -f /work/t7/$mpm.conf -k graceful; sleep 1; curl -s http://127.0.0.1:18180/; httpd -f /work/t7/$mpm.conf -k stop; sleep 1; grep -ciE 'error|crit|segm|exit signal' $mpm.log"; done
t htpasswd sh -c 'htpasswd -nbB u secret | cut -c1-8; htpasswd -cbB p u secret; htpasswd -vb p u secret; htpasswd -vb p u no; htpasswd -nbm u x | cut -c1-8'
t elixir elixir -e 'IO.inspect(1..1000 |> Task.async_stream(&(&1*&1)) |> Enum.reduce(0, fn {:ok,x},a -> a+x end)); IO.puts(String.upcase("žluť")); IO.inspect(DateTime.from_unix!(0))'
echo 'section .text
global _start
_start: mov eax,60
 mov edi,7
 syscall' > a.asm; t nasm sh -c 'nasm -felf64 a.asm -o a.o && ld a.o -o a1; ./a1; echo $?; yasm -felf64 a.asm -o b.o && ld b.o -o b1; ./b1; echo $?'
t gs sh -c 'printf "%%!PS\n/Helvetica findfont 20 scalefont setfont 50 50 moveto (Hello) show showpage\n" > a.ps; gs -q -dBATCH -dNOPAUSE -sDEVICE=pdfwrite -sOutputFile=a.pdf a.ps; gs -q -dBATCH -dNOPAUSE -sDEVICE=png16m -r50 -sOutputFile=a.png a.pdf; pdftotext a.pdf -; md5sum < a.png; pdfinfo a.pdf | grep Pages; qpdf --check a.pdf | tail -1; mutool info a.pdf | grep Pages; pdftoppm -r 40 a.pdf | md5sum'
t iverilog sh -c 'printf "module t; integer i,s; initial begin s=0; for(i=0;i<1000;i=i+1) s=s+i; \$display(\"%%0d\",s); \$finish; end endmodule\n" > a.v; iverilog -o a.vvp a.v && vvp a.vvp | head -1'
t ngspice sh -c 'printf "rc\nv1 1 0 dc 5\nr1 1 2 1k\nr2 2 0 1k\n.op\n.print dc v(2)\n.end\n" > a.cir; ngspice -b a.cir 2>&1 | grep -E "^2 |v\(2\)|V\(2\)" | head -3'
t gdal sh -c 'gdal_create -of GTiff -outsize 50 50 -bands 1 -burn 7 -a_srs EPSG:4326 -a_ullr 0 1 1 0 a.tif; gdalinfo -checksum a.tif | grep -E "Size|Checksum|ID\[\"EPSG\",4326"; echo "14.4 50.1" | gdaltransform -s_srs EPSG:4326 -t_srs EPSG:3857; echo 50.1 14.4 | cs2cs EPSG:4326 EPSG:32633'
t doxygen sh -c 'echo "/** doc */ int f(int a);" > a.h; doxygen -g d.cfg >/dev/null; echo "GENERATE_LATEX=NO" >> d.cfg; echo QUIET=YES >> d.cfg; doxygen d.cfg 2>&1 | tail -2; ls html | wc -l'
t typst sh -c 'echo "= Hi
\$ x^2 \$" > a.typ; typst compile a.typ b.pdf && pdftotext b.pdf - | head -2'
;;
b)
t mpv mpv --no-config --ao=null --vo=null --frames=20 av://lavfi:testsrc=d=2 
t w3m w3m -dump www/index.html
t w3m2 sh -c 'echo "<table border=1><tr><td>ž<td>b</table><ul><li>x</ul>" > a.html; w3m -dump -T text/html a.html; lynx -dump a.html | head -4'
T=40 t lldb sh -c 'printf "int g=5;int f(int x){return x*g;}\nint main(){return f(4);}\n" > d.c; gcc -g d.c -o d; lldb -b -o "b f" -o run -o "bt" -o "p x" -o "p g" -o c ./d 2>&1 | grep -E "frame #|= [0-9]|exited" | sed "s/0x[0-9a-f]*//g"'
T=60 t racket racket -e '(displayln (for/sum ([i 100000]) i)) (displayln (string-upcase "žluť")) (define c (make-channel)) (thread (lambda () (channel-put c 42))) (displayln (channel-get c)) (displayln (place-enabled?))'
T=60 t chicken sh -c 'echo "(import (chicken base)) (print (foldl + 0 (list 1 2 3)))" > a.scm; csc a.scm -o ch && ./ch; csi -s a.scm'
T=30 t asterisk sh -c 'mkdir -p ast; cp -r /etc/asterisk ast/etc; asterisk -V; sed -i "s,^astrundir.*,astrundir => /work/t7/ast,;s,^astlogdir.*,astlogdir => /work/t7/ast,;s,^astdbdir.*,astdbdir => /work/t7/ast," ast/etc/asterisk.conf; asterisk -C /work/t7/ast/etc/asterisk.conf -f > ast/out 2>&1 & p=$!; sleep 9; asterisk -C /work/t7/ast/etc/asterisk.conf -rx "core show version" | cut -c1-15;  asterisk -C /work/t7/ast/etc/asterisk.conf -rx "module show" | tail -1;  asterisk -C /work/t7/ast/etc/asterisk.conf -rx "core stop now"; sleep 1; kill $p 2>&1 | cut -c1-20'
t kamailio sh -c 'printf "children=2\nlisten=udp:127.0.0.1:15060\nloadmodule \"sl.so\"\nrequest_route { sl_send_reply(\"200\",\"OK\"); }\n" > k.cfg; kamailio -c -f k.cfg 2>&1 | tail -1; kamailio -DD -E -f k.cfg >k.log 2>&1 & p=$!; sleep 3; python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.bind((\"127.0.0.1\",15061));s.sendto(b\"OPTIONS sip:a@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:15061;branch=z9hG4bK1\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:a@b>\r\nCall-ID: 1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n\",(\"127.0.0.1\",15060));print(s.recv(999).split(b\"\r\n\")[0])"; kill $p; wait $p; echo $?'
t turn sh -c 'turnserver -n -L 127.0.0.1 -p 13478 --no-tls --no-dtls -a -u u:p -r x --log-file stdout > tu.log 2>&1 & p=$!; sleep 2; turnutils_uclient -u u -w p -p 13478 -e 127.0.0.1 -y -n 5 127.0.0.1 2>&1 | grep -E "tot_send_msgs|Total lost|Cannot|ERROR" | tail -2; turnutils_stunclient -p 13478 127.0.0.1 | sed "s/:[0-9]*$//" | tail -1; kill $p'
t openscad sh -c 'echo "difference(){cube(10,center=true);sphere(6,\$fn=20);}" > a.scad; openscad -o a.stl a.scad 2>&1 | grep -E "Facets|Vertices|Simple"; grep -c facet a.stl'
;;
c)
T=100 t soffice sh -c 'printf "a,b\n1,=A2*3\n5,=SUM(A2:A3)\n" > c.csv; soffice --headless -env:UserInstallation=file:///work/t7/lo --convert-to xlsx c.csv >/dev/null 2>&1; soffice --headless -env:UserInstallation=file:///work/t7/lo --convert-to pdf c.xlsx 2>&1 | tail -1 | cut -c1-60; pdftotext -layout c.pdf - | head -4; printf "Hello žluť" > l.txt; soffice --headless -env:UserInstallation=file:///work/t7/lo --convert-to docx:"MS Word 2007 XML" l.txt >/dev/null 2>&1; soffice --headless -env:UserInstallation=file:///work/t7/lo --convert-to pdf l.docx >/dev/null 2>&1; pdftotext l.pdf -'
;;
d)
t weston sh -c 'mkdir -p -m700 xr; export XDG_RUNTIME_DIR=/work/t7/xr; timeout 5 weston --backend=headless --renderer=pixman --socket=wl-9 --idle-time=0 --shell=kiosk > we.log 2>&1 & sleep 2; WAYLAND_DISPLAY=wl-9 weston-info 2>/dev/null | grep -c interface; ls xr | head -2; wait; grep -ciE "fatal|segf" we.log'
t sway sh -c 'mkdir -p -m700 xr; export XDG_RUNTIME_DIR=/work/t7/xr WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1; echo "output HEADLESS-1 mode 800x600" > sw.cfg; timeout 8 sway -c sw.cfg > sw.log 2>&1 & sleep 3; S=$(ls xr/sway-ipc* | head -1); swaymsg -s $S -t get_version | cut -c1-20; swaymsg -s $S -t get_outputs | grep -E "x600|HEAD"; WAYLAND_DISPLAY=$(ls xr | grep -E "^wayland-[0-9]$" | head -1) timeout 4 foot sh -c "echo inside > foot.out; tput cols" ; cat foot.out; swaymsg -s $S exit; wait'
t nethack sh -c 'nethack --version 2>&1 | head -1 | cut -c1-30'
t frotz sh -c 'frotz -v 2>&1 | head -2'
t janet janet -e '(print (sum (range 1000))) (def c (ev/chan)) (ev/spawn (ev/give c 5)) (print (ev/take c)) (print (string/format "%q" {:a 1}))'
t fennel sh -c 'fennel5.4 -e "(print (string.format \"%.2f\" (/ 1 3)))"'
t pil sh -c 'pil -e "" 2>/dev/null; echo "(println (apply + (range 1 100))) (bye)" > a.l; picolisp a.l; pil a.l'
t chibi chibi-scheme -p '(expt 3 50)' 
t media sh -c 'sox -n -r 44100 a.wav synth 1 sine 440; sox a.wav -n stat 2>&1 | grep -E "RMS     amp|Rough"; flac -s -f a.wav; flac -t -s a.flac; echo $?; lame --quiet a.wav a.mp3; opusenc --quiet a.wav a.opus; oggenc -Q a.wav; mediainfo a.mp3 | grep -E "Format  |Duration" | head -3; mediainfo a.opus | grep -m1 "Format  "; espeak-ng -q -x hello; fluidsynth --version | head -1'
t mkv sh -c 'ffmpeg -v error -y -f lavfi -i testsrc=d=1 -c:v mpeg4 v.avi; mkvmerge -q -o v.mkv v.avi; mkvinfo v.mkv | grep -c Track; mkvextract -q v.mkv tracks 0:o.m4v; ls o.m4v'
t images sh -c 'magick -size 200x200 plasma:red-blue -seed 1 p.png; optipng -quiet p.png; pngquant 16 p.png --output q.png -f; magick p.png p.jpg; jpegoptim -q p.jpg; cwebp -quiet p.png -o p.webp; dwebp -quiet p.webp -o r.png; avifenc -s 9 p.png p.avif >/dev/null; avifdec p.avif s.png | grep -c Wrote; cjxl p.png p.jxl 2>&1 | grep -c Compressed; djxl p.jxl u.png 2>&1 | grep -c Decoded; exiftool -ImageSize p.png p.webp p.avif p.jxl | grep Size'
t ocr sh -c 'magick -size 300x60 xc:white -font $(ls /usr/share/fonts/*/*.ttf /usr/share/fonts/*/*/*.ttf 2>/dev/null | head -1) -pointsize 40 -annotate +10+45 Hello o.png; tesseract o.png - 2>&1 | head -2'
;;
e)
t cobol sh -c 'printf "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. A.\n       PROCEDURE DIVISION.\n           DISPLAY FUNCTION SQRT(16).\n           STOP RUN.\n" > a.cob; cobc -x a.cob -o cob && ./cob'
t fortran sh -c 'printf "program a\nreal(16)::x\ncomplex::z\nx=2\nz=(1,2)\nprint *,sqrt(x),abs(z)\nwrite(*,\"(F10.4,ES12.3)\") 1/3.0,1e10/3\nopen(9,file=\"f.dat\",form=\"unformatted\")\nwrite(9) x\nrewind 9\nread(9) x\nprint *,x\nend\n" > a.f90; gfortran a.f90 -o fo && ./fo'
t yacc sh -c 'printf "%%%%\n[0-9]+ {printf(\"N\");}\n.|\\\\n ECHO;\n%%%%\nint yywrap(){return 1;}int main(){yylex();}\n" > a.l1; flex -o a.yy.c a.l1 && gcc a.yy.c -o fl && echo a12b3 | ./fl; printf "%%token N\n%%%%\ns: N;\n%%%%\n" > a.y; bison -o a.tab.c a.y && wc -l < a.tab.c; echo "define(x,y\$1)x(3)" | m4; printf "%%%%\nfoo\nbar\n%%%%\n" | gperf | grep -c foo; echo "/*!re2c re2c:yyfill:enable=0; [a-z] {return 1;} * {return 0;} */" | re2c - | wc -l'
T=60 t autoconf sh -c 'mkdir ac; cd ac; printf "AC_INIT([a],[1])\nAM_INIT_AUTOMAKE([foreign])\nAC_PROG_CC\nLT_INIT\nAC_CHECK_FUNCS([strlcpy reallocarray getrandom])\nAC_CONFIG_FILES([Makefile])\nAC_OUTPUT\n" > configure.ac; printf "lib_LTLIBRARIES=liba.la\nliba_la_SOURCES=a.c\nbin_PROGRAMS=b\nb_SOURCES=b.c\nb_LDADD=liba.la\n" > Makefile.am; echo "int f(){return 3;}" > a.c; echo "int f();int main(){return f();}" > b.c; autoreconf -fi >/dev/null 2>&1; ./configure 2>&1 | grep -E "strlcpy|reallocarray|getrandom|shared lib" ; make -s -j4 2>&1 | grep -v ar: | tail -2; ./b; echo $?'
t gen sh -c 'printf "syntax=\"proto3\"; message A{int32 x=1;}" > a.proto; protoc --cpp_out=. --python_out=. a.proto && ls a.pb.h a_pb2.py; echo "x: 5" | protoc --encode=A a.proto | xxd; printf "struct A{1:i32 x}" > a.thrift; thrift --gen py a.thrift; ls gen-py; echo "@0xdbb9ad1f14bf0b36; struct A{x@0:Int32;}" > a.capnp; echo "(x=7)" | capnp encode a.capnp A | capnp decode a.capnp A; printf "table A{x:int;} root_type A;" > a.fbs; flatc --cpp a.fbs; ls a_generated.h'
t lint sh -c 'echo "int main(){int*a=new int[2];a[5]=1;}" > l.cpp; cppcheck -q l.cpp 2>&1 | grep -c error; echo "echo \$x" > l.sh; shellcheck -s sh l.sh | grep -o SC[0-9]* | sort -u; astyle < l.cpp | head -2; indent d.c -o - 2>/dev/null | head -2; tokei . 2>/dev/null | head -4 | tail -1 | cut -c1-20'
t rusttools sh -c 'bat -pp --color=never l.sh; eza -1 | wc -l | awk "{print \$1>5}"; echo a > x1; echo b > x2; difft --color=never x1 x2 | head -3; delta --version | cut -c1-6; hyperfine -N -r 3 true 2>&1 | grep -c Range; printf "a:\n\t@echo just\n" > justfile; just; nu -c "ls | where name == x1 | get name.0; [1 2 3] | math sum"; starship prompt 2>/dev/null | head -c 20 | wc -c; zoxide add /tmp; zoxide query tmp; hx --version | cut -c1-6'
t editors sh -c 'printf "ihello\e:wq\n" > keys; kak -n -ui dummy -e "edit k1; exec ihello<esc>; write; quit" ; cat k1; micro -version | head -1; echo abc > j1; printf "%%s/b/X/\nx\n" | ex -s j1 2>/dev/null; cat j1'
t math sh -c 'echo "forall(n=1,5,print(factor(2^n+1)))" | gp -q 2>/dev/null; printf "(declare-const x Int)(assert (= (* x x) 49))(assert (> x 0))(check-sat)(get-model)" | z3 -in | tr "\n" " "; echo "scale=30; 4*a(1)" | bc -l; units -t "5 mile" km; printf "max: 3x+2y;\n" >/dev/null; printf "Maximize\n obj: 3x+2y\nSubject To\n c1: x+y<=4\n c2: x+3y<=6\nBounds\n x<=3\nEnd\n" > a.lp; glpsol --lp a.lp | grep -E "OPTIMAL|obj ="; printf "2026/1/1 a\n x  \$5\n y\n" > le; ledger -f le bal'
t torrent sh -c 'transmission-create -o t.torrent x1 >/dev/null; transmission-show t.torrent | grep -E "Hash v1|Total Size"; rtorrent -h | head -1 | cut -c1-20'
;;
esac
