cd /rw/shim; A=/opt/musl-1.2.6/lib/libc.a; rm -rf o; mkdir o; cd o
nm -A --defined-only $A 2>/dev/null | awk '{split($1,a,":"); print a[2],$NF}' | sort -k2 > ../def.txt
awk 'NR==FNR{n[$1]=1;next} $2 in n{print $1}' ../need.txt ../def.txt | sort -u | tee ../objs.txt | tr '\n' ' '
ar x $A $(cat ../objs.txt) ; nm -u *.o | awk '/U /{print $2}' | sort -u | tr '\n' ' '; readelf -r random.o | grep -c PC32
gcc -shared -nostdlib -fPIC *.o -o ../t.so 2>&1 | grep -v "undefined" | head -5
