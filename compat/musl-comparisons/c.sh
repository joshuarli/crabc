cd /rw/shim/o; A=/opt/musl-1.2.6/lib/libc.a; ar x $A $(cat ../objs.txt); ls | wc -l
(echo "{ global:"; sed 's/$/;/' ../need.txt; echo "setstate; initstate; encrypt; setkey; __ns_get16; local: *; };") > ../v.map
gcc -shared -nostdlib -fPIC *.lo $A -Wl,--version-script=../v.map -Wl,-soname,libshim.so -o ../libshim.so 2>&1 | head; nm -D ../libshim.so | awk '{print $2,$3,$4}' | tr '\n' ' '
