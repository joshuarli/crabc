cd /tmp/msg; for l in musl crabc; do mkdir -p $l/lib $l/l $l/usr/lib; done
cp /opt/musl-1.2.6/lib/libc.so musl/lib/ld-musl-x86_64.so.1; ln -s ld-musl-x86_64.so.1 musl/lib/libc.so
cp -a /tmp/dynf/. crabc/
printf 'int f(void){return 1;}int v=3;' > f.c; printf 'int g(void);int h(void);int f(void){return g()+h();}int v=2;' > fg.c; printf 'int f(void);extern int v;int main(){return f()+v;}' > m.c; printf 'extern _Thread_local int t;int f(void);int main(){return t+f();}' > mt.c; printf 'int f(void);int k(void);int main(){return f()+k();}' >m2.c; printf 'int k(void){return 0;}' > k.c
mkdir s; gcc -shared -fPIC -nostdlib f.c -o s/libf.so; gcc -shared -fPIC -nostdlib k.c -o s/libk.so; gcc -shared -fPIC -nostdlib fg.c -Ls -lk -Wl,--no-as-needed -o s/libfg.so
L=/opt/musl-1.2.6/lib; b(){ gcc -fPIE -c $1.c -o $1.o; gcc -nostdlib -pie -Wl,-dynamic-linker,/lib/ld-musl-x86_64.so.1 -Wl,-rpath,/l -Wl,--no-as-needed -Wl,--unresolved-symbols=ignore-all $L/Scrt1.o $L/crti.o $1.o -Ls ${@:3} -L$L -lc $L/crtn.o -o $2; cp $2 musl/; cp $2 crabc/; }
b m ok -lf; b m sym -lfg; b mt tls -lf; b m2 two -lf -lk; for l in musl crabc; do cp s/* $l/l/; done
n=0; t(){ echo "## $1"; shift; for r in musl crabc; do chroot $r "$@" > $r.out 2>$r.err; echo "rc $?" >> $r.err; done; sed -i 's/ (0x[0-9a-f]*)//; s#/usr/lib/libc.so#/lib/ld-musl-x86_64.so.1#' musl.out crabc.out; if cmp -s musl.err crabc.err; then echo "same:"; cat crabc.err; else diff musl.err crabc.err; fi; cmp -s musl.out crabc.out || diff musl.out crabc.out; }
t works /ok; t "missing functions" /sym; t "missing tls" /tls; t "list with missing function" /lib/ld-musl-x86_64.so.1 --list /sym
for r in musl crabc; do rm $r/l/libf.so; done; t "missing library" /ok; t "list" /lib/ld-musl-x86_64.so.1 --list /ok; t "two, one there" /two
for r in musl crabc; do rm $r/l/libk.so; done; t "two" /two; t "library needs a missing one" /sym
for r in musl crabc; do echo junk > $r/l/libf.so; done; t "not a library" /ok
for r in musl crabc; do rm $r/l/libf.so; mkdir $r/l/libf.so; done; t "a folder" /ok
for r in musl crabc; do rmdir $r/l/libf.so; ln -s libf.so $r/l/libf.so; done; t "a loop" /ok; t "through the loader" /lib/ld-musl-x86_64.so.1 ./ok; t "preload" /usr/bin/env true
