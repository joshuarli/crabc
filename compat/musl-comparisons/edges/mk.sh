mkdir -p /work/tlib; cd /work/tlib
for i in $(seq 0 59); do cat > l$i.c <<X
#include <stdlib.h>
#include <dlfcn.h>
__thread int t$i=$i; __thread char z$i[$((i*50+1))]; static void*p; int cnt$i;
$( [ $i -gt 0 ] && echo "extern int f$(((i-1)/2))(void);" )
int f$i(void){ return t$i+z$i[0] $( [ $i -gt 0 ] && echo "*0+f$(((i-1)/2))()*0+$i" );}
__attribute__((constructor)) static void c(void){p=malloc(100+$i);cnt$i++;$( [ $((i%7)) = 3 ] && echo "dlclose(dlopen(\"/work/tlib/l$((i/3)).so\",RTLD_NOW));" )}
__attribute__((destructor)) static void d(void){free(p);p=0;}
X
done
for i in $(seq 0 59); do D=; [ $i -gt 0 ] && D="-L. -l:l$(((i-1)/2)).so"; gcc -shared -fPIC -O1 l$i.c -o l$i.so $D -Wl,-rpath,/work/tlib -Wl,-soname,l$i.so || echo fail $i; done
