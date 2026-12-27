#include <stdio.h>
#include <wchar.h>
#include <string.h>
#include <locale.h>
int main(){setlocale(LC_ALL,"C.UTF-8");for(int k=0;k<6;k++){char b[]="nan é";FILE*f;if(k%2)f=fmemopen(b,strlen(b),"r");else{f=tmpfile();fwrite(b,1,strlen(b),f);rewind(f);}static char q[3];if(k/2==1)setvbuf(f,q,_IOFBF,3);wchar_t w[9]={1,1,1,1,1,1,1,1};int r;if(k/2==2){wint_t c=fgetwc(f);wint_t u=ungetwc(c,f);r=c==u;w[0]=fgetwc(f);w[1]=fgetwc(f);}else r=fwscanf(f,L"%ls",w);printf("%d r=%d %x %x %x %x\n",k,r,w[0],w[1],w[2],w[3]);fclose(f);}}
