#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <malloc.h>
#include <time.h>
#define P(e) do{errno=0;long long r_=(long long)(e);printf("%d %.60s = %lld e%d\n",__LINE__,#e,r_,r_<0?errno:0);}while(0)
int main(void){setvbuf(stdout,0,_IONBF,0);
/* one 1 MiB block of 'a' mapped again and again: 5 GiB of text in 1 MiB of memory */
size_t B=1<<20,N=5ull<<30;int fd=memfd_create("b",0);ftruncate(fd,B);char*m=mmap(0,B,3,MAP_SHARED,fd,0);memset(m,'a',B);
char*g=mmap(0,N+B,0,MAP_PRIVATE|MAP_ANON|MAP_NORESERVE,-1,0);if(g==MAP_FAILED)return 1;
for(size_t i=0;i<N;i+=B)if(mmap(g+i,B,PROT_READ,MAP_SHARED|MAP_FIXED,fd,0)==MAP_FAILED){printf("map %zu %d\n",i,errno);return 2;}
mmap(g+N,B,3,MAP_PRIVATE|MAP_ANON|MAP_FIXED,-1,0);g[N]=0;g[N+5]='z';
if(getenv("SLOW")){P(strlen(g));P(strnlen(g,N-3));P((char*)memchr(g,'z',N+10)-g);P((char*)memrchr(g,0,N+3)-g);P(strchr(g,'q')==0);P((char*)strchrnul(g,'q')-g);P(strspn(g,"a"));P(strcspn(g,"z"));P(memcmp(g,g+B,N-B));P(strcmp(g,g+B)>0);P(strncmp(g,g+B,N-B));P(strcoll(g,g+B)>0);P(strstr(g,"aab")==0);P(memmem(g,N+10,"\0\0\0\0\0z",6)?(char*)memmem(g,N+10,"\0\0\0\0\0z",6)-g:-1);}
P(snprintf(0,0,"%s",g));P(snprintf(0,0,"%s%s","",g+N-2147483647));P(snprintf(0,0,"%.*s",INT_MAX,g));P(snprintf(0,0,"%.*sx",INT_MAX,g));char s[9];P(snprintf(s,9,"%*d",INT_MAX,1));P(snprintf(s,9,"%*d",INT_MIN,1));P(snprintf(s,9,"%2147483648d",1));P(snprintf(s,9,"%.2147483648d",1));P(snprintf(s,(size_t)INT_MAX+5,"ab"));puts(s);
int nn=0;P(sscanf(g+N-100000,"%*s%n",&nn));printf("%d\n",nn);P(atoi(g));P(strtol(g,0,11)==LONG_MAX);P(strtoull(g+N-3000000,0,16)==ULLONG_MAX);
int f=open("/tmp/bigf",O_RDWR|O_CREAT|O_TRUNC,0600);P(lseek(f,1ll<<40,0));P(write(f,"end\n",4));FILE*F=fdopen(f,"r+");P(fseeko(F,1ll<<40,SEEK_SET));P(fgetc(F));P(ftello(F));P(fseek(F,-2,SEEK_END));P(ftell(F));P(fseeko(F,-1,SEEK_SET));struct stat st;stat("/tmp/bigf",&st);printf("%lld %lld\n",(long long)st.st_size,(long long)st.st_blocks<100);P(fseeko(F,LLONG_MAX,SEEK_CUR));P(ftruncate(f,1ll<<33));P(fclose(F));
f=open("/tmp/bigf",O_RDWR|O_TRUNC);ftruncate(f,3ll<<30);F=fdopen(f,"r");size_t k;static char bf[1<<16];size_t t=0;char*L=0;size_t z=0;char*G=mmap(0,3ull<<30,3,MAP_PRIVATE|MAP_ANON|MAP_NORESERVE,-1,0);P(fseeko(F,(3ll<<30)-10,0));P(getdelim(&L,&z,'x',F));P(fgetc(F));
struct iovec v[1025];for(int i=0;i<1025;i++)v[i].iov_base=bf,v[i].iov_len=1;P(writev(f,v,1025));P(writev(f,v,1024));v[0].iov_len=SSIZE_MAX;v[1].iov_len=5;P(writev(f,v,2));P(read(f,(void*)1,SIZE_MAX));fclose(F);unlink("/tmp/bigf");
P(malloc(SIZE_MAX)==0);printf("%d\n",errno);P(malloc(PTRDIFF_MAX)==0);P(calloc(SIZE_MAX/2,3)==0);P(calloc(1ull<<33,1ull<<33)==0);P(reallocarray(0,SIZE_MAX,2)==0);P(aligned_alloc(1ull<<40,1ull<<40)==0||1);void*p=0;P(posix_memalign(&p,3,5));P(posix_memalign(&p,16,SIZE_MAX-5));P(memalign(3,5)==0);P(malloc_usable_size(0));P(realloc(malloc(5),PTRDIFF_MAX)==0);
wchar_t*w=(wchar_t*)(((uintptr_t)g+15)&~15ull);P(wcsnlen(w,(N-B)/4));P(wmemchr(w,L'z',(N-B)/4)==0);
P(mbstowcs(0,g,0));P(wcswidth(w,1000));struct tm tm={0};tm.tm_year=INT_MAX;P(mktime(&tm));P(timegm(&tm));time_t tt=67768036191676799ll;P(gmtime_r(&tt,&tm)!=0);tt++;P(gmtime_r(&tt,&tm)!=0);char e[400];P(strftime(e,400,"%Y-%s",&tm));P(strftime(e,400,"%1000000000d",&tm));
}
