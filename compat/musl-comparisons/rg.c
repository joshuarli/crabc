// rg MB STEP_KB THREADS LOOPS: each thread grows one block in steps, touching it, then shrinks to a tenth and grows again
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
static size_t mx,st; static int loops; static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e3+t.tv_nsec/1e6;}
static long kb(const char*k){char b[8192];FILE*f=fopen(k[0]=='P'?"/proc/self/smaps_rollup":"/proc/self/status","r");long v=0;while(fgets(b,sizeof b,f))if(!strncmp(b,k,strlen(k)))v=atol(b+strlen(k)+1);fclose(f);return v;}
static pthread_barrier_t b1,b2;
static void*w(void*a){char*p=0;size_t n=0;for(int l=0;l<loops;l++){ for(;n+st<=mx;){n+=st;p=realloc(p,n);if(!p)abort();memset(p+n-st,1,st);} pthread_barrier_wait(&b1);pthread_barrier_wait(&b2); if(l+1<loops){n=mx/10;p=realloc(p,n);} } for(size_t i=0;i<n;i+=4096)if(p[i]!=1)abort(); free(p);return 0;}
int main(int c,char**v){mx=atol(v[1])<<20;st=atol(v[2])<<10;int T=atoi(v[3]);loops=atoi(v[4]);pthread_t t[256];pthread_barrier_init(&b1,0,T+1);pthread_barrier_init(&b2,0,T+1);double s=now(),g=0;for(int i=0;i<T;i++)pthread_create(t+i,0,w,0);
 printf("%4s MB x%-3d step %4s KB:",v[1],T,v[2]);for(int l=0;l<loops;l++){pthread_barrier_wait(&b1);if(!l)g=now()-s; if(!l||l==loops-1)printf(" %s %ld MB",l?"last":"first",kb("VmRSS:")>>10);pthread_barrier_wait(&b2);} for(int i=0;i<T;i++)pthread_join(t[i],0); printf(" peak %ld MB, first growth %.0f ms, all %.0f ms\n",kb("VmHWM:")>>10,g,now()-s);}
