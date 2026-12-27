#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e3+t.tv_nsec/1e6;}
int main(int c,char**v){ size_t mx=atol(v[1])<<20, st=atol(v[2])<<10; double t=now(); char*p=0; for(size_t n=st;n<=mx;n+=st){p=realloc(p,n); memset(p+n-st,1,st);} printf("grow to %s MB by %s KB: %.1f ms\n",v[1],v[2],now()-t); t=now(); size_t n=mx; while(n>st*2){n-=st;p=realloc(p,n);} printf("  shrink %.1f ms\n",now()-t); return p[0]-1; }
