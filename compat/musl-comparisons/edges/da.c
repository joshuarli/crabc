#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <string.h>
#include <stdint.h>
#include <link.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
static double T(void){struct timespec t;clock_gettime(1,&t);return t.tv_sec*1e9+t.tv_nsec;}
int main(int c,char**v){for(int i=1;i<c;i++){void*h=dlopen(v[i],RTLD_NOW);if(!h){puts(dlerror());continue;}struct link_map*l;dlinfo(h,RTLD_DI_LINKMAP,&l);uint64_t H=5381;double best=1e99;char*p=(char*)l->l_addr;for(int r=0;r<3;r++){double a=T();for(int k=0;k<3000;k++){Dl_info d={0};int z=dladdr(p+k*997l,&d);if(!r){H=H*33+z;H=H*33+((char*)d.dli_saddr-(d.dli_saddr?p:0));for(const char*s=d.dli_sname;s&&*s;s++)H=H*33+*s;}}a=(T()-a)/3000;if(a<best)best=a;}printf("%s %lx\n",strrchr(v[i],'/'),(long)H);fprintf(stderr,"%-28s %.0f ns\n",strrchr(v[i],'/'),best);}
double b=1e99;for(int r=0;r<10;r++){double a=T();for(int i=0;i<50;i++){pid_t p;char*x[]={"/bin/true",0};posix_spawn(&p,x[0],0,0,x,environ);int s;waitpid(p,&s,0);}a=(T()-a)/50;if(a<b)b=a;}fprintf(stderr,"spawn %.0f us\n",b/1000);}
