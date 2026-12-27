#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <dlfcn.h>
#include <dirent.h>
#include <time.h>
#include <link.h>
#include <unistd.h>
#include <sys/wait.h>
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e6+t.tv_nsec/1e3;}
static void*n(void*a){return a;}static int ph(struct dl_phdr_info*i,size_t z,void*d){int*c=d;c[0]++;for(int k=0;k<i->dlpi_phnum;k++)if(i->dlpi_phdr[k].p_type==7){c[1]++;c[2]+=i->dlpi_phdr[k].p_memsz;}return 0;}
int main(int c,char**v){int L=0;DIR*d=opendir("/usr/lib");struct dirent*e;for(int s=0;s<5;s++){int w=(int[]){0,25,50,100,200}[s];while(L<w&&(e=readdir(d)))if(strstr(e->d_name,".so.")&&!strstr(e->d_name,"san")&&!strstr(e->d_name,"alloc")&&!strstr(e->d_name,"wrap")){char p[400];sprintf(p,"/usr/lib/%s",e->d_name);if(dlopen(p,RTLD_NOW))L++;}
 int q[3]={0};dl_iterate_phdr(ph,q);double b=1e9,f=1e9;for(int r=0;r<20;r++){double t=now();for(int i=0;i<50;i++){pthread_t x;pthread_create(&x,0,n,0);pthread_join(x,0);}t=(now()-t)/50;if(t<b)b=t;}
 for(int r=0;r<10;r++){double t=now();for(int i=0;i<5;i++){pid_t p=fork();if(!p)_exit(0);waitpid(p,0,0);}t=(now()-t)/5;if(t<f)f=t;}
 printf("objects %3d tls %2d bytes %6d thread %.1f us fork %.0f us\n",q[0],q[1],q[2],b,f);}}
