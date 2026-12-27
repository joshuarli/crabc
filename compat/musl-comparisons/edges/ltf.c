#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <sys/wait.h>
static volatile int stop;static long n[64];
static int conv(time_t t){struct tm m;char b[64];return !localtime_r(&t,&m)||mktime(&m)!=t||!strftime(b,64,"%c %Z",&m);}
static void*w(void*a){long i=(long)a;while(!stop){if(conv(1700000000+n[i]*3600)){puts("BAD");exit(1);}n[i]++;}return 0;}
static void*cw(void*a){for(int i=0;i<20;i++)if(conv(1700000000+i*3600))return(void*)1;return 0;}
int main(int c,char**v){setenv("TZ","EST5EDT,M3.2.0,M11.1.0",1);int k=atoi(v[1]);double sec=atof(v[2]);pthread_t t[64];for(long i=0;i<k;i++)pthread_create(t+i,0,w,(void*)i);
time_t e=time(0)+sec;long f=0,bad=0;while(time(0)<e){pid_t p=fork();if(!p){alarm(10);if(conv(0))_exit(1);pthread_t q[2];void*r[2];for(int i=0;i<2;i++)if(pthread_create(q+i,0,cw,0))_exit(2);cw(0);for(int i=0;i<2;i++)pthread_join(q[i],r+i);if(r[0]||r[1])_exit(3);pid_t g=fork();if(!g)_exit(conv(5));int s;waitpid(g,&s,0);_exit(s?4:0);}int s;waitpid(p,&s,0);if(s){bad++;printf("status %x\n",s);}f++;if(conv(f*1000))bad++;}
stop=1;long s=0;for(int i=0;i<k;i++)pthread_join(t[i],0),s+=n[i];printf("%d threads: %ld forks, %ld bad, %ld thousand conversions\n",k,f,bad,s/1000);return bad!=0;}
