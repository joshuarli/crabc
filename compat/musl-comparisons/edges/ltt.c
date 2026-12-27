#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <sys/wait.h>
static volatile int stop;static long n[64];
static void*w(void*a){long i=(long)a;while(!stop){time_t t=1700000000+n[i]*3600;struct tm m;if(!localtime_r(&t,&m)||mktime(&m)!=t){puts("BAD");exit(1);}n[i]++;}return 0;}
int main(void){setenv("TZ","EST5EDT,M3.2.0,M11.1.0",1);for(int k=1;k<=64;k*=4){pthread_t t[64];stop=0;memset(n,0,sizeof n);for(long i=0;i<k;i++)pthread_create(t+i,0,w,(void*)i);int f=0;for(int r=0;r<100;r++){usleep(10000);if(k>1){pid_t p=fork();if(!p){alarm(5);time_t q=0;struct tm m;localtime_r(&q,&m);_exit(m.tm_hour!=19);}int s;waitpid(p,&s,0);f+=s!=0;}}stop=1;long s=0;for(int i=0;i<k;i++)pthread_join(t[i],0),s+=n[i];printf("%d threads: %ld k/s, bad children %d\n",k,s/1000,f);}}
