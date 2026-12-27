#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
#include <time.h>
#include <sys/wait.h>
extern char**environ;static volatile int stop;static _Atomic long n[4],bad;
static int act(void){struct sigaction a={.sa_handler=SIG_IGN};return sigaction(SIGABRT,&a,0);}
static void*sp(void*x){while(!stop){pid_t p;char*a[]={"/bin/true",0};int s=1;if(posix_spawn(&p,a[0],0,0,a,environ)||waitpid(p,&s,0)!=p||s)bad++;n[0]++;}return 0;}
static void*fk(void*x){while(!stop){pid_t p=fork();int s=1;if(!p){alarm(10);if(act())_exit(1);pid_t g;char*a[]={"/bin/true",0};if(posix_spawn(&g,a[0],0,0,a,environ))_exit(2);waitpid(g,&s,0);_exit(s!=0);}waitpid(p,&s,0);if(s)bad++;n[1]++;}return 0;}
static void*ab(void*x){while(!stop){if(act())bad++;n[2]++;}return 0;}
static void*ba(void*x){while(!stop){pid_t p=fork();int s=0;if(!p){signal(SIGABRT,SIG_DFL);abort();}waitpid(p,&s,0);if(!WIFSIGNALED(s)||WTERMSIG(s)!=SIGABRT)bad++;n[3]++;}return 0;}
int main(int c,char**v){pthread_t t[10];void*(*f[])(void*)={sp,fk,ab,ba,sp,fk,ab,ba};for(int i=0;i<8;i++)pthread_create(t+i,0,f[i],0);sleep(atoi(v[1]));stop=1;alarm(20);for(int i=0;i<8;i++)pthread_join(t[i],0);printf("spawns %ld forks %ld actions %ld aborts %ld bad %ld\n",n[0],n[1],n[2],n[3],bad);}
