#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <grp.h>
#include <signal.h>
#include <dirent.h>
#include <sys/wait.h>
#include <sys/fsuid.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <time.h>
#include <stdatomic.h>
/* ids of every thread as the kernel sees them, while threads come and go */
static atomic_int stop; static pthread_mutex_t mu=PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t cv=PTHREAD_COND_INITIALIZER;
static void*waiter(void*a){pthread_mutex_lock(&mu);while(!stop)pthread_cond_wait(&cv,&mu);pthread_mutex_unlock(&mu);return 0;}
static void*spin(void*a){unsigned long n=0;while(!stop)n++;return (void*)n;}
static void*blockd(void*a){sigset_t s;sigfillset(&s);pthread_sigmask(SIG_BLOCK,&s,0);while(!stop)usleep(500);return 0;}
static void*nop(void*a){return a;}
static void*churn(void*a){while(!stop){pthread_t t;if(!pthread_create(&t,0,nop,0))pthread_join(t,0);}return 0;}
static void*rd(void*a){int*f=a;char c;while(!stop){if(read(f[0],&c,1)<0&&errno==EINTR)puts("EINTR seen");}return 0;}
static void*mal(void*a){while(!stop){void*p=malloc(1000+(rand()&4095));free(p);}return 0;}
static int same(const char*key,char*first){DIR*d=opendir("/proc/self/task");struct dirent*e;int n=0,bad=0;first[0]=0;while((e=readdir(d))){if(e->d_name[0]=='.')continue;char p[64],l[256];snprintf(p,64,"/proc/self/task/%s/status",e->d_name);FILE*f=fopen(p,"r");if(!f)continue;while(fgets(l,256,f))if(!strncmp(l,key,strlen(key))){if(!first[0])strcpy(first,l);else if(strcmp(first,l))bad++;n++;}fclose(f);}closedir(d);return bad?-bad:1;}
static void show(const char*w,int r){char a[256],b[256],c[256];int e=errno;int x=same("Uid:",a),y=same("Gid:",b),z=same("Groups:",c);printf("%s=%d/%d same %d %d %d %.*s %.*s %.*s\n",w,r,r?e:0,x,y,z,(int)strcspn(a,"\n"),a,(int)strcspn(b,"\n"),b,(int)strcspn(c,"\n"),c);fflush(stdout);}
#define T(c) do{errno=0;int r=(int)(c);show(#c,r);}while(0)
int main(int ac,char**av){
 int kinds=atoi(av[1]);int pf[2];pipe(pf);
 for(int round=0;round<atoi(av[2]);round++){fflush(stdout);pid_t p=fork();if(!p){alarm(20);
  pthread_t t[64];int n=0;void*(*f[])(void*)={waiter,spin,blockd,churn,rd,mal};
  for(int k=0;k<6;k++)if(kinds>>k&1)for(int i=0;i<(k==1||k==3||k==5?2:12);i++)pthread_create(&t[n++],0,f[k],pf);
  usleep(2000);gid_t g[3]={5,6,7};uid_t a,b,c;
  T(setgroups(3,g));T(setgroups(0,0));T(setresgid(10,11,12));T(setregid(-1,10));T(setegid(12));T(setgid(20));
  T(setresuid(100,200,0));T(seteuid(0));T(setreuid(100,0));T(seteuid(200));T(setuid(0));T(setresuid(-1,-1,-1));getresuid(&a,&b,&c);printf("%d %d %d\n",a,b,c);T(setuid(300));T(setresgid(1,1,1));T(setgroups(1,g));
  struct timespec s,e;clock_gettime(CLOCK_MONOTONIC,&s);for(int i=0;i<200;i++)setresuid(-1,-1,-1);clock_gettime(CLOCK_MONOTONIC,&e);fprintf(stderr,"%.0f us each\n",((e.tv_sec-s.tv_sec)*1e9+e.tv_nsec-s.tv_nsec)/200e3);
  stop=1;pthread_mutex_lock(&mu);pthread_cond_broadcast(&cv);pthread_mutex_unlock(&mu);if(kinds>>4&1)for(int i=0;i<12;i++)write(pf[1],"x",1);for(int i=0;i<n;i++)pthread_join(t[i],0);puts("joined");fflush(stdout);_exit(0);}
 int st;waitpid(p,&st,0);printf("status %x\n",st);}
}
