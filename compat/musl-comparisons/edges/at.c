#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <threads.h>
#include <sched.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <limits.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <semaphore.h>
#define P(e) do{errno=0;long r_=(long)(e);printf("%d %.70s = %ld e%d\n",__LINE__,#e,r_,r_==-1?errno:0);}while(0)
static void*self(void*a){pthread_attr_t q;void*b;size_t s,g;int d;P(pthread_getattr_np(pthread_self(),&q));pthread_attr_getstack(&q,&b,&s);pthread_attr_getguardsize(&q,&g);pthread_attr_getdetachstate(&q,&d);char l;printf("stack %zu guard %zu det %d in %d\n",s,g,d,(uintptr_t)&l>=(uintptr_t)b&&(uintptr_t)&l<(uintptr_t)b+s);return a;}
static int c11(void*a){return *(int*)a+1;}static int c11x(void*a){thrd_exit(77);}
static mtx_t mx;static cnd_t cn;static int hold(void*a){mtx_lock(&mx);usleep(150000);mtx_unlock(&mx);return 0;}
static tss_t ts;static int td;static void tdt(void*a){td++;if(td<9)tss_set(ts,a);}static int tw(void*a){tss_set(ts,"x");return 0;}
static pthread_barrier_t br;static void*bw(void*a){long n=0;for(int i=0;i<1000;i++)n+=pthread_barrier_wait(&br)==PTHREAD_BARRIER_SERIAL_THREAD;return(void*)n;}
static struct timespec in(long ms,int clk){struct timespec t;clock_gettime(clk,&t);t.tv_nsec+=ms*1000000;t.tv_sec+=t.tv_nsec/1000000000;t.tv_nsec%=1000000000;return t;}
static void*sl(void*a){usleep((long)a*1000);return a;}
int main(void){setvbuf(stdout,0,_IONBF,0);pthread_attr_t a;P(pthread_attr_init(&a));size_t z;int v;void*p;struct sched_param sp={0};
P(pthread_attr_getstacksize(&a,&z));printf("%zu\n",z);P(pthread_attr_getguardsize(&a,&z));printf("%zu\n",z);size_t ss[]={0,1,2047,2048,4096,16383,16384,65536,131073,1<<20,SIZE_MAX/4,SIZE_MAX/4+1,SIZE_MAX};for(int i=0;i<13;i++){printf("%zu: ",ss[i]);P(pthread_attr_setstacksize(&a,ss[i]));printf("  ");P(pthread_attr_setguardsize(&a,ss[i]));}
pthread_attr_init(&a);for(int i=-1;i<4;i++){P(pthread_attr_setdetachstate(&a,i));P(pthread_attr_setscope(&a,i));P(pthread_attr_setinheritsched(&a,i));P(pthread_attr_setschedpolicy(&a,i));sp.sched_priority=i;P(pthread_attr_setschedparam(&a,&sp));}
pthread_attr_init(&a);P(pthread_attr_getstack(&a,&p,&z));P(pthread_attr_setstack(&a,(void*)4096,100));
self(0);pthread_t t;pthread_create(&t,0,self,0);pthread_join(t,0);pthread_attr_setstacksize(&a,100000);pthread_attr_setguardsize(&a,5000);pthread_create(&t,&a,self,0);pthread_join(t,0);pthread_attr_setguardsize(&a,0);pthread_create(&t,&a,self,0);pthread_join(t,0);void*m=mmap(0,1<<20,3,MAP_PRIVATE|MAP_ANON,-1,0);P(pthread_attr_setstack(&a,m,1<<20));pthread_create(&t,&a,self,0);pthread_join(t,0);
pthread_attr_t d;pthread_attr_init(&d);P(pthread_getattr_default_np(&d));pthread_attr_setstacksize(&d,300000);P(pthread_setattr_default_np(&d));pthread_create(&t,0,self,0);pthread_join(t,0);pthread_attr_setstacksize(&d,20<<20);P(pthread_setattr_default_np(&d));pthread_create(&t,0,self,0);pthread_join(t,0);
int pol;P(pthread_getschedparam(pthread_self(),&pol,&sp));printf("%d %d\n",pol,sp.sched_priority);sp.sched_priority=1;P(pthread_setschedparam(pthread_self(),SCHED_FIFO,&sp)==0||1);sp.sched_priority=500;P(pthread_setschedparam(pthread_self(),SCHED_FIFO,&sp));P(pthread_setschedprio(pthread_self(),900));sp.sched_priority=0;pthread_setschedparam(pthread_self(),0,&sp);cpu_set_t cs;P(pthread_getaffinity_np(pthread_self(),sizeof cs,&cs));CPU_ZERO(&cs);P(pthread_setaffinity_np(pthread_self(),sizeof cs,&cs));P(sched_setaffinity(0,sizeof cs,&cs));P(sched_getaffinity(0,3,&cs));P(sched_get_priority_max(99));P(sched_rr_get_interval(-1,(void*)&z));
char nm[20];P(pthread_setname_np(pthread_self(),"0123456789abcdef"));P(pthread_setname_np(pthread_self(),"abc"));P(pthread_getname_np(pthread_self(),nm,3));P(pthread_getname_np(pthread_self(),nm,16));puts(nm);clockid_t ck;P(pthread_getcpuclockid(pthread_self(),&ck));struct timespec tt;P(clock_gettime(ck,&tt));
thrd_t h;int x=41,r;P(thrd_create(&h,c11,&x));P(thrd_join(h,&r));printf("%d\n",r);P(thrd_create(&h,c11x,0));P(thrd_join(h,&r));printf("%d\n",r);struct timespec sm={0,1000};P(thrd_sleep(&sm,0));sm.tv_nsec=-1;P(thrd_sleep(&sm,0));P(mtx_init(&mx,mtx_timed));thrd_create(&h,hold,0);usleep(30000);P(mtx_trylock(&mx));struct timespec w=in(20,0);P(mtx_timedlock(&mx,&w));w=in(400,0);P(mtx_timedlock(&mx,&w));P(cnd_init(&cn));w=in(20,0);P(cnd_timedwait(&cn,&mx,&w));P(mtx_unlock(&mx));thrd_join(h,0);P(mtx_init(&mx,mtx_plain|mtx_recursive));P(mtx_lock(&mx));P(mtx_trylock(&mx));P(mtx_unlock(&mx));P(mtx_unlock(&mx));P(tss_create(&ts,tdt));P(tss_set(ts,0));thrd_create(&h,tw,0);thrd_join(h,0);printf("dtor %d\n",td);P(timespec_get(&tt,TIME_UTC));P(timespec_get(&tt,99));
P(pthread_barrier_init(&br,0,0));P(pthread_barrier_init(&br,0,5));pthread_t bt[5];for(int i=0;i<5;i++)pthread_create(bt+i,0,bw,0);long tot=0;for(int i=0;i<5;i++){void*q;pthread_join(bt[i],&q);tot+=(long)q;}printf("serial %ld\n",tot);P(pthread_barrier_destroy(&br));
pthread_create(&t,0,sl,(void*)100);w=in(10,0);P(pthread_tryjoin_np(t,0));P(pthread_timedjoin_np(t,&p,&w));w=in(900,0);P(pthread_timedjoin_np(t,&p,&w));printf("%ld\n",(long)p);P(pthread_kill(pthread_self(),0));P(pthread_kill(pthread_self(),99));P(pthread_setcancelstate(5,0));P(pthread_setcanceltype(5,0));P(pthread_setconcurrency(-1));P(pthread_setconcurrency(3));P(pthread_getconcurrency());
pthread_mutexattr_t ma;pthread_mutexattr_init(&ma);for(int i=-1;i<4;i++){P(pthread_mutexattr_settype(&ma,i));P(pthread_mutexattr_setprotocol(&ma,i));P(pthread_mutexattr_setrobust(&ma,i));P(pthread_mutexattr_setpshared(&ma,i));}pthread_condattr_t ca;pthread_condattr_init(&ca);for(int i=-1;i<13;i++)P(pthread_condattr_setclock(&ca,i));P(pthread_condattr_setpshared(&ca,2));pthread_rwlockattr_t ra;pthread_rwlockattr_init(&ra);P(pthread_rwlockattr_setpshared(&ra,2));pthread_key_t k[PTHREAD_KEYS_MAX+1];int n=0;while(n<=PTHREAD_KEYS_MAX&&!(r=pthread_key_create(k+n,0)))n++;printf("keys %d r %d\n",n,r);sem_t s;P(sem_init(&s,0,SEM_VALUE_MAX+1u));P(sem_init(&s,0,SEM_VALUE_MAX));P(sem_post(&s));P(sem_init(&s,0,0));P(sem_trywait(&s));w=in(10,0);P(sem_timedwait(&s,&w));w.tv_nsec=1000000000;P(sem_timedwait(&s,&w));}
