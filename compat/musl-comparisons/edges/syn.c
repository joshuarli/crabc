#define _GNU_SOURCE
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <threads.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <stdatomic.h>
/* long random use of each lock with timeouts, signals and killed processes; checks what must hold, and that nobody waits for ever */
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static struct timespec in(int us){struct timespec t;clock_gettime(CLOCK_REALTIME,&t);t.tv_nsec+=us*1000L;t.tv_sec+=t.tv_nsec/1000000000;t.tv_nsec%=1000000000;return t;}
struct S{pthread_mutex_t m[4];pthread_cond_t c[2];pthread_rwlock_t rw;pthread_barrier_t b;sem_t s;pthread_spinlock_t sp;atomic_int hold[4],rd,wr,sems,inb,spin;long cnt[4],pcnt[4];int q,done;atomic_int stop,fail;atomic_long ops;long total,taken;}*g;
#define BAD(x) do{if(!g->fail++)printf("BAD %s line %d errno %d\n",x,__LINE__,errno);}while(0)
static __thread unsigned r;static unsigned R(unsigned n){r=r*1103515245+12345;return (r>>8)%n;}
static void hd(int s){}
static void lockone(int i,int kill_ok){int e;struct timespec t;int how=R(4);if(how==0)e=pthread_mutex_trylock(&g->m[i]);else if(how==1){t=in(R(300));e=pthread_mutex_timedlock(&g->m[i],&t);}else e=pthread_mutex_lock(&g->m[i]);
 if(e==EBUSY||e==ETIMEDOUT){if(how>1)BAD("lock gave up");return;}
 if(e==EOWNERDEAD){if(!kill_ok)BAD("ownerdead");g->hold[i]=0;g->cnt[i]=g->pcnt[i];if(pthread_mutex_consistent(&g->m[i]))BAD("consistent");}
 else if(e){errno=e;BAD("lock");return;}
 if(g->hold[i]++)BAD("two owners");g->cnt[i]++;if(kill_ok&&R(400)==0&&i>=2)raise(SIGKILL);if(R(50)==0)sched_yield();g->pcnt[i]++;if(g->cnt[i]!=g->pcnt[i])BAD("count");g->hold[i]--;if((e=pthread_mutex_unlock(&g->m[i]))){errno=e;BAD("unlock");}}
static void one(int k,int ko){struct timespec t;int e;g->ops++;switch(k){
 case 0:lockone(R(2),ko);break; case 1:lockone(2+R(2),ko);break;
 case 2:{int h=R(3);e=h==0?pthread_rwlock_tryrdlock(&g->rw):h==1?(t=in(R(300)),pthread_rwlock_timedrdlock(&g->rw,&t)):pthread_rwlock_rdlock(&g->rw);if(!e){g->rd++;if(g->wr)BAD("reader beside writer");if(R(30)==0)sched_yield();g->rd--;pthread_rwlock_unlock(&g->rw);}else if(e!=EBUSY&&e!=ETIMEDOUT&&e!=EAGAIN){errno=e;BAD("rdlock");}break;}
 case 3:{int h=R(3);e=h==0?pthread_rwlock_trywrlock(&g->rw):h==1?(t=in(R(300)),pthread_rwlock_timedwrlock(&g->rw,&t)):pthread_rwlock_wrlock(&g->rw);if(!e){if(g->wr++||g->rd)BAD("writer not alone");if(R(30)==0)sched_yield();g->wr--;pthread_rwlock_unlock(&g->rw);}else if(e!=EBUSY&&e!=ETIMEDOUT){errno=e;BAD("wrlock");}break;}
 case 4:{int h=R(3);do{e=h==0?sem_trywait(&g->s):h==1?(t=in(R(300)),sem_timedwait(&g->s,&t)):sem_wait(&g->s);}while(e&&errno==EINTR);if(!e){if(g->sems++>=3)BAD("semaphore over");if(R(30)==0)sched_yield();g->sems--;if(sem_post(&g->s))BAD("post");}else if(errno!=EAGAIN&&errno!=ETIMEDOUT)BAD("sem");break;}
 case 5:{pthread_spin_lock(&g->sp);if(g->spin++)BAD("spin");g->spin--;pthread_spin_unlock(&g->sp);break;}
 case 6:{/* put */pthread_mutex_lock(&g->m[0]);while(g->q>=4&&!g->stop){t=in(1000000);pthread_cond_timedwait(&g->c[1],&g->m[0],&t);}if(g->q<4){g->q++;g->total++;}if(R(2))pthread_cond_signal(&g->c[0]);else pthread_cond_broadcast(&g->c[0]);pthread_mutex_unlock(&g->m[0]);break;}
 case 7:{pthread_mutex_lock(&g->m[0]);while(!g->q&&!g->stop){if(R(3)==0){t=in(R(2000));pthread_cond_timedwait(&g->c[0],&g->m[0],&t);}else {t=in(1000000);pthread_cond_timedwait(&g->c[0],&g->m[0],&t);}}if(g->q){g->q--;g->taken++;}pthread_cond_signal(&g->c[1]);pthread_mutex_unlock(&g->m[0]);break;}}}
static int mode;static void*w(void*a){r=(long)a*7919+time(0);int id=(long)a;while(!g->stop&&!g->fail)one(mode==6?6+id%2:mode==8?R(6):mode,0);return 0;}
static void*bar(void*a){static atomic_int serial;for(int i=0;i<20000&&!g->fail;i++){g->inb++;int e=pthread_barrier_wait(&g->b);if(e&&e!=PTHREAD_BARRIER_SERIAL_THREAD)BAD("barrier");if(g->inb<8*(i+1))BAD("barrier passed early");if(e)serial++;if(pthread_barrier_wait(&g->b)==PTHREAD_BARRIER_SERIAL_THREAD)g->ops++;}return 0;}
static atomic_int on;static void init(void){usleep(R(20));on++;}
static void*onceT(void*a){pthread_once_t*o=a;for(int i=0;i<3000;i++){pthread_once(&o[i],init);if(on<i/8)BAD("once");}return 0;}
int main(int ac,char**av){mode=atoi(av[1]);double sec=atof(av[2]);int nt=atoi(av[3]),np=atoi(av[4]);setvbuf(stdout,0,_IONBF,0);g=mmap(0,sizeof*g,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);
 pthread_mutexattr_t ma;pthread_mutexattr_init(&ma);pthread_condattr_t ca;pthread_condattr_init(&ca);pthread_rwlockattr_t ra;pthread_rwlockattr_init(&ra);pthread_barrierattr_t ba;pthread_barrierattr_init(&ba);
 if(np){pthread_mutexattr_setpshared(&ma,1);pthread_condattr_setpshared(&ca,1);pthread_rwlockattr_setpshared(&ra,1);pthread_barrierattr_setpshared(&ba,1);}
 pthread_mutex_init(&g->m[0],&ma);pthread_mutexattr_settype(&ma,PTHREAD_MUTEX_ERRORCHECK);pthread_mutex_init(&g->m[1],&ma);pthread_mutexattr_setrobust(&ma,1);pthread_mutex_init(&g->m[2],&ma);pthread_mutexattr_settype(&ma,PTHREAD_MUTEX_RECURSIVE);if(ac>5)pthread_mutexattr_setprotocol(&ma,PTHREAD_PRIO_INHERIT);if(pthread_mutex_init(&g->m[3],&ma))puts("init3");
 for(int i=0;i<2;i++)pthread_cond_init(&g->c[i],&ca);pthread_rwlock_init(&g->rw,&ra);sem_init(&g->s,!!np,3);pthread_spin_init(&g->sp,!!np);pthread_barrier_init(&g->b,&ba,8);
 struct sigaction sa={.sa_handler=hd};sigaction(SIGUSR1,&sa,0);
 pthread_t t[256];long last=-1;int stuck=0;double t0=now();
 if(mode==9){for(long i=0;i<8;i++)pthread_create(&t[i],0,bar,0);for(int i=0;i<8;i++)pthread_join(t[i],0);printf("barrier %ld fail %d\n",(long)g->ops,g->fail);return 0;}
 if(mode==10){for(int k=0;k<4;k++){on=0;pthread_once_t*o=calloc(3000,sizeof*o);for(int i=0;i<16;i++)pthread_create(&t[i],0,onceT,o);for(int i=0;i<16;i++)pthread_join(t[i],0);if(on!=3000)BAD("once count");}printf("once fail %d\n",g->fail);return 0;}
 pid_t kids[32];
 if(!np){for(long i=0;i<nt;i++)pthread_create(&t[i],0,w,(void*)i);r=5;while(now()-t0<sec&&!g->fail){usleep(200);pthread_kill(t[R(nt)],SIGUSR1);static double chk;if(now()-chk>2.5){if(chk&&g->ops==last){BAD("stuck");}last=g->ops;chk=now();}}g->stop=1;pthread_cond_broadcast(&g->c[0]);pthread_cond_broadcast(&g->c[1]);if(g->fail)_exit(1);for(int i=0;i<nt;i++)pthread_join(t[i],0);}
 else{for(int i=0;i<np;i++)kids[i]=0;double chk=now();while(now()-t0<sec&&!g->fail){for(int i=0;i<np;i++){if(kids[i]&&waitpid(kids[i],0,WNOHANG)==kids[i])kids[i]=0;if(!kids[i]&&!(kids[i]=fork())){r=getpid()*31+i;while(!g->stop&&!g->fail)one(mode==6?6+i%2:mode==8?R(6):mode,mode==1);_exit(0);}}usleep(300);if(now()-chk>2.5){if(g->ops==last)BAD("stuck");last=g->ops;chk=now();}}g->stop=1;pthread_cond_broadcast(&g->c[0]);pthread_cond_broadcast(&g->c[1]);sleep(1);for(int i=0;i<np;i++)if(kids[i]>0){kill(kids[i],9);waitpid(kids[i],0,0);}}
 if(mode==6&&g->total-g->taken!=g->q)BAD("lost items");
 printf("mode %d threads %d procs %d fail %d kops/s %.0f\n",mode,nt,np,g->fail,g->ops/sec/1000);return g->fail;}
