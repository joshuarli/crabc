// lat THREADS SECONDS: many threads do one thing at once; rate, 99.9th percentile and longest
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <semaphore.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <locale.h>
#include <wchar.h>
#include <regex.h>
#include <dlfcn.h>
#include <netdb.h>
#include <pwd.h>
#include <iconv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <spawn.h>
#include <arpa/inet.h>
#include <signal.h>
#include <errno.h>
#include <stdatomic.h>
static inline long now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000L+t.tv_nsec;}
static FILE*sh;static pthread_mutex_t M=PTHREAD_MUTEX_INITIALIZER,MR,MP;static pthread_rwlock_t R=PTHREAD_RWLOCK_INITIALIZER;static pthread_spinlock_t S;static sem_t Q;static pthread_cond_t C=PTHREAD_COND_INITIALIZER;static volatile long X;static _Atomic(void*) box[64];static regex_t re;static pthread_barrier_t B;
struct t{unsigned s;int id;void*p[256];int fd[2];};
#define R1 (t->s=t->s*1103515245+12345,t->s>>8)
static void small(struct t*t){int k=R1&255;free(t->p[k]);t->p[k]=malloc(R1%500+1);}
static void mixed(struct t*t){int k=R1&255;free(t->p[k]);size_t n=(R1&63)?R1%4000:R1%300000;t->p[k]=malloc(n+1);((char*)t->p[k])[n]=1;}
static void handoff(struct t*t){void*p=malloc(R1%2000+1);*(char*)p=1;free(atomic_exchange(&box[R1&63],p));}
static void reallo(struct t*t){int k=R1&255;t->p[k]=realloc(t->p[k],R1%20000+1);}
static void calloc_(struct t*t){void*p=calloc(1,R1%60000+1);free(p);}
static void bigb(struct t*t){size_t n=200000+R1%3000000;char*p=malloc(n);p[0]=p[n-1]=1;free(p);}
static void shprintf(struct t*t){fprintf(sh,"%d %s %ld\n",t->id,"hello",X);}
static void shputs(struct t*t){fputs("a line of a log\n",sh);}
static void snpr(struct t*t){char b[99];snprintf(b,99,"%d %.3f %s",t->id,1.5*t->s,"x");}
static void mut(struct t*t){pthread_mutex_lock(&M);X++;pthread_mutex_unlock(&M);}
static void mutw(struct t*t){pthread_mutex_lock(&M);for(int i=0;i<200;i++)X++;pthread_mutex_unlock(&M);}
static void rec(struct t*t){pthread_mutex_lock(&MR);X++;pthread_mutex_unlock(&MR);}
static void rdl(struct t*t){pthread_rwlock_rdlock(&R);pthread_rwlock_unlock(&R);}
static void rwmix(struct t*t){if(R1&31)pthread_rwlock_rdlock(&R);else pthread_rwlock_wrlock(&R);for(volatile int i=0;i<50;i++);pthread_rwlock_unlock(&R);}
static void spin(struct t*t){pthread_spin_lock(&S);X++;pthread_spin_unlock(&S);}
static void sem(struct t*t){sem_wait(&Q);X++;sem_post(&Q);}
static void condt(struct t*t){pthread_mutex_lock(&M);struct timespec a;clock_gettime(CLOCK_REALTIME,&a);a.tv_nsec+=20000;if(a.tv_nsec>999999999)a.tv_nsec-=1000000000,a.tv_sec++;pthread_cond_timedwait(&C,&M,&a);pthread_mutex_unlock(&M);pthread_cond_broadcast(&C);}
static void ltime(struct t*t){time_t a=R1;struct tm m;localtime_r(&a,&m);}
static void mkt(struct t*t){struct tm m={.tm_year=100+R1%30,.tm_mday=1};mktime(&m);}
static void genv(struct t*t){X+=(long)getenv("NOPE");}
static void lconv_(struct t*t){X+=localeconv()->decimal_point[0]+strlen(setlocale(LC_ALL,0));}
static void rex(struct t*t){regexec(&re,"foo 1234 bar",0,0,0);}
static void rnd(struct t*t){X+=rand();}
static void dls(struct t*t){dlsym(RTLD_DEFAULT,"printf");}
static void pw(struct t*t){char b[999];struct passwd p,*q;getpwnam_r("nobody",&p,b,999,&q);}
static void gai(struct t*t){struct addrinfo*a,h={.ai_flags=AI_NUMERICHOST};if(!getaddrinfo("127.0.0.1","80",&h,&a))freeaddrinfo(a);}
static void icv(struct t*t){iconv_t c=iconv_open("UTF-16LE","UTF-8");iconv_close(c);}
static void fil(struct t*t){FILE*f=fopen("/etc/passwd","r");char b[200];fgets(b,200,f);fclose(f);}
static void pip(struct t*t){char c=1;write(t->fd[1],&c,1);read(t->fd[0],&c,1);}
static void*nop(void*a){return a;}static void thr(struct t*t){pthread_t x;if(!pthread_create(&x,0,nop,0))pthread_join(x,0);}
static void err_(struct t*t){X+=strerror(R1%130)[0];}
static void mm(struct t*t){void*p=mmap(0,65536,3,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);*(char*)p=1;munmap(p,65536);}
static void onc(struct t*t){static pthread_once_t o=PTHREAD_ONCE_INIT;pthread_once(&o,(void(*)(void))tzset);}
static void tsd_(struct t*t){static pthread_key_t k;static pthread_once_t o=PTHREAD_ONCE_INIT;void mk(){pthread_key_create(&k,0);}pthread_once(&o,mk);pthread_setspecific(k,t);X+=(long)pthread_getspecific(k)&1;}
static struct{const char*n;void(*f)(struct t*);}O[]={
#define X1(a) {#a,a},
X1(small)X1(mixed)X1(handoff)X1(reallo)X1(calloc_)X1(bigb)X1(shprintf)X1(shputs)X1(snpr)X1(mut)X1(mutw)X1(rec)X1(rdl)X1(rwmix)X1(spin)X1(sem)X1(condt)X1(ltime)X1(mkt)X1(genv)X1(lconv_)X1(rex)X1(rnd)X1(dls)X1(pw)X1(gai)X1(icv)X1(fil)X1(pip)X1(thr)X1(err_)X1(mm)X1(onc)X1(tsd_)};
static void(*F)(struct t*);static double S1;static long H[128][400],cnt[128],mx[128];static int b(long n){if(n<16)return n;int e=63-__builtin_clzl(n);return e*8+((n>>(e-3))&7);}
static void*run(void*a){int id=(long)a;struct t t={.s=id*7919+1,.id=id};pipe(t.fd);pthread_barrier_wait(&B);long end=now()+S1*1e9,p=now();long c=0;while(p<end){F(&t);long n=now();H[id][b(n-p)]++;if(n-p>mx[id])mx[id]=n-p;p=n;c++;}cnt[id]=c;for(int i=0;i<256;i++)free(t.p[i]);close(t.fd[0]);close(t.fd[1]);return 0;}
int main(int c,char**v){int T=atoi(v[1]);S1=atof(v[2]);setvbuf(stdout,0,_IOLBF,0);pthread_mutexattr_t a;pthread_mutexattr_init(&a);pthread_mutexattr_settype(&a,PTHREAD_MUTEX_RECURSIVE);pthread_mutex_init(&MR,&a);pthread_spin_init(&S,0);sem_init(&Q,0,1);regcomp(&re,"[0-9]+ b",REG_EXTENDED);sh=fopen("/dev/null","w");
 for(unsigned i=0;i<sizeof O/sizeof*O;i++){if(c>3&&strcmp(v[3],O[i].n))continue;F=O[i].f;memset(H,0,sizeof H);memset(cnt,0,sizeof cnt);memset(mx,0,sizeof mx);pthread_barrier_init(&B,0,T);pthread_t t[128];for(long j=0;j<T;j++)pthread_create(t+j,0,run,(void*)j);long n=0,m=0,mn=1L<<60;for(int j=0;j<T;j++){pthread_join(t[j],0);n+=cnt[j];if(mx[j]>m)m=mx[j];if(cnt[j]<mn)mn=cnt[j];}
 long k=0;int q=399;for(;q>0;q--){for(int j=0;j<T;j++)k+=H[j][q];if(k>=n/1000+1)break;}double p=q<16?q:(double)(1L<<(q/8))*(8+q%8)/8;printf("%-9s %10.0f /s p999 %9.1f us max %9.1f us fair %.2f\n",O[i].n,n/S1,p/1e3,m/1e3,(double)mn*T/n);}}
