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

#include <libgen.h>
#include <syslog.h>
#include <grp.h>
#include <dirent.h>
#include <aio.h>
#include <mqueue.h>
#include <sys/stat.h>
#include <search.h>
char*gettext(const char*),*bindtextdomain(const char*,const char*),*textdomain(const char*);
static void setl(struct t*t){setlocale(LC_ALL,R1&1?"C":"C.UTF-8");}
static void newl(struct t*t){locale_t l=newlocale(LC_ALL_MASK,"C.UTF-8",0);locale_t o=uselocale(l);uselocale(o);freelocale(l);}
static void tz_(struct t*t){tzset();}
static void slog(struct t*t){syslog(LOG_INFO,"x %d",1);}
static void slogo(struct t*t){openlog("x",0,LOG_USER);closelog();}
static void gtx(struct t*t){bindtextdomain("x","/usr/share/locale");gettext("a");}
static void senv(struct t*t){char b[20];sprintf(b,"V%d",t->id);setenv(b,"1",1);}
static void atx(struct t*t){static _Atomic int n;if(n++<2000)atexit((void(*)(void))tzset);}
static void pop(struct t*t){FILE*f=popen(":","r");if(f)pclose(f);}
static void dlo(struct t*t){void*h=dlopen("libz.so.1",RTLD_NOW);if(h)dlclose(h);dlerror();}
static void dlf(struct t*t){dlopen("nolib.so",RTLD_NOW);dlerror();}
static void itr(struct t*t){extern int dl_iterate_phdr();}
static void semo(struct t*t){char n[20];sprintf(n,"/fk%d",t->id);sem_t*q=sem_open(n,O_CREAT,0600,1);if(q!=SEM_FAILED){sem_close(q);sem_unlink(n);}}
static void tmr(struct t*t){timer_t x;struct sigevent e={.sigev_notify=SIGEV_THREAD};if(!timer_create(CLOCK_REALTIME,&e,&x))timer_delete(x);}
static void aio(struct t*t){static __thread char b[10];int f=open("/etc/passwd",0);struct aiocb a={.aio_fildes=f,.aio_buf=b,.aio_nbytes=9};if(!aio_read(&a)){const struct aiocb*l[]={&a};while(aio_error(&a)==EINPROGRESS)aio_suspend(l,1,0);aio_return(&a);}close(f);}
static void ffl(struct t*t){fflush(0);}
static void opf(struct t*t){FILE*f=fopen("/dev/null","w");fputs("x",f);fclose(f);}
static void tmpf(struct t*t){FILE*f=tmpfile();if(f)fclose(f);}
static void mst(struct t*t){char*b;size_t n;FILE*f=open_memstream(&b,&n);fputs("x",f);fclose(f);free(b);}
static void grp_(struct t*t){char b[999];struct group p,*q;getgrgid_r(0,&p,b,999,&q);}
static void gail(struct t*t){struct addrinfo*a;if(!getaddrinfo("localhost","80",0,&a))freeaddrinfo(a);}
static void rgc(struct t*t){regex_t r;regcomp(&r,"a+(b|c)",REG_EXTENDED);regfree(&r);}
static void key(struct t*t){pthread_key_t k;if(!pthread_key_create(&k,0))pthread_key_delete(k);}
static void sysc(struct t*t){system(":");}
static void spa(struct t*t){pid_t p;char*a[]={"true",0};if(!posix_spawnp(&p,"true",0,0,a,0))waitpid(p,0,0);}
static void qex(struct t*t){static _Atomic int n;if(n++<30)at_quick_exit((void(*)(void))tzset);}
static void con(struct t*t){confstr(_CS_PATH,0,0);sysconf(_SC_NPROCESSORS_ONLN);}
static void std(struct t*t){printf("%s","");fflush(stdout);perror(0);}
static void sdo(struct t*t){fputs("y",stdout);if(R1%64==0)fflush(stdout);}
static void rdi(struct t*t){DIR*d=opendir("/etc");readdir(d);closedir(d);}
static void setu(struct t*t){setuid(getuid());}
static void sig_(struct t*t){signal(SIGUSR2,SIG_IGN);abs(1);}
static void affor(struct t*t){pthread_setname_np(pthread_self(),"x");}
static struct{const char*n;void(*f)(struct t*);}O[]={
#define X1(a) {#a,a},
X1(small)X1(mixed)X1(bigb)X1(shprintf)X1(snpr)X1(ltime)X1(mkt)X1(genv)X1(lconv_)X1(setl)X1(newl)X1(rex)X1(rgc)X1(rnd)X1(dls)X1(pw)X1(grp_)X1(gai)X1(gail)X1(icv)X1(fil)X1(thr)X1(err_)X1(onc)X1(tsd_)X1(key)X1(tz_)X1(slog)X1(slogo)X1(gtx)X1(atx)X1(qex)X1(pop)X1(sysc)X1(spa)X1(dlo)X1(dlf)X1(semo)X1(tmr)X1(aio)X1(ffl)X1(opf)X1(tmpf)X1(mst)X1(con)X1(std)X1(sdo)X1(rdi)X1(setu)X1(sig_)X1(affor)X1(senv)};
static void(*volatile F)(struct t*);static volatile int stop;
static void*run(void*a){struct t t={.s=(long)a*7919+1,.id=(long)a};while(!stop)F(&t);return 0;}
int main(int c,char**v){int T=atoi(v[1]);double S=atof(v[2]);int out=dup(1);int nul=open("/dev/null",1);dup2(nul,1);dup2(nul,2);regcomp(&re,"[0-9]+ b",REG_EXTENDED);sh=fopen("/dev/null","w");
 for(unsigned i=0;i<sizeof O/sizeof*O;i++){if(c>3&&strcmp(v[3],O[i].n))continue;pid_t g=fork();if(!g){setsid();F=O[i].f;pthread_t x[64];for(long j=0;j<T;j++)pthread_create(x+j,0,run,(void*)(j+1));long n=0,hang=0,died=0;long end=now()+S*1e9;while(now()<end){pid_t p=fork();if(!p){signal(SIGALRM,SIG_DFL);struct t t={.s=n,.id=0};alarm(5);for(int k=0;k<3;k++)F(&t);void*q=malloc(100);free(q);_exit(0);}int st;if(p<0)continue;while(waitpid(p,&st,0)<0&&errno==EINTR);n++;if(WIFSIGNALED(st)){if(WTERMSIG(st)==SIGALRM){hang++;if(hang==2)break;}else died=WTERMSIG(st);}}
  dprintf(out,"%-9s forks %6ld hangs %ld died %ld%s\n",O[i].n,n,hang,died,hang||died?"  <<<":"");_exit(0);}
  int st;for(int w=0;w<4000&&!waitpid(g,&st,WNOHANG);w++){if(w==3999){kill(-g,9);dprintf(out,"%-9s PARENT HUNG <<<\n",O[i].n);waitpid(g,&st,0);}usleep(5000);}if(WIFSIGNALED(st)&&WTERMSIG(st)!=9)dprintf(out,"%-9s parent died %d <<<\n",O[i].n,WTERMSIG(st));kill(-g,9);}
}
