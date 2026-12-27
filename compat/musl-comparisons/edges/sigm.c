#define _GNU_SOURCE
#include <sys/stat.h>
#include <sys/ipc.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/msg.h>
#include <sys/file.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <mqueue.h>
#include <semaphore.h>
#include <spawn.h>
#include <netdb.h>
#include <fcntl.h>
#include <threads.h>
#include <dirent.h>
#include <aio.h>
static _Atomic long hits; static void h(int s){hits++;}
static int pf[2],sv[2],full[2];
static struct timespec T100={0,100000000};
static __thread int e;
#define OP(n,x) static long n(void){errno=0;long r=(x);e=errno;return r;}
static struct timespec abst(int c){struct timespec t;clock_gettime(c,&t);t.tv_nsec+=100000000;if(t.tv_nsec>=1000000000)t.tv_sec++,t.tv_nsec-=1000000000;return t;}
static char bb[64];
OP(o_read,read(pf[0],bb,1)) OP(o_readv,({struct iovec v={bb,1};readv(pf[0],&v,1);})) OP(o_write,write(full[1],bb,1))
OP(o_recv,recv(sv[0],bb,1,0)) OP(o_recvmsg,({struct iovec v={bb,1};struct msghdr m={.msg_iov=&v,.msg_iovlen=1};recvmsg(sv[0],&m,0);}))
OP(o_poll,poll(0,0,100)) OP(o_ppoll,ppoll(0,0,&T100,0)) OP(o_sel,({struct timeval t={0,100000};select(0,0,0,0,&t);})) OP(o_psel,pselect(0,0,0,0,&T100,0))
OP(o_ep,({int f=epoll_create1(0);struct epoll_event v;long r=epoll_wait(f,&v,1,100);int q=errno;close(f);errno=q;r;}))
OP(o_nano,({struct timespec rem={0,0};long r=nanosleep(&T100,&rem);int q=errno;if(r&&!(rem.tv_nsec>0))r=-99;errno=q;r;})) OP(o_cnano,clock_nanosleep(CLOCK_MONOTONIC,0,&T100,0)) OP(o_us,usleep(100000)) OP(o_sleep,sleep(1))
OP(o_thrd,thrd_sleep(&T100,0))
OP(o_cond,({static pthread_mutex_t m=PTHREAD_MUTEX_INITIALIZER;pthread_mutex_t*p=&m;pthread_cond_t c=PTHREAD_COND_INITIALIZER;pthread_mutex_t l=PTHREAD_MUTEX_INITIALIZER;(void)p;pthread_mutex_lock(&l);struct timespec t=abst(0);long r=pthread_cond_timedwait(&c,&l,&t);pthread_mutex_unlock(&l);r;}))
OP(o_mtx,({pthread_mutexattr_t a;pthread_mutexattr_init(&a);pthread_mutex_t l;pthread_mutex_init(&l,&a);pthread_mutex_lock(&l);struct timespec t=abst(0);long r=pthread_mutex_timedlock(&l,&t);r;}))
OP(o_rec,({pthread_mutexattr_t a;pthread_mutexattr_init(&a);pthread_mutexattr_settype(&a,PTHREAD_MUTEX_ERRORCHECK);pthread_mutex_t l;pthread_mutex_init(&l,&a);pthread_mutex_lock(&l);struct timespec t=abst(0);pthread_mutex_timedlock(&l,&t);}))
OP(o_rwl,({pthread_rwlock_t l=PTHREAD_RWLOCK_INITIALIZER;pthread_rwlock_rdlock(&l);struct timespec t=abst(0);pthread_rwlock_timedwrlock(&l,&t);}))
OP(o_sem,({sem_t s;sem_init(&s,0,0);struct timespec t=abst(0);sem_timedwait(&s,&t);}))
OP(o_sigw,({sigset_t s;sigemptyset(&s);sigaddset(&s,SIGUSR2);sigtimedwait(&s,0,&T100);}))
OP(o_sigsus,({struct timespec z={0,0};sigset_t s;pthread_sigmask(SIG_SETMASK,0,&s);sigsuspend(&s);})) OP(o_pause,pause())
OP(o_msg,({int q=msgget(IPC_PRIVATE,0600);struct{long t;char b[8];}m;long r=msgrcv(q,&m,8,0,0);int x=errno;msgctl(q,IPC_RMID,0);errno=x;r;}))
OP(o_mq,({char n[32];snprintf(n,32,"/q%d",gettid());struct mq_attr a={.mq_maxmsg=1,.mq_msgsize=8};mqd_t q=mq_open(n,O_CREAT|O_RDWR,0600,&a);long r=q<0?-2:0;if(!r){struct timespec t=abst(0);r=mq_timedreceive(q,bb,8,0,&t);}int x=errno;mq_close(q);mq_unlink(n);errno=x;r;}))
OP(o_wait,({pid_t p=vfork();if(!p){char*a[]={"sleep","0.1",0};execvp("sleep",a);_exit(1);}int st;long r=waitpid(p,&st,0);int x=errno;if(r<0)while(waitpid(p,&st,0)<0&&errno==EINTR);errno=x;r>0?1:r;}))
OP(o_sys,system("sleep 0.1")) OP(o_pop,({FILE*f=popen("sleep 0.1; echo a","r");char b[9]="";errno=0;char*r=fgets(b,9,f);int x=errno;int c=pclose(f);errno=x;r?b[0]*1000+c:-c-5;}))
OP(o_flk,({char n[32];snprintf(n,32,"/tmp/l%d",gettid());int a=open(n,O_CREAT|O_RDWR,0600),b=open(n,O_RDWR);flock(a,LOCK_EX);long r=flock(b,LOCK_EX);int x=errno;close(a);close(b);unlink(n);errno=x;r;}))
OP(o_fget,({FILE*f=fdopen(dup(pf[0]),"r");int c=fgetc(f);int x=errno;long r=c*10+ferror(f)+feof(f)*2;fclose(f);errno=x;r;}))
OP(o_fw,({FILE*f=fdopen(dup(full[1]),"w");setvbuf(f,0,_IONBF,0);int c=fputc('a',f);int x=errno;long r=c*10+ferror(f);fclose(f);errno=x;r;}))
OP(o_getl,({FILE*f=fdopen(dup(pf[0]),"r");char*l=0;size_t n=0;long c=getline(&l,&n,f);int x=errno;long r=c*10+ferror(f);fclose(f);free(l);errno=x;r;}))
OP(o_scan,({FILE*f=fdopen(dup(pf[0]),"r");int v;long c=fscanf(f,"%d",&v);int x=errno;long r=c*10+ferror(f);fclose(f);errno=x;r;}))
OP(o_conn,({int s=socket(AF_UNIX,SOCK_STREAM,0);int a=accept(sv[0],0,0);int x=errno;close(s);errno=x;a;}))
static int lis; OP(o_acc,accept(lis,0,0))
OP(o_fcn,({char n[32];snprintf(n,32,"/tmp/m%d",gettid());int a=open(n,O_CREAT|O_RDWR,0600),b=open(n,O_RDWR);struct flock l={.l_type=F_WRLCK};fcntl(a,F_OFD_SETLKW,&l);long r=fcntl(b,F_OFD_SETLKW,&l);int x=errno;close(a);close(b);unlink(n);errno=x;r;}))
OP(o_open,({char n[32];snprintf(n,32,"/tmp/f%d",gettid());mkfifo(n,0600);long r=open(n,O_RDONLY);int x=errno;unlink(n);errno=x;r;}))
OP(o_aio,({struct aiocb a={.aio_fildes=pf[0],.aio_buf=bb,.aio_nbytes=1};aio_read(&a);const struct aiocb*l[]={&a};long r=aio_suspend(l,1,&T100);int x=errno;aio_cancel(pf[0],&a);struct timespec tt={0,1000000};while(aio_error(&a)==EINPROGRESS)nanosleep(&tt,0);errno=x;r;}))

static struct{const char*n;long(*f)(void);}O[]={
#define X(a) {#a,a},
X(o_read)X(o_readv)X(o_write)X(o_recv)X(o_recvmsg)X(o_poll)X(o_ppoll)X(o_sel)X(o_psel)X(o_ep)X(o_nano)X(o_cnano)X(o_us)X(o_sleep)X(o_thrd)X(o_cond)X(o_mtx)X(o_rec)X(o_rwl)X(o_sem)X(o_sigw)X(o_sigsus)X(o_pause)X(o_msg)X(o_mq)X(o_wait)X(o_sys)X(o_pop)X(o_flk)X(o_fget)X(o_fw)X(o_getl)X(o_scan)X(o_conn)X(o_acc)X(o_fcn)X(o_open)X(o_aio)};
#include <sys/un.h>

struct a{int i;long r;int e;int dn;};
static void*run(void*v){struct a*a=v;sigset_t s;sigemptyset(&s);sigaddset(&s,SIGUSR1);pthread_sigmask(SIG_UNBLOCK,&s,0);a->r=O[a->i].f();a->e=e;__atomic_store_n(&a->dn,1,5);return 0;}
int main(int c,char**v){int flags=atoi(v[1])?SA_RESTART:0,N=atoi(v[2]);setvbuf(stdout,0,_IOLBF,0);
 for(unsigned i=0;i<sizeof O/sizeof*O;i++){if(c>3&&strcmp(O[i].n,v[3]))continue;pid_t p=fork();if(!p){alarm(8);
  struct sigaction sa={.sa_handler=h,.sa_flags=flags};sigaction(SIGUSR1,&sa,0);pipe(pf);socketpair(AF_UNIX,SOCK_STREAM,0,sv);pipe2(full,O_NONBLOCK);char z[4096]={0};while(write(full[1],z,4096)>0);while(write(full[1],z,1)>0);fcntl(full[1],F_SETFL,0);
  lis=socket(AF_UNIX,SOCK_STREAM,0);struct sockaddr_un u={AF_UNIX};sprintf(u.sun_path,"/tmp/s%d",getpid());bind(lis,(void*)&u,sizeof u);listen(lis,5);unlink(u.sun_path);
  struct a a[64]={0};pthread_t t[64];sigset_t s;sigemptyset(&s);sigaddset(&s,SIGUSR1);pthread_sigmask(SIG_BLOCK,&s,0);for(int j=0;j<N;j++){a[j].i=i;pthread_create(t+j,0,run,a+j);}
  usleep(40000);for(int k=0;k<2;k++){for(int j=0;j<N;j++)if(!__atomic_load_n(&a[j].dn,5))pthread_kill(t[j],SIGUSR1);usleep(10000);}
  usleep(900000);/* unblock what restarted */
  char o[4096]="";int n=0,left=0;long lr=0;int le=0,cnt=0;
  for(int j=0;j<N;j++)if(!a[j].dn)left++;
  /* tally */struct{long r;int e;int c;}q[20]={0};int m=0;for(int j=0;j<N;j++)if(a[j].dn){int k=0;for(;k<m;k++)if(q[k].r==a[j].r&&q[k].e==(a[j].r==0?0:a[j].e))break;if(k==m&&m<19){q[m].r=a[j].r;q[m].e=a[j].r==0?0:a[j].e;m++;}q[k].c++;}
  for(int k=0;k<m;k++)for(int l=k+1;l<m;l++)if(q[l].c>q[k].c){__typeof__(q[0])x=q[k];q[k]=q[l];q[l]=x;}
  printf("%-9s waiting %d",O[i].n,left);for(int k=0;k<m;k++)printf(" | r=%ld e=%s x%d",q[k].r,q[k].e?strerror(q[k].e):"0",q[k].c);puts("");fflush(0);_exit(0);}
  int st;waitpid(p,&st,0);if(st)printf("%-9s STATUS %x\n",O[i].n,st);}
}
