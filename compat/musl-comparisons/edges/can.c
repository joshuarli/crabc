#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <semaphore.h>
#include <termios.h>
#include <spawn.h>
#include <time.h>
#include <netdb.h>
#include <aio.h>
#include <mqueue.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/uio.h>
#include <sys/msg.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <threads.h>
#include <stdatomic.h>
/* one cancel request against each call: blocked, pending at entry, disabled, async. prints cleanup order, errno, fds */
static int p[2],sv[2],full[2],ls,ep; static sem_t sem; static pthread_mutex_t m=PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t c=PTHREAD_COND_INITIALIZER; static pthread_t other; static FILE*pf; static pid_t kid; static mqd_t q; static char big[1<<20];
static struct sockaddr_un sa; static atomic_int inside; static int which,mode; static char out[300];
static struct timespec far={30,0};
static void*sleeper(void*a){sleep(30);return 0;}
#define CALLS \
X(read(p[0],big,1)) X(readv(p[0],&(struct iovec){big,1},1)) X(write(full[1],big,1<<20)) X(writev(full[1],&(struct iovec){big,1<<20},1)) X(recv(sv[0],big,1,0)) X(recvfrom(sv[0],big,1,0,0,0)) X(recvmsg(sv[0],&(struct msghdr){0},0)) \
X(accept(ls,0,0)) X(accept4(ls,0,0,0)) X(poll(0,0,30000)) X(ppoll(0,0,&far,0)) X(select(0,0,0,0,&(struct timeval){30,0})) X(pselect(0,0,0,0,&far,0)) X(epoll_wait(ep,&(struct epoll_event){0},1,30000)) X(epoll_pwait(ep,&(struct epoll_event){0},1,30000,0)) \
X(sleep(30)) X(usleep(900000)) X(nanosleep(&far,0)) X(clock_nanosleep(CLOCK_MONOTONIC,0,&far,0)) X(pause()) X(sigsuspend(&(sigset_t){0})) X(sigwait(&(sigset_t){{1<<9}},&(int){0})) X(sigwaitinfo(&(sigset_t){{1<<9}},0)) X(sigtimedwait(&(sigset_t){{1<<9}},0,&far)) \
X(sem_wait(&sem)) X(sem_timedwait(&sem,&(struct timespec){time(0)+30,0})) X(waitpid(kid,0,0)) X(wait(0)) X(waitid(P_PID,kid,&(siginfo_t){0},WEXITED)) X(wait3(0,0,0)) X(wait4(kid,0,0,0)) X(pthread_join(other,0)) X(thrd_sleep(&far,0)) \
X(open("/tmp/fifo",O_RDONLY)) X(openat(AT_FDCWD,"/tmp/fifo",O_RDONLY)) X(!!fopen("/tmp/fifo","r")) X(fgetc(pf)) X(fcntl(p[0],F_SETLKW,&(struct flock){F_WRLCK})) X(mq_receive(q,big,8192,0)) X(mq_timedreceive(q,big,8192,0,&(struct timespec){time(0)+30,0})) X(system("exec sleep 30")) X(tcdrain(0)) \
X(fsync(1)) X(fdatasync(p[0])) X(close(dup(0))) X(printf("")) X(puts("")) X(getpid()) X(malloc(1)!=0) X(pthread_mutex_lock(&m)) X(creat("/tmp/cx",0600)) X(connect(-1,0,0)) X(send(-1,0,0,0)) X(sendto(-1,0,0,0,0,0)) X(sendmsg(-1,0,0)) X(pread(-1,0,0,0)) X(pwrite(-1,0,0,0)) X(msync(0,0,0)) X((pthread_testcancel(),0)) X(sigpause(1<<20)) X(lockf(-1,F_LOCK,0)) X(getaddrinfo("127.0.0.1","80",0,&(struct addrinfo*){0})) X(posix_fallocate(-1,0,1)) X(syncfs(-1)) X(tcsendbreak(0,0)) X(flock(-1,LOCK_EX)) X(access("/",0)) X(stat("/",&(struct stat){0}))
#define X(e) #e,
static const char*names[]={CALLS};
#undef X
static void cl(void*a){char b[40];snprintf(b,40," clean%d(e%d)",(int)(long)a,0);strcat(out,b);}
static pthread_key_t k; static void kd(void*a){strcat(out," tsd");}

#define X(e) case __COUNTER__-BASE: return (int)(e);
enum{BASE=__COUNTER__+1};
static int run(int w){switch(w){CALLS} return -99;}
static void*body(void*a){pthread_setspecific(k,k+0?"x":"y");if(mode==1){pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,0);}if(mode==2)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,0);if(mode==3){pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS,0);}
 int r=-77,e=0,o=0;pthread_cleanup_push(cl,(void*)1L);pthread_cleanup_push(cl,(void*)2L);
 inside=1; if(mode==1){while(inside!=2)usleep(100);pthread_setcancelstate(PTHREAD_CANCEL_ENABLE,0);}
 errno=0;r=run(which);e=errno;pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&o);
 char b[80];snprintf(b,80," returned %d/%d state %d",r>9?9:r,r<0?e:0,o);strcat(out,b);
 pthread_cleanup_pop(0);pthread_cleanup_pop(0);return (void*)7;}
static int fds(void){int n=0;for(int i=0;i<200;i++)n+=fcntl(i,F_GETFD)>=0;return n;}
int main(int ac,char**av){mode=atoi(av[1]);signal(SIGALRM,SIG_DFL);setvbuf(stdout,0,_IOLBF,4096);mkfifo("/tmp/fifo",0600);
 for(which=0;which<(int)(sizeof names/sizeof*names);which++){fflush(stdout);pid_t pid=fork();if(!pid){alarm(6);
  pipe(p);pipe2(full,O_NONBLOCK);while(write(full[1],big,4096)>0);fcntl(full[1],F_SETFL,0);socketpair(1,1,0,sv);ls=socket(1,1,0);sa.sun_family=1;sprintf(sa.sun_path+1,"c%d",getpid());bind(ls,(void*)&sa,30);listen(ls,1);ep=epoll_create1(0);sem_init(&sem,0,0);pf=fdopen(dup(p[0]),"r");
  if(strstr(names[which],"wait")&&!strstr(names[which],"sig")){kid=fork();if(!kid){sleep(8);_exit(0);}}
  struct mq_attr at={0,1,8192};q=mq_open("/cq",O_CREAT|O_RDWR|O_CLOEXEC,0600,&at);if(strstr(names[which],"F_SETLKW")){int f=open("/tmp/lk",O_CREAT|O_RDWR,0600);dup2(f,p[0]);if(!(kid=fork())){struct flock l={F_WRLCK};fcntl(f,F_SETLK,&l);sleep(6);_exit(0);}usleep(20000);}
  pthread_create(&other,0,sleeper,0);pthread_key_create(&k,kd);int f0=fds();sigset_t s;sigemptyset(&s);sigaddset(&s,10);pthread_sigmask(SIG_BLOCK,&s,0);
  pthread_t t;pthread_create(&t,0,body,0);while(!inside)usleep(100);
  if(mode==1){pthread_cancel(t);inside=2;}else{usleep(mode==2?20000:30000);pthread_cancel(t);}
  void*r=0;struct timespec d;clock_gettime(CLOCK_REALTIME,&d);d.tv_sec+=mode==2?1:3;int j=pthread_timedjoin_np(t,&r,&d);
  dprintf(1,"%s:%s join %d %s fds %+d mutex %d\n",names[which],out,j,j?"-":r==PTHREAD_CANCELED?"canceled":r==(void*)7?"7":"?",fds()-f0,pthread_mutex_trylock(&m));if(kid)kill(kid,9);_exit(0);}
  int st;waitpid(pid,&st,0);if(st)printf("%s: status %x\n",names[which],st);}
 mq_unlink("/cq");}
