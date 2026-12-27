#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <aio.h>
#include <pty.h>
#include <utmp.h>
#include <fcntl.h>
#include <unistd.h>
#include <termios.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <mntent.h>
#include <signal.h>
#include <pthread.h>
#include <semaphore.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/sendfile.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/times.h>
#include <spawn.h>
#include <ucontext.h>
#include <setjmp.h>
#include <err.h>
#include <glob.h>
#include <grp.h>
#include <pwd.h>
#include <libgen.h>
#include <langinfo.h>
#include <locale.h>
#include <time.h>
#include <sys/file.h>
#define P(e) do{errno=0;long r_=(long)(e);int e_=errno;printf("%d %s = %ld e%d\n",__LINE__,#e,r_,r_<0?e_:0);}while(0)
static sem_t sm;static void nt(union sigval v){printf("notify %d\n",v.sival_int);sem_post(&sm);}
static volatile int got;static void sh(int s,siginfo_t*i,void*c){got=i->si_value.sival_int+(i->si_code==SI_ASYNCIO?1000:0);}
int main(int ac,char**av){setvbuf(stdout,0,_IONBF,0);chdir("/tmp");sem_init(&sm,0,0);
int fd=open("aiof",O_RDWR|O_CREAT|O_TRUNC,0600);char b[8][16];struct aiocb cb[8];memset(cb,0,sizeof cb);
for(int i=0;i<8;i++){sprintf(b[i],"block%02d--------",i);cb[i].aio_fildes=fd;cb[i].aio_buf=b[i];cb[i].aio_nbytes=16;cb[i].aio_offset=16*i;P(aio_write(&cb[i]));}
for(int i=0;i<8;i++){const struct aiocb*l[1]={&cb[i]};while(aio_error(&cb[i])==EINPROGRESS)aio_suspend(l,1,0);P(aio_error(&cb[i]));P(aio_return(&cb[i]));}
struct aiocb*L[8];for(int i=0;i<8;i++){memset(b[i],0,16);cb[i].aio_lio_opcode=i%3?LIO_READ:LIO_NOP;L[i]=&cb[i];}P(lio_listio(LIO_WAIT,L,8,0));for(int i=0;i<8;i++)printf("%.16s|",b[i]);puts("");
struct sigevent se={0};se.sigev_notify=SIGEV_THREAD;se.sigev_notify_function=nt;se.sigev_value.sival_int=7;P(lio_listio(LIO_NOWAIT,L,8,&se));sem_wait(&sm);
struct sigaction sa={0};sa.sa_sigaction=sh;sa.sa_flags=SA_SIGINFO;sigaction(SIGUSR1,&sa,0);cb[0].aio_sigevent.sigev_notify=SIGEV_SIGNAL;cb[0].aio_sigevent.sigev_signo=SIGUSR1;cb[0].aio_sigevent.sigev_value.sival_int=5;P(aio_read(&cb[0]));for(int i=0;i<200&&!got;i++)usleep(5000);printf("sig %d\n",got);
P(aio_fsync(O_SYNC,&cb[1]));while(aio_error(&cb[1])==EINPROGRESS)usleep(1000);P(aio_return(&cb[1]));P(aio_cancel(fd,0));P(aio_fsync(77,&cb[2]));cb[3].aio_fildes=99;P(aio_read(&cb[3]));while(aio_error(&cb[3])==EINPROGRESS)usleep(1000);P(aio_error(&cb[3]));P(aio_return(&cb[3]));cb[4].aio_offset=-5;P(aio_read(&cb[4]));while(aio_error(&cb[4])==EINPROGRESS)usleep(1000);P(aio_error(&cb[4]));P(lio_listio(99,L,8,0));P(lio_listio(LIO_WAIT,L,-1,0));
int m,s;char nm[64];struct winsize w={33,99,1,2};struct termios t;P(openpty(&m,&s,nm,0,&w));P(isatty(s));P(tcgetattr(s,&t));printf("%x %x %x %x\n",t.c_iflag,t.c_oflag,t.c_cflag,t.c_lflag);cfmakeraw(&t);P(tcsetattr(s,TCSANOW,&t));struct winsize q;ioctl(s,TIOCGWINSZ,&q);printf("%d %d\n",q.ws_row,q.ws_col);P(ttyname_r(m,nm,64));P(ptsname_r(m,nm,3));P(grantpt(m));P(unlockpt(m));P(tcsendbreak(s,0));P(tcgetsid(s));P(tcgetwinsize(s,&q));
pid_t p=forkpty(&m,0,&t,&w);if(!p){printf("in child sid %d tty %d\n",getsid(0)==getpid(),isatty(0));write(1,"x\n",2);_exit(3);}char rb[200];int n=0,k;while((k=read(m,rb+n,199-n))>0)n+=k;rb[n]=0;printf("[%s]\n",rb);int st;waitpid(p,&st,0);printf("%x\n",st);
FILE*f=setmntent("/tmp/mt","w+");struct mntent me={"dev a","/m\tx","ext\\4","rw,no=3",1,2},*g;P(addmntent(f,&me));P(addmntent(f,&me));fputs("# c\n\n  a b c\nlast /x y ro 1\n",f);rewind(f);while((g=getmntent(f)))printf("<%s|%s|%s|%s|%d|%d>%s\n",g->mnt_fsname,g->mnt_dir,g->mnt_type,g->mnt_opts,g->mnt_freq,g->mnt_passno,hasmntopt(g,"no")?hasmntopt(g,"no"):"-");P(endmntent(f));
struct iovec v[2]={{b[0],3},{b[1],3}};P(pwritev(fd,v,2,500));P(preadv(fd,v,2,500));P(preadv2(fd,v,2,500,0));P(pwritev2(fd,v,2,500,999999));P(posix_fallocate(fd,0,100));P(posix_fallocate(fd,-1,100));P(posix_fadvise(fd,0,0,99));P(fallocate(fd,1,0,99));P(copy_file_range(fd,0,fd,0,5,0));P(setxattr("aiof","user.a","1",1,0));P(getxattr("aiof","user.a",b[0],16));P(listxattr("aiof",0,0));P(lockf(fd,F_LOCK,10));P(lockf(fd,F_TEST,10));P(lockf(fd,77,10));P(flock(fd,LOCK_EX|LOCK_NB));
P(eventfd(3,EFD_NONBLOCK));P(eventfd_write(9,2));char gr[300];P(getentropy(gr,257));P(getentropy(gr,256));P(getrandom(gr,300,0));P(mlockall(99));P(madvise((void*)1,4096,3));P(posix_madvise((void*)1,4096,3));P(memfd_create("x",0));P(mremap((void*)1,1,1,0));
sigjmp_buf j;volatile int c=0;sigset_t ss;sigemptyset(&ss);sigaddset(&ss,SIGUSR2);if(!sigsetjmp(j,1)){sigprocmask(SIG_BLOCK,&ss,0);siglongjmp(j,0);}sigprocmask(0,0,&ss);printf("mask %d\n",sigismember(&ss,SIGUSR2));
for(int i=0;i<0x3000F;i++){char*x=nl_langinfo(i);if(*x)printf("%x=%s;",i,x);}puts("");struct lconv*lc=localeconv();printf("%s|%s|%d\n",lc->decimal_point,lc->int_curr_symbol,lc->frac_digits);
for(int i=0;i<140;i++){printf("%d:%s;",i,strerror(i));}puts("");for(int i=0;i<66;i++)printf("%d:%s;",i,strsignal(i));puts("");for(int i=0;i<320;i++){errno=0;long x=sysconf(i);if(i!=84&&i!=83&&i!=85&&i!=86&&x!=-1)printf("%d:%ld;",i,x);else if(errno)printf("");}puts("");for(int i=0;i<1200;i++){char cs[99]="";errno=0;size_t x=confstr(i,cs,99);if(x)printf("%d:%zu%s;",i,x,cs);}puts("");for(int i=-1;i<30;i++){errno=0;long x=pathconf("/",i);printf("%d:%ld/%d;",i,x,errno);}puts("");
P(system(0));P(nice(100)>0);P(getpriority(9,9));P(setpriority(0,0,5));P(getpriority(0,0));}
