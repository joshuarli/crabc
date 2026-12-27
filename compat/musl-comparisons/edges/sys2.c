#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <pty.h>
#include <utmp.h>
#include <termios.h>
#include <syslog.h>
#include <poll.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/statvfs.h>
#include <sys/resource.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/file.h>
#include <sys/xattr.h>
#include <sys/inotify.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <time.h>
#define E(x) ({errno=0;long r_=(long)(x);printf(" %s=%ld/%d",#x,r_,r_<0?errno:0);r_;})
static void rdall(int f,const char*t){char b[4000];int n=0,r;struct pollfd p={f,POLLIN};while(poll(&p,1,200)>0&&(r=read(f,b+n,3999-n))>0)n+=r;printf("%s[",t);for(int i=0;i<n;i++)if(b[i]<32)printf("\\%d",b[i]);else putchar(b[i]);puts("]");}
int main(int c,char**v){setvbuf(stdout,0,_IOLBF,0);
 for(int i=-1;i<260;i++){errno=0;long r=sysconf(i);if(i!=_SC_AVPHYS_PAGES&&(r!=-1||errno!=EINVAL))printf("sc%d=%ld/%d ",i,r,errno);}puts("");
 for(int i=-1;i<25;i++){errno=0;long r=pathconf("/tmp",i);printf("pc%d=%ld/%d ",i,r,errno);r=fpathconf(0,i);}puts("");for(int i=-1;i<1200;i++){char b[200]="";errno=0;size_t r=confstr(i,b,20);if(r||errno!=EINVAL)printf("cs%d=%zu/%s ",i,r,b);}puts("");
 int m,s;char nm[60];struct winsize w={24,80,1,2},w2={0};struct termios t,u;printf("openpty %d",openpty(&m,&s,nm,0,&w));ioctl(s,TIOCGWINSZ,&w2);printf(" %d,%d tty %d same %d",w2.ws_row,w2.ws_col,isatty(s),!strcmp(ttyname(s),nm));E(tcgetattr(s,&t));printf(" if%x of%x cf%x lf%x cc%d,%d sp%u,%u",t.c_iflag,t.c_oflag,t.c_cflag,t.c_lflag,t.c_cc[VMIN],t.c_cc[VINTR],cfgetispeed(&t),cfgetospeed(&t));puts("");
 E(cfsetispeed(&t,B9600));E(cfsetospeed(&t,B115200));E(cfsetospeed(&t,12345));E(cfsetispeed(&t,B0));E(cfsetspeed(&t,B38400));E(tcsetattr(s,TCSADRAIN,&t));E(tcsetattr(s,99,&t));E(tcflush(s,TCIOFLUSH));E(tcflow(s,TCOON));E(tcdrain(s));E(tcsendbreak(s,0));E(tcgetpgrp(s));E(tcgetsid(s)<=0);E(tcgetattr(0,&u));puts("");
 cfmakeraw(&t);printf("raw %x %x %x %x %d %d\n",t.c_iflag,t.c_oflag,t.c_cflag,t.c_lflag,t.c_cc[VMIN],t.c_cc[VTIME]);
 pid_t p=forkpty(&m,nm,0,&w);if(!p){char b[50];printf("in child tty %d pg %d sid %d\n",isatty(0)&&isatty(1),tcgetpgrp(0)==getpid(),getsid(0)==getpid());FILE*f=fopen("/dev/tty","r+");printf("ctty %d %s\n",f!=0,ctermid(0));fgets(b,50,stdin);printf("got %s",b);fflush(stdout);char*g=ttyname(0);printf("%d\n",g&&!strcmp(g,nm));exit(3);}usleep(100000);write(m,"hello\n",6);rdall(m,"pty ");int st;waitpid(p,&st,0);printf("st %x\n",st);
 {unlink("/dev/log");int l=socket(AF_UNIX,SOCK_DGRAM,0);struct sockaddr_un a={AF_UNIX,"/dev/log"};bind(l,(void*)&a,sizeof a);errno=EPERM;syslog(LOG_ERR,"plain %m %d",5);openlog("me",LOG_PID|LOG_PERROR,LOG_LOCAL3);dup2(1,2);setlogmask(LOG_UPTO(LOG_NOTICE));syslog(LOG_INFO,"no");syslog(LOG_NOTICE,"yes\n");syslog(LOG_KERN|LOG_ALERT,"%s","al");openlog(0,LOG_NDELAY|LOG_CONS,0);syslog(77777,"odd");char big[3000];memset(big,'b',2999);big[2999]=0;syslog(LOG_ERR,"%s",big);closelog();for(int i=0;i<6;i++){char b[4000];int n=recv(l,b,3999,MSG_DONTWAIT);if(n<0){printf("log end %d\n",errno);break;}b[n]=0;char*q=b;/* drop time */char*g=strchr(b,'>');if(g&&strlen(g)>16)memset(g+1,'T',15);char*z=strchr(b,'[');if(z){while(z[1]>='0'&&z[1]<='9')memmove(z+1,z+2,strlen(z+1));}printf("log %d {%.120s}%d\n",n>100?n:0,b,b[strlen(b)-1]);}unlink("/dev/log");}
 {int s2=socket(AF_INET,SOCK_DGRAM,0);struct ifreq ir={.ifr_name="lo"};ioctl(s2,SIOCGIFFLAGS,&ir);ir.ifr_flags|=IFF_UP;ioctl(s2,SIOCSIFFLAGS,&ir);struct ifaddrs*a,*q;int n=0;printf("ifa %d",getifaddrs(&a));for(q=a;q;q=q->ifa_next){char b[50]="";if(q->ifa_addr&&q->ifa_addr->sa_family==AF_INET)inet_ntop(2,&((struct sockaddr_in*)q->ifa_addr)->sin_addr,b,50);printf(" %s %x %d %s m%d b%d",q->ifa_name,q->ifa_flags,q->ifa_addr?q->ifa_addr->sa_family:-1,b,q->ifa_netmask!=0,q->ifa_ifu.ifu_broadaddr!=0);}freeifaddrs(a);struct if_nameindex*x=if_nameindex();for(int i=0;x[i].if_index;i++)printf(" %d:%s",x[i].if_index,x[i].if_name);if_freenameindex(x);char b[20];E(if_nametoindex("lo"));E(if_nametoindex("nope"));E(if_indextoname(1,b)!=0);E(if_indextoname(99,b)!=0);puts("");}
 {int sv[2];socketpair(AF_UNIX,SOCK_STREAM,0,sv);int on=1;setsockopt(sv[1],SOL_SOCKET,SO_PASSCRED,&on,4);char cb[200]={0};struct iovec v={"abc",3};struct msghdr h={0};h.msg_iov=&v;h.msg_iovlen=1;h.msg_control=cb;h.msg_controllen=CMSG_SPACE(12);struct cmsghdr*k=CMSG_FIRSTHDR(&h);k->cmsg_level=SOL_SOCKET;k->cmsg_type=SCM_RIGHTS;k->cmsg_len=CMSG_LEN(12);int fs[3]={0,1,2};memcpy(CMSG_DATA(k),fs,12);E(sendmsg(sv[0],&h,0));char d[20],cc[300];v=(struct iovec){d,20};h.msg_control=cc;h.msg_controllen=300;E(recvmsg(sv[1],&h,MSG_CMSG_CLOEXEC));for(k=CMSG_FIRSTHDR(&h);k;k=CMSG_NXTHDR(&h,k))printf(" cm%d,%zu",k->cmsg_type,k->cmsg_len);printf(" fl%x",h.msg_flags);struct mmsghdr mm[3]={0};struct iovec iv[3];for(int i=0;i<3;i++){iv[i]=(struct iovec){"xyz",i+1};mm[i].msg_hdr.msg_iov=iv+i;mm[i].msg_hdr.msg_iovlen=1;}E(sendmmsg(sv[0],mm,3,0));printf(" %d%d%d",mm[0].msg_len,mm[1].msg_len,mm[2].msg_len);E(shutdown(sv[0],SHUT_WR));E(shutdown(sv[0],9));struct linger lg={1,2};socklen_t ln=sizeof lg;E(setsockopt(sv[0],SOL_SOCKET,SO_LINGER,&lg,sizeof lg));E(getsockopt(sv[0],SOL_SOCKET,SO_LINGER,&lg,&ln));struct timeval tv={1,500000};E(setsockopt(sv[0],SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv));tv.tv_sec=0;ln=sizeof tv;E(getsockopt(sv[0],SOL_SOCKET,SO_RCVTIMEO,&tv,&ln));printf(" %ld.%ld %d",(long)tv.tv_sec,(long)tv.tv_usec,ln);E(sockatmark(sv[0]));puts("");}
 {mkdir("/tmp/xx",0750);chdir("/tmp/xx");int f=open("f",O_CREAT|O_RDWR,0640);E(posix_fallocate(f,0,5000));E(posix_fallocate(f,-1,5));E(posix_fadvise(f,0,0,3));E(posix_fadvise(f,0,0,99));E(lockf(f,F_TLOCK,10));E(lockf(f,F_TEST,10));E(lockf(f,9,10));E(flock(f,LOCK_SH));E(ftruncate(f,-1));E(truncate("f",10));E(link("f","g"));E(symlink("f","l"));char b[50];E(readlink("l",b,50));E(readlink("f",b,50));E(rename("g","h"));E(renameat2(AT_FDCWD,"h",AT_FDCWD,"f",RENAME_NOREPLACE));E(access("f",X_OK));E(faccessat(AT_FDCWD,"f",R_OK,AT_EACCESS));E(faccessat(AT_FDCWD,"l",R_OK,AT_SYMLINK_NOFOLLOW));E(eaccess("f",9));E(euidaccess("nope",0));puts("");
  struct stat sb;E(fstatat(AT_FDCWD,"l",&sb,AT_SYMLINK_NOFOLLOW));printf(" %o",sb.st_mode);struct timespec ts[2]={{5,6},{7,8}};E(utimensat(AT_FDCWD,"f",ts,0));stat("f",&sb);printf(" %ld.%ld %ld.%ld",(long)sb.st_atim.tv_sec,sb.st_atim.tv_nsec,(long)sb.st_mtim.tv_sec,sb.st_mtim.tv_nsec);ts[0].tv_nsec=UTIME_OMIT;ts[1].tv_nsec=5000000000;E(futimens(f,ts));E(fchmodat(AT_FDCWD,"l",0600,AT_SYMLINK_NOFOLLOW));E(fchmodat(AT_FDCWD,"f",0600,99));E(lchmod("l",0600));E(fchownat(AT_FDCWD,"l",1,2,AT_SYMLINK_NOFOLLOW));E(mkfifo("p",0600));E(mknod("n",S_IFREG|0600,0));E(rmdir("."));E(rmdir("/tmp/xx/.."));E(unlink("/tmp/xx"));E(remove("p"));E(remove("nope"));E(setxattr("f","user.a","b",1,0));E(getxattr("f","user.a",b,50));struct statvfs vf;E(statvfs("/tmp",&vf));printf(" %lu %lu %lu",vf.f_bsize,vf.f_frsize,vf.f_namemax);struct iovec iv[2]={{"ab",2},{"cde",3}};E(pwritev(f,iv,2,3));E(preadv(f,(struct iovec[]){{b,10}},1,2));E(pwrite(f,"q",1,-1));E(lseek(f,-1,SEEK_SET));E(lseek(f,0,SEEK_HOLE));E(copy_file_range(f,0,f,0,0,0));E(sync_file_range(f,0,0,0));E(syncfs(f));E(fdatasync(99));puts("");
  char cw[300];E(getcwd(cw,5)!=0);printf("%d",errno);E(getcwd(0,0)!=0);char*g=get_current_dir_name();printf(" %s",g);rmdir("/tmp/xx/d");mkdir("d",0700);chdir("d");rmdir("../d");E(getcwd(cw,300)!=0);printf(" %d",errno);E(chdir("/"));E(chroot("/nope"));E(umask(077));E(umask(022));puts("");}
 {struct rlimit r;for(int i=0;i<17;i++){int q=getrlimit(i,&r);printf(" %d:%d",i,q);if(!q&&(i==3||i==7))printf("(%ld)",(long)r.rlim_cur);}r=(struct rlimit){5,4};E(setrlimit(RLIMIT_CORE,&r));E(getpriority(PRIO_PROCESS,0));E(setpriority(PRIO_PROCESS,0,5));E(nice(3));E(getpriority(PRIO_PROCESS,0));E(getpriority(9,0));struct rusage u2;E(getrusage(RUSAGE_THREAD,&u2));E(getrusage(9,&u2));E(sched_get_priority_max(SCHED_FIFO));E(sched_get_priority_max(99));cpu_set_t cs;CPU_ZERO(&cs);E(sched_getaffinity(0,sizeof cs,&cs));printf(" %d",CPU_COUNT(&cs)>0);E(sched_getcpu()>=0);E(getlogin()!=0);E(getlogin_r(nm,1));E(gethostname(nm,1));E(gethostid());E(getpgid(99999));E(setpgid(0,99999));E(getsid(99999));E(vhangup()*0);E(issetugid());E(getentropy(nm,300));E(getentropy(nm,20));E(getdtablesize());E(getpagesize());puts("");}
 {int q=inotify_init1(IN_NONBLOCK);E(inotify_add_watch(q,"/tmp",IN_CREATE));close(open("/tmp/inx",O_CREAT,0600));char b[400];int n=read(q,b,400);struct inotify_event*e=(void*)b;printf(" in %d %x %s",n,e->mask,e->name);int ef=eventfd(3,EFD_SEMAPHORE);eventfd_t x=0;E(eventfd_read(ef,&x));printf(" %ld",(long)x);E(eventfd_write(ef,-1));int ep=epoll_create(1);struct epoll_event ev={EPOLLIN,{.u64=0x123456789abcdefull}};E(epoll_ctl(ep,1,ef,&ev));E(epoll_ctl(ep,1,ef,&ev));struct epoll_event o={0};E(epoll_pwait(ep,&o,1,10,0));printf(" %x %llx",o.events,(long long)o.data.u64);E(epoll_wait(ep,&o,0,0));E(epoll_create(0));puts("");}
}
