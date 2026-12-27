#define _GNU_SOURCE
#include <aio.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <grp.h>
#include <iconv.h>
#include <ifaddrs.h>
#include <langinfo.h>
char*gettext(const char*);char*dgettext(const char*,const char*);char*bindtextdomain(const char*,const char*);
#include <locale.h>
#include <mntent.h>
#include <mqueue.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <pwd.h>
#include <resolv.h>
#include <sched.h>
#include <semaphore.h>
#include <shadow.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/sendfile.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <syslog.h>
#include <termios.h>
#include <threads.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#include <utmpx.h>
#include <wchar.h>
/* each call between two marks, so that the system calls of both libraries can be compared one by one */
static char b[70000];static int fd,sv[2],pp[2];static FILE*f;static void*nop(void*a){return a;}static int cb(const char*p,const struct stat*s,int t){return 0;}static int cbn(const char*p,const struct stat*s,int t,struct FTW*w){return 0;}static int sel(const struct dirent*d){return 1;}static void hd(int s){}
#define L \
X(getpwnam("root")) X(getpwuid(12345)) X(getgrnam("root")) X(getgrgid(4242)) X((setpwent(),getpwent())) X(endpwent()) X((getgrent(),endgrent(),0)) X(getspnam("root")) X(getgrouplist("root",0,(gid_t*)b,(int[]){20})) X(initgroups("root",0)) \
X(getaddrinfo("localhost","http",0,(struct addrinfo**)b)) X(getaddrinfo("nohost.example","80",&(struct addrinfo){.ai_family=AF_INET,.ai_socktype=SOCK_STREAM},(struct addrinfo**)b)) X(getaddrinfo("nohost.example",0,0,(struct addrinfo**)b)) X(getaddrinfo("::1","22",&(struct addrinfo){.ai_flags=AI_NUMERICHOST|AI_ADDRCONFIG},(struct addrinfo**)b)) X(getnameinfo((void*)&(struct sockaddr_in){AF_INET,80,{0x0100007f}},16,b,100,b+200,100,0)) X(res_query("a.example",1,1,(void*)b,512)) X(gethostbyname("localhost")) X(getservbyname("ssh","tcp")) \
X(fopen("/tmp/a","w")) X(fopen("/tmp/a","r")) X(fopen("/tmp/a","a+e")) X(fopen("/tmp/a","wx")) X(fopen("/etc","r")) X(freopen("/tmp/b","w",f)) X(tmpfile()) X(tmpnam(b)) X(tempnam("/tmp","x")) X(mkstemp(strcpy(b,"/tmp/XXXXXX"))) X(mkostemps(strcpy(b,"/tmp/XXXXXXab"),2,O_CLOEXEC|O_APPEND)) X(mkdtemp(strcpy(b,"/tmp/XXXXXX"))) X(fdopen(dup(fd),"a")) X(fclose(fopen("/tmp/a","w"))) X((fputs("x",f),fflush(f))) X((fseek(f,0,SEEK_SET),fgetc(f))) X(fseeko(f,3,SEEK_END)) X(ftell(f)) X(rewind(f)) X(fread(b,1,5000,f)) X(fwrite(b,1,5000,f)) X(fwrite(b,1,500,f)) X(getline(&(char*){0},&(size_t){0},f)) X(setvbuf(f,0,_IONBF,0)) X(fputs("hello",f)) X(fprintf(f,"%d %s",3,"abc")) X(remove("/tmp/a")) X(remove("/tmp/dirx")) X(rename("/tmp/b","/tmp/c")) X(popen("true","re")) X(pclose(popen("exit 2","r"))) X(system("true")) \
X(opendir("/etc")) X(fdopendir(open("/etc",O_RDONLY))) X(scandir("/work/gone",(struct dirent***)b,sel,alphasort)) X(({DIR*d=opendir("/dev");readdir(d);seekdir(d,telldir(d));rewinddir(d);closedir(d);})) X(glob("/etc/pass*",0,0,(glob_t*)memset(b,0,200))) X(ftw("/etc/network",cb,5)) X(nftw("/etc/network",cbn,5,FTW_PHYS|FTW_CHDIR)) X(realpath("/proc/self/../self/fd/..",b)) X(getcwd(b,5000)) X(getcwd(0,0)) X(get_current_dir_name()) \
X(stat("/etc",(void*)b)) X(lstat("/etc",(void*)b)) X(fstat(fd,(void*)b)) X(fstatat(fd,"",(void*)b,AT_EMPTY_PATH)) X(access("/etc",R_OK)) X(faccessat(AT_FDCWD,"/etc",R_OK,AT_EACCESS)) X(euidaccess("/etc",R_OK)) X(chmod("/tmp/c",0600)) X(fchmod(fd,0600)) X(fchmodat(AT_FDCWD,"/tmp/c",0600,AT_SYMLINK_NOFOLLOW)) X(lchmod("/tmp/c",0600)) X(chown("/tmp/c",0,0)) X(lchown("/tmp/c",0,0)) X(fchown(fd,0,0)) X(link("/tmp/c","/tmp/d")) X(symlink("c","/tmp/e")) X(readlink("/tmp/e",b,100)) X(unlink("/tmp/d")) X(mkdir("/tmp/dirx",0700)) X(rmdir("/tmp/dirx")) X(mkfifo("/tmp/ff",0600)) X(mknod("/tmp/fg",S_IFIFO|0600,0)) X(truncate("/tmp/c",10)) X(ftruncate(fd,10)) X(utime("/tmp/c",0)) X(utimes("/tmp/c",(struct timeval[2]){{1,2},{3,4}})) X(futimes(fd,0)) X(lutimes("/tmp/c",0)) X(futimens(fd,0)) X(utimensat(AT_FDCWD,"/tmp/c",0,0)) X(statvfs("/",(void*)b)) X(fstatvfs(fd,(void*)b)) X(pathconf("/",_PC_NAME_MAX)) X(sysconf(_SC_NPROCESSORS_ONLN)) X(sysconf(_SC_NPROCESSORS_CONF)) X(sysconf(_SC_PHYS_PAGES)) X(sysconf(_SC_AVPHYS_PAGES)) X(sysconf(_SC_OPEN_MAX)) X(sysconf(_SC_CHILD_MAX)) X(getdtablesize()) \
X(open("/tmp/c",O_RDWR|O_CLOEXEC)) X(open("/tmp/n1",O_CREAT|O_RDWR,0640)) X(open("/tmp",O_TMPFILE|O_RDWR,0600)) X(creat("/tmp/n2",0600)) X(openat(AT_FDCWD,"/tmp/c",O_RDONLY)) X(dup(fd)) X(dup2(fd,90)) X(dup2(fd,fd)) X(dup3(fd,91,O_CLOEXEC)) X(fcntl(fd,F_GETFL)) X(fcntl(fd,F_SETFL,O_NONBLOCK)) X(fcntl(fd,F_DUPFD_CLOEXEC,100)) X(fcntl(fd,F_GETOWN)) X(fcntl(fd,F_GETLK,&(struct flock){F_RDLCK})) X(flock(fd,LOCK_SH|LOCK_NB)) X(lockf(fd,F_TEST,1)) X(posix_fadvise(fd,0,0,POSIX_FADV_DONTNEED)) X(posix_fallocate(fd,0,10)) X(fallocate(fd,1,0,10)) X(sync()) X(fsync(fd)) X(fdatasync(fd)) X(syncfs(fd)) X(sync_file_range(fd,0,1,2)) X(pread(fd,b,5,0)) X(pwrite(fd,b,5,0)) X(preadv(fd,&(struct iovec){b,3},1,0)) X(pwritev(fd,&(struct iovec){b,3},1,0)) X(sendfile(fd,fd,&(off_t){0},0)) X(copy_file_range(fd,0,fd,0,0,0)) X(lseek(fd,0,SEEK_DATA)) X(isatty(fd)) X(ttyname(0)) \
X(socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0)) X(socketpair(1,1,0,(int*)b)) X(send(sv[0],"a",1,0)) X(recv(sv[1],b,1,0)) X(sendto(sv[0],"a",1,MSG_NOSIGNAL,0,0)) X(recvfrom(sv[1],b,1,MSG_DONTWAIT,0,0)) X(sendmsg(sv[0],&(struct msghdr){0,0,&(struct iovec){"a",1},1},0)) X(recvmsg(sv[1],&(struct msghdr){0,0,&(struct iovec){b,1},1},0)) X(sendmmsg(sv[0],&(struct mmsghdr){{0,0,&(struct iovec){"a",1},1}},1,0)) X(recvmmsg(sv[1],&(struct mmsghdr){{0,0,&(struct iovec){b,1},1}},1,0,&(struct timespec){0,1})) X(shutdown(sv[0],SHUT_WR)) X(setsockopt(sv[0],SOL_SOCKET,SO_RCVTIMEO,&(struct timeval){1,0},sizeof(struct timeval))) X(getsockopt(sv[0],SOL_SOCKET,SO_TYPE,b,&(socklen_t){4})) X(accept4(sv[0],0,0,SOCK_CLOEXEC)) X(getifaddrs((struct ifaddrs**)b)) X(if_nameindex()) X(if_nametoindex("lo")) X(if_indextoname(1,b)) X(sockatmark(sv[0])) \
X(mmap(0,4096,3,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)>0) X(mprotect((void*)((long)b+4095&-4096),4096,3)) X(madvise((void*)((long)b+4095&-4096),4096,MADV_NORMAL)) X(posix_madvise((void*)((long)b+4095&-4096),4096,POSIX_MADV_DONTNEED)) X(mlock(b,1)) X(munlock(b,1)) X(msync((void*)((long)b+4095&-4096),4096,MS_ASYNC)) X(shm_open("/sh1",O_CREAT|O_RDWR,0600)) X(shm_unlink("/sh1")) X(sem_open("/se1",O_CREAT,0600,1)) X(sem_open("/se1",0)) X(sem_unlink("/se1")) X(mq_open("/mq1",O_CREAT|O_RDWR,0600,0)) X(mq_unlink("/mq1")) X(ftok("/etc",1)) X(shmget(IPC_PRIVATE,4096,0600)) X(semget(IPC_PRIVATE,1,0600)) X(msgget(IPC_PRIVATE,0600)) \
X(sigaction(SIGUSR1,&(struct sigaction){.sa_handler=hd,.sa_flags=SA_RESTART},0)) X(signal(SIGUSR2,hd)) X(siginterrupt(SIGUSR2,1)) X(sigprocmask(SIG_BLOCK,&(sigset_t){{4}},0)) X(sigpending((void*)b)) X(kill(getpid(),0)) X(raise(SIGUSR2)) X(sigqueue(getpid(),SIGUSR2,(union sigval){1})) X(pthread_kill(pthread_self(),SIGUSR2)) X(alarm(100)) X(alarm(0)) X(ualarm(900000,0)) X(setitimer(ITIMER_REAL,&(struct itimerval){{0}},0)) X(timer_create(CLOCK_MONOTONIC,&(struct sigevent){.sigev_notify=SIGEV_SIGNAL,.sigev_signo=10},(void*)b)) X(timer_settime(*(timer_t*)b,0,&(struct itimerspec){{0},{0,0}},0)) X(sigtimedwait(&(sigset_t){{1<<9}},0,&(struct timespec){0,1})) X(signalfd(-1,&(sigset_t){{4}},SFD_CLOEXEC)) X(killpg(getpgrp(),0)) \
X(usleep(1)) X(sleep(0)) X(nanosleep(&(struct timespec){0,1},0)) X(clock_nanosleep(CLOCK_REALTIME,0,&(struct timespec){0,1},0)) X(time(0)) X(gettimeofday((void*)b,0)) X(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,(void*)b)) X(clock_getres(CLOCK_MONOTONIC,(void*)b)) X(clock()) X(times((void*)b)) X(getrusage(RUSAGE_SELF,(void*)b)) X(getitimer(ITIMER_REAL,(void*)b)) X(localtime(&(time_t){0})) X(({setenv("TZ","Europe/Paris",1);tzset();0;})) X(({setenv("TZ",":/etc/localtime",1);tzset();0;})) \
X(poll(0,0,1)) X(ppoll(0,0,&(struct timespec){0,1},0)) X(select(0,0,0,0,&(struct timeval){0,1})) X(pselect(0,0,0,0,&(struct timespec){0,1},&(sigset_t){0})) X(epoll_create(1)) X(epoll_create1(EPOLL_CLOEXEC)) X(epoll_wait(fd,(void*)b,1,0)) X(epoll_pwait(fd,(void*)b,1,0,0)) X(eventfd(0,EFD_CLOEXEC)) X(inotify_init()) X(inotify_init1(IN_CLOEXEC)) X(timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC)) X(pipe((int*)b)) X(pipe2((int*)b,O_CLOEXEC)) \
X(({pthread_t t;pthread_create(&t,0,nop,0);pthread_join(t,0);})) X(({pthread_t t;pthread_attr_t a;pthread_attr_init(&a);pthread_attr_setstacksize(&a,1<<20);pthread_attr_setguardsize(&a,65536);pthread_create(&t,&a,nop,0);pthread_join(t,0);})) X(({pthread_t t;pthread_create(&t,0,nop,0);pthread_detach(t);usleep(3000);})) X(pthread_getattr_np(pthread_self(),(void*)b)) X(pthread_setname_np(pthread_self(),"nm")) X(pthread_getname_np(pthread_self(),b,16)) X(pthread_setschedparam(pthread_self(),SCHED_OTHER,&(struct sched_param){0})) X(pthread_getschedparam(pthread_self(),(int*)b,(void*)(b+8))) X(pthread_getaffinity_np(pthread_self(),128,(void*)b)) X(sched_getaffinity(0,128,(void*)b)) X(sched_yield()) X(sched_getcpu()) X(sched_getparam(0,(void*)b)) X(getpriority(PRIO_PROCESS,0)) X(nice(0)) X(pthread_getcpuclockid(pthread_self(),(void*)b)) \
X(({pid_t p=fork();if(!p)_exit(0);waitpid(p,0,0);})) X(({pid_t p=vfork();if(!p)_exit(0);waitpid(p,0,0);})) X(({pid_t p;char*a[]={"true",0};posix_spawn(&p,"/bin/true",0,0,a,0);waitpid(p,0,0);})) X(({pid_t p;char*a[]={"true",0};posix_spawnp(&p,"true",0,0,a,0);waitpid(p,0,0);})) X(({pid_t p=fork();if(!p){execlp("true","true",(char*)0);_exit(1);}waitpid(p,0,0);})) X(waitid(P_ALL,0,(void*)b,WEXITED|WNOHANG)) X(wait4(-1,0,WNOHANG,0)) X(getpid()) X(gettid()) X(getppid()) X(getsid(0)) X(setpgid(0,0)) X(getpgrp()) X(getlogin()) X(getresuid((void*)b,(void*)b,(void*)b)) X(setresuid(0,0,0)) X(setuid(0)) X(seteuid(0)) X(setgroups(0,0)) X(getgroups(0,0)) X(getrlimit(RLIMIT_NOFILE,(void*)b)) X(setrlimit(RLIMIT_CORE,&(struct rlimit){0,0})) X(prlimit(0,RLIMIT_NOFILE,0,(void*)b)) X(gethostname(b,100)) X(uname((void*)b)) X(getdomainname(b,100)) X(sethostname("x",-1)) X(getrandom(b,10,0)) X(getentropy(b,10)) X(getloadavg((double*)b,3)) X(umask(022)) X(gethostid()) \
X(openpty((int*)b,(int*)b+1,0,0,0)) X(posix_openpt(O_RDWR|O_NOCTTY)) X(({int m=posix_openpt(O_RDWR|O_CLOEXEC|O_NOCTTY);grantpt(m);unlockpt(m);ptsname(m);})) X(tcgetattr(0,(void*)b)) X(tcgetpgrp(0)) X(ctermid(b)) X(openlog("t",LOG_PID|LOG_NDELAY,LOG_USER)) X(syslog(LOG_INFO,"m")) X(closelog()) X(setlocale(LC_ALL,"")) X(setlocale(LC_ALL,"de_DE.UTF-8")) X(({setenv("LANGUAGE","de",1);bindtextdomain("dom","/usr/share/locale");gettext("x");0;})) X(dgettext("dom","x")) X(dlopen("libz.so.1",RTLD_NOW)) X(dlopen("libnone.so",RTLD_NOW)) X(iconv_open("UTF-8","UTF-16")) X(malloc(300000)>0) X(getmntent(setmntent("/proc/mounts","r"))) X(getutxent()) X(getusershell()) X(getxattr("/etc","user.a",b,10)) X(daemon(1,1)) 
#define X(e) {#e,({void z(void){(void)(e);}z;})},
int main(int ac,char**av){alarm(60);f=fopen("/tmp/f0","w+e");fd=open("/tmp/f1",O_RDWR|O_CREAT,0600);socketpair(1,1,0,sv);pipe(pp);mkdir("/tmp/dirx",0700);setenv("PATH","/usr/bin:/bin",1);
#undef X
#define X(e) write(-7,#e,sizeof #e-1);(void)(e);
 L
 write(-7,"END",3);return 0;}
