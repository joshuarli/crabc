// lk SECONDS: repeat each operation, print memory, threads, fds and maps after a fifth and at the end
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <semaphore.h>
#include <unistd.h>
#include <dlfcn.h>
#include <regex.h>
#include <glob.h>
#include <wordexp.h>
#include <ftw.h>
#include <dirent.h>
#include <netdb.h>
#include <pwd.h>
#include <grp.h>
#include <iconv.h>
#include <locale.h>
#include <wchar.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <threads.h>
#include <syslog.h>
#include <mqueue.h>
#include <aio.h>
#include <search.h>
#include <fcntl.h>
#include <utmpx.h>
#include <mntent.h>
char*gettext(const char*),*textdomain(const char*),*bindtextdomain(const char*,const char*);
extern char**environ;
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static long rss(){char b[256];long p=0,q=0;int f=open("/proc/self/statm",0);int n=read(f,b,255);close(f);b[n]=0;sscanf(b,"%*d %ld %ld",&p,&q);return (p-q)*4;}
static int fds(){int n=0;DIR*d=opendir("/proc/self/fd");while(readdir(d))n++;closedir(d);return n-3;}
static int maps(){int n=0,c;FILE*f=fopen("/proc/self/maps","r");while((c=getc(f))!=EOF)n+=c=='\n';fclose(f);return n;}
static void*nop(void*a){return a;}
static pthread_key_t K;static void*tsd(void*a){pthread_setspecific(K,malloc(100));char*p=malloc(70000);p[0]=1;free(p);return 0;}
static void o_thread(){pthread_t t;pthread_create(&t,0,nop,0);pthread_join(t,0);}
static void o_tsd(){pthread_t t;pthread_create(&t,0,tsd,0);pthread_join(t,0);}
static void o_detach(){pthread_t t;pthread_attr_t a;pthread_attr_init(&a);pthread_attr_setdetachstate(&a,1);if(pthread_create(&t,&a,tsd,0))usleep(1000);pthread_attr_destroy(&a);}
static void*slp(void*a){pause();return 0;}
static void o_cancel(){pthread_t t;pthread_create(&t,0,slp,0);pthread_cancel(t);pthread_join(t,0);}
static int cthr(void*a){return 0;}static void o_c11(){thrd_t t;thrd_create(&t,cthr,0);thrd_join(t,0);}
static void*rem(void*a){free(a);return 0;}static void o_remote(){pthread_t t;pthread_create(&t,0,rem,malloc(200000));pthread_join(t,0);}
static void o_fork(){pid_t p=fork();if(!p)_exit(0);waitpid(p,0,0);}
static void o_vfork(){pid_t p=vfork();if(!p)_exit(0);waitpid(p,0,0);}
static void o_spawn(){pid_t p;char*a[]={"true",0};posix_spawnp(&p,"/bin/true",0,0,a,environ);waitpid(p,0,0);}
static void o_popen(){FILE*f=popen(":","r");getc(f);pclose(f);}
static void o_system(){if(system(":"))abort();}
static void o_dl(){void*h=dlopen("libz.so.1",RTLD_NOW);if(!h){puts(dlerror());abort();}dlsym(h,"inflate");dlclose(h);}
static void o_dlerr(){if(dlopen("libnone.so.9",RTLD_NOW))abort();dlerror();dlsym(RTLD_DEFAULT,"none_such");dlerror();}
static void o_dlthr(){pthread_t t;pthread_create(&t,0,(void*(*)(void*))(void*)dlerror,0);dlopen("libnone.so",1);pthread_join(t,0);}
static void o_regex(){regex_t r;regcomp(&r,"(a|b)*c[[:digit:]]+x{2,5}",REG_EXTENDED);regmatch_t m[3];regexec(&r,"ababc12xxx",3,m,0);regfree(&r);regcomp(&r,"(a",REG_EXTENDED);}
static void o_glob(){glob_t g;glob("/usr/bin/a*",0,0,&g);globfree(&g);}
static int fn(const char*a,const struct stat*b,int c,struct FTW*d){return 0;}static void o_nftw(){nftw("/etc",fn,10,FTW_PHYS);}
static void o_scan(){struct dirent**n;int c=scandir("/etc",&n,0,alphasort);while(c-->0)free(n[c]);free(n);}
static void o_gai(){struct addrinfo*a=0,h={.ai_family=AF_UNSPEC};if(!getaddrinfo("localhost","80",&h,&a))freeaddrinfo(a);getaddrinfo("no such","1",&h,&a);}
static void o_ghbn(){gethostbyname("localhost");getservbyname("http","tcp");getprotobyname("tcp");}
static void o_ifa(){struct ifaddrs*a;if(!getifaddrs(&a))freeifaddrs(a);struct if_nameindex*n=if_nameindex();if_freenameindex(n);}
static void o_pw(){getpwnam("nobody");getgrnam("nobody");setpwent();while(getpwent());endpwent();setgrent();while(getgrent());endgrent();char b[1000];struct passwd p,*q;getpwuid_r(0,&p,b,1000,&q);}
static void o_iconv(){iconv_t c=iconv_open("UTF-16","UTF-8");char i[]="abcdef",o[40],*ip=i,*op=o;size_t a=6,b=40;iconv(c,&ip,&a,&op,&b);iconv_close(c);}
static void o_loc(){locale_t l=newlocale(LC_ALL_MASK,"C.UTF-8",0);locale_t m=duplocale(l);freelocale(l);freelocale(m);setlocale(LC_ALL,"C.UTF-8");setlocale(LC_ALL,"C");}
static void o_env(){static int n;char b[40];sprintf(b,"%d",n++);setenv("LKV",b,1);sprintf(b,"LKX=%d",n);unsetenv("LKW");setenv("LKW","x",1);}
static void o_putenv(){static char s[2][20]={"PE=1","PE=2"};static int n;putenv(s[n++&1]);clearenv();setenv("PATH","/bin:/usr/bin",1);}
static void o_file(){FILE*f=fopen("/etc/passwd","r");char*l=0;size_t n=0;while(getline(&l,&n,f)>0);free(l);fclose(f);}
static void o_freopen(){FILE*f=fopen("/etc/passwd","r");f=freopen("/etc/group","r",f);getc(f);f=freopen("/none","r",f);if(f)fclose(f);}
static void o_mem(){char*b;size_t n;FILE*f=open_memstream(&b,&n);fprintf(f,"%s %d %f",(char*)environ,1,1.5);fclose(f);free(b);wchar_t*w;f=open_wmemstream(&w,&n);fwprintf(f,L"%d",3);fclose(f);free(w);char c[50];f=fmemopen(c,50,"w+");fputs("x",f);fclose(f);}
static void o_tmp(){FILE*f=tmpfile();fputs("x",f);fclose(f);char*t=tempnam("/tmp","x");free(t);}
static void o_asp(){char*p;asprintf(&p,"%*d %.300f %s",200,1,1.0/3,"abc");free(p);}
static void o_sock(){int s[2];socketpair(AF_UNIX,SOCK_STREAM,0,s);FILE*f=fdopen(s[0],"r+");fputs("x\n",f);fflush(f);fclose(f);close(s[1]);}
static void tcb(union sigval v){}static void o_timer(){timer_t t;struct sigevent e={.sigev_notify=SIGEV_THREAD,.sigev_notify_function=tcb};struct itimerspec i={.it_value={0,1000}};if(timer_create(CLOCK_MONOTONIC,&e,&t)){usleep(1000);return;}timer_settime(t,0,&i,0);usleep(200);timer_delete(t);}
static void o_aio(){static char b[100];int f=open("/etc/passwd",0);struct aiocb a={.aio_fildes=f,.aio_buf=b,.aio_nbytes=100};aio_read(&a);const struct aiocb*l[]={&a};while(aio_error(&a)==115)aio_suspend(l,1,0);aio_return(&a);close(f);}
static void o_sem(){char n[]="/lksem";sem_t*s=sem_open(n,O_CREAT,0600,1);if(s==SEM_FAILED)return;sem_wait(s);sem_post(s);sem_close(s);sem_unlink(n);}
static void o_shm(){int f=shm_open("/lkshm",O_CREAT|O_RDWR,0600);ftruncate(f,8192);void*p=mmap(0,8192,3,MAP_SHARED,f,0);munmap(p,8192);close(f);shm_unlink("/lkshm");}
static void o_cond(){pthread_mutex_t m;pthread_cond_t c;pthread_rwlock_t r;pthread_barrier_t b;pthread_mutex_init(&m,0);pthread_cond_init(&c,0);pthread_rwlock_init(&r,0);pthread_barrier_init(&b,0,1);pthread_barrier_wait(&b);pthread_mutex_lock(&m);struct timespec t={0,1};pthread_cond_timedwait(&c,&m,&t);pthread_mutex_unlock(&m);pthread_barrier_destroy(&b);pthread_rwlock_destroy(&r);pthread_cond_destroy(&c);pthread_mutex_destroy(&m);}
static void o_key(){pthread_key_t k;pthread_key_create(&k,free);pthread_setspecific(k,0);pthread_key_delete(k);}
static int cmp(const void*a,const void*b){return strcmp(a,b);}static void o_search(){void*r=0;for(int i=0;i<20;i++){char b[9];sprintf(b,"%d",i);tsearch(strdup(b),&r,cmp);}tdestroy(r,free);}
static void o_mnt(){FILE*f=setmntent("/proc/mounts","r");while(getmntent(f));endmntent(f);}
static void o_text(){bindtextdomain("lk","/usr/share/locale");textdomain("lk");gettext("x");}
static void o_log(){openlog("lk",0,LOG_USER);closelog();}
static void o_tz(){static int n;setenv("TZ",n++&1?"Europe/Paris":"America/New_York",1);tzset();time_t t=n;localtime(&t);struct tm m;strptime("2020-01-02 03:04:05","%Y-%m-%d %H:%M:%S",&m);mktime(&m);}
static void o_real(){char*p=realpath("/usr/bin/../lib",0);free(p);p=getcwd(0,0);free(p);}
static void o_big(){static int n;size_t s=(size_t)(n++*7919%900+1)<<14;char*p=malloc(s);memset(p,1,s);free(p);}
static void o_mix(){static void*p[4096];static unsigned x=1;for(int i=0;i<1000;i++){x=x*1103515245+12345;unsigned k=x>>20;free(p[k]);p[k]=malloc((x>>8)%((x&31)?2000:100000));}}
static void o_align(){static int n;void*p;posix_memalign(&p,1<<(4+n++%14),5000+n%60000);*(char*)p=1;free(p);}
static void o_sig(){struct sigaction a={.sa_handler=SIG_IGN};sigaction(SIGUSR1,&a,0);raise(SIGUSR1);char st[32768];stack_t s={.ss_sp=st,.ss_size=sizeof st};sigaltstack(&s,0);s.ss_flags=SS_DISABLE;sigaltstack(&s,0);}
static void*ex(void*a){pthread_exit(0);}static void o_exit(){pthread_t t;pthread_create(&t,0,ex,0);pthread_join(t,0);}
static struct{const char*n;void(*f)();}O[]={
#define X(a) {#a,o_##a}
X(thread),X(tsd),X(detach),X(cancel),X(c11),X(remote),X(exit),X(fork),X(vfork),X(spawn),X(popen),X(system),X(dl),X(dlerr),X(dlthr),X(regex),X(glob),X(nftw),X(scan),X(gai),X(ghbn),X(ifa),X(pw),X(iconv),X(loc),X(env),X(putenv),X(file),X(freopen),X(mem),X(tmp),X(asp),X(sock),X(timer),X(aio),X(sem),X(shm),X(cond),X(key),X(search),X(mnt),X(text),X(log),X(tz),X(real),X(big),X(mix),X(align),X(sig)};
int main(int c,char**v){double S=atof(v[1]);pthread_key_create(&K,free);setvbuf(stdout,0,_IOLBF,0);
 for(unsigned i=0;i<sizeof O/sizeof*O;i++){ if(c>2&&strcmp(v[2],O[i].n))continue; pid_t p=fork(); if(p){waitpid(p,&(int){0},0);continue;}
  long n=0;double s=now();long r1=0;double t1=0;long n1=0;int f1=0,m1=0;for(;;){for(int k=0;k<10;k++)O[i].f();n+=10;double t=now()-s;if(!r1&&t>S/5){r1=rss();f1=fds();m1=maps();t1=now()-s;n1=n;}if(t>S)break;}
  double e=now()-s;long r=rss();int f=fds(),m=maps();printf("%-8s %8ld ops first %8.2f us then %8.2f us  rss %6ld -> %6ld KB fds %d->%d maps %d->%d%s\n",O[i].n,n,t1/n1*1e6,(e-t1)/(n-n1)*1e6,r1,r,f1,f,m1,m, r>r1+r1/10+200||f>f1||m>m1+4?"  <<<":"");exit(0);} }
