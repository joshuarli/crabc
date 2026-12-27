#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <math.h>
#include <unistd.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <locale.h>
#include <langinfo.h>
#include <libgen.h>
#include <fnmatch.h>
#include <glob.h>
#include <regex.h>
#include <search.h>
#include <setjmp.h>
#include <sched.h>
#include <threads.h>
#include <stdatomic.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <pwd.h>
#include <grp.h>
#include <iconv.h>
#include <uchar.h>
#include <getopt.h>
#include <dlfcn.h>
#include <link.h>
#include <malloc.h>
#include <sys/uio.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <fenv.h>
#include <complex.h>
static double T(void){struct timespec t;clock_gettime(1,&t);return t.tv_sec*1e9+t.tv_nsec;}
volatile long sink;volatile double dx=1.2345;
#define M(n,e) do{int k=64;double best=1e99,a;for(;;){a=T();for(int i=0;i<k;i++)sink+=(long)(e);a=T()-a;if(a>200000||k>1<<22)break;k*=2;}for(int r=0;r<12;r++){a=T();for(int i=0;i<k;i++)sink+=(long)(e);a=(T()-a)/k;if(a<best)best=a;}printf("%s %.1f\n",n,best);}while(0)
#define F(f) M(#f,f(dx+i*1e-6)*1e3)
static void*th(void*a){return a;}static int cb(struct dl_phdr_info*i,size_t s,void*d){return 0;}static pthread_key_t K;static once_flag of=ONCE_FLAG_INIT;static void nop(void){}
int main(void){char b[4096],c[4096];memset(b,'x',4096);b[4095]=0;struct timespec ts;struct timeval tv;struct stat st;
M("clock_gettime",clock_gettime(0,&ts));M("gettimeofday",gettimeofday(&tv,0));M("time",time(0));M("clock",clock());M("nanosleep0",0);
M("getpid",getpid());M("gettid",gettid());M("pthread_self",(long)pthread_self());M("getuid",getuid());M("sched_yield",sched_yield());M("sysconf",sysconf(_SC_PAGESIZE));M("sysconf_n",sysconf(_SC_NPROCESSORS_ONLN));M("getpagesize",getpagesize());
pthread_mutex_t m=PTHREAD_MUTEX_INITIALIZER,rm;pthread_mutexattr_t ma;pthread_mutexattr_init(&ma);pthread_mutexattr_settype(&ma,1);pthread_mutex_init(&rm,&ma);
for(int p=0;p<2;p++){printf(p?"threaded 1\n":"single 1\n");char t[40];
#define X(s) (sprintf(t,"%s%s",s,p?"_t":""),t)
M(X("mutex"),(pthread_mutex_lock(&m),pthread_mutex_unlock(&m)));M(X("rmutex"),(pthread_mutex_lock(&rm),pthread_mutex_unlock(&rm)));M(X("trylock"),(pthread_mutex_trylock(&m),pthread_mutex_unlock(&m)));static pthread_rwlock_t rw=PTHREAD_RWLOCK_INITIALIZER;M(X("rdlock"),(pthread_rwlock_rdlock(&rw),pthread_rwlock_unlock(&rw)));M(X("wrlock"),(pthread_rwlock_wrlock(&rw),pthread_rwlock_unlock(&rw)));static pthread_spinlock_t sl;M(X("spin"),(pthread_spin_lock(&sl),pthread_spin_unlock(&sl)));static sem_t se;M(X("sem"),(sem_post(&se),sem_wait(&se)));static pthread_cond_t cv=PTHREAD_COND_INITIALIZER;M(X("cond_signal"),pthread_cond_signal(&cv));M(X("cond_broadcast"),pthread_cond_broadcast(&cv));static pthread_once_t on=PTHREAD_ONCE_INIT;M(X("once"),pthread_once(&on,nop));M(X("call_once"),(call_once(&of,nop),0));if(!p)pthread_key_create(&K,0);M(X("getspecific"),(long)pthread_getspecific(K));M(X("setspecific"),pthread_setspecific(K,b));static FILE*dn;if(!dn)dn=fopen("/dev/null","r+");M(X("putc"),putc('a',dn));M(X("fputs"),fputs("hello",dn));M(X("fwrite16"),fwrite(b,1,16,dn));M(X("fprintf"),fprintf(dn,"%d",i));M(X("fflush"),fflush(dn));M(X("malloc16"),({void*q=malloc(16);free(q);0;}));M(X("malloc1000"),({void*q=malloc(1000);free(q);0;}));M(X("malloc100k"),({void*q=malloc(100000);free(q);0;}));M(X("calloc100"),({void*q=calloc(1,100);free(q);0;}));M(X("realloc"),({void*q=malloc(16);q=realloc(q,64);free(q);0;}));M(X("posix_memalign"),({void*q;posix_memalign(&q,64,100);free(q);0;}));M(X("rand"),rand());M(X("getenv"),(long)getenv("PATH"));M(X("setenv"),setenv("AB","c",1));M(X("dlsym"),(long)dlsym(RTLD_DEFAULT,"printf"));M(X("dladdr"),({Dl_info d;dladdr(printf,&d);}));M(X("dl_iterate"),dl_iterate_phdr(cb,0));M(X("dlopen_self"),(long)dlopen(0,1));M(X("atfork0"),0);M(X("strerror"),(long)strerror(5));M(X("setcancelstate"),({int o;pthread_setcancelstate(1,&o);pthread_setcancelstate(0,&o);}));M(X("testcancel"),(pthread_testcancel(),0));M(X("sigmask"),({sigset_t s,o;sigemptyset(&s);pthread_sigmask(SIG_BLOCK,&s,&o);}));M(X("raise0"),kill(getpid(),0));M(X("read0"),read(-1,b,1));M(X("open_close"),close(open("/dev/null",O_RDONLY)));M(X("fopen_close"),fclose(fopen("/dev/null","r")));M(X("opendir"),closedir(opendir("/dev")));M(X("stat"),stat("/",&st));M(X("access"),access("/",0));M(X("getcwd"),(long)getcwd(c,4096));M(X("realpath"),(long)realpath("/usr/bin/../lib",c));M(X("syslog0"),0);if(!p){pthread_t q;pthread_create(&q,0,th,0);pthread_join(q,0);}}
M("thread",({pthread_t q;pthread_create(&q,0,th,0);pthread_join(q,0);}));M("mutex_init",({pthread_mutex_t q;pthread_mutex_init(&q,0);pthread_mutex_destroy(&q);}));M("attr",({pthread_attr_t a;pthread_attr_init(&a);pthread_attr_destroy(&a);}));
M("getpwuid",(long)getpwuid(0));M("getpwnam",(long)getpwnam("root"));M("getgrgid",(long)getgrgid(0));M("getservbyname",(long)getservbyname("http","tcp"));M("getaddrinfo_num",({struct addrinfo*r=0;getaddrinfo("127.0.0.1","80",0,&r);if(r)freeaddrinfo(r);0;}));M("inet_ntoa",(long)inet_ntoa((struct in_addr){i}));M("inet_addr",inet_addr("1.2.3.4"));M("getnameinfo",({struct sockaddr_in s={.sin_family=2,.sin_port=80};getnameinfo((void*)&s,16,b,99,c,20,3);}));memset(b,'x',4095);
M("fnmatch",fnmatch("*.[ch]","hello.c",0));M("fnmatch2",fnmatch("a*b*c*d","aXXbXXcXXd",0));regex_t re;regcomp(&re,"[a-z]+@[a-z]+\\.com",1);regmatch_t mt[2];M("regexec",regexec(&re,"hello bob@example.com bye",2,mt,0));M("regcomp",({regex_t q;regcomp(&q,"a(b|c)*d",1);regfree(&q);0;}));
M("setlocale0",(long)setlocale(LC_ALL,0));M("nl_langinfo",(long)nl_langinfo(CODESET));M("newlocale",({locale_t l=newlocale(LC_ALL_MASK,"C",0);freelocale(l);0;}));M("uselocale",(long)uselocale(0));M("towupper",towupper(0xe9));M("iswalpha",iswalpha(0x4e00));M("wcwidth",wcwidth(0x4e00));M("wctype",wctype("alpha"));M("iconv_open",({iconv_t q=iconv_open("UTF-8","UTF-16");iconv_close(q);}));iconv_t ic=iconv_open("UTF-16LE","UTF-8");M("iconv40",({char*p="hello world hello world hello world hell",*q=c;size_t l=40,n=99;iconv(ic,&p,&l,&q,&n);}));M("mbstowcs",mbstowcs((wchar_t*)c,"hello w\xc3\xb6rld",50));M("wcstombs",wcstombs(c,L"hello w\u00f6rld",50));M("mbrlen",mbrlen("\xe4\xb8\x80",3,0));M("wcscmp",wcscmp(L"hello",L"hellp"));M("wcslen",wcslen(L"hello world"));M("wcscpy",(long)wcscpy((wchar_t*)c,L"hello world"));M("swprintf",swprintf((wchar_t*)c,99,L"%d %ls",i,L"abc"));M("swscanf",({int z;swscanf(L"123",L"%d",&z);}));
M("strcpy5",(long)strcpy(c,"hello"));M("strcat",(c[0]=0,(long)strcat(c,"hello")));M("strncpy",(long)strncpy(c,"hello",32));M("strlcpy",strlcpy(c,"hello",32));M("strchr",(long)strchr("hello world",'w'));M("strrchr",(long)strrchr("hello world",'o'));M("strstr",(long)strstr("hello world foo bar","foo"));M("strcasestr",(long)strcasestr("hello world foo bar","FOO"));M("memmem",(long)memmem("hello world foo bar",19,"foo",3));M("strspn",strspn("aabbcc","abc"));M("strndup",({char*q=strndup("hello",3);free(q);0;}));M("strcoll",strcoll("abc","abd"));M("strxfrm",strxfrm(c,"hello",32));M("strverscmp",strverscmp("a10","a9"));M("basename",({strcpy(c,"/usr/lib/x");(long)basename(c);}));M("dirname",({strcpy(c,"/usr/lib/x");(long)dirname(c);}));M("memcpy8",(long)memcpy(c,b,8));M("memcpy64",(long)memcpy(c,b,64));M("memmove64",(long)memmove(c+1,c,64));M("memset32",(long)memset(c,0,32));M("memcmp16",memcmp(b,b+16,16));M("memchr20",(long)memchr("hello world foo bar!",'!',20));M("strlen16",strlen("hello world 1234"));M("strncmp",strncmp("hello","help",5));M("strnlen",strnlen("hello",99));M("stpcpy",(long)stpcpy(c,"hello"));
M("sscanf_s",({char z[20];sscanf("hello 12","%19s",z);}));M("sprintf_f",sprintf(c,"%.2f",dx));M("sprintf_e",sprintf(c,"%e",dx));M("sprintf_Lf",sprintf(c,"%Lf",(long double)dx));M("sprintf_lld",sprintf(c,"%lld",123456789012345ll));M("sprintf_p",sprintf(c,"%p",c));M("sprintf_a",sprintf(c,"%a",dx));M("sprintf_1e300",sprintf(c,"%.3f",1e300));M("strtod_e",strtod("1.5e-300",0)>0);M("strtold",strtold("3.14159265358979",0)>0);M("asprintf",({char*q;asprintf(&q,"%d",i);free(q);0;}));M("getline",({FILE*f=fmemopen("a\nb\n",4,"r");char*l=0;size_t z=0;getline(&l,&z,f);free(l);fclose(f);0;}));M("memstream",({char*q;size_t z;FILE*f=open_memstream(&q,&z);fputs("a",f);fclose(f);free(q);0;}));
M("setjmp",({jmp_buf j;setjmp(j);}));M("sigsetjmp",({sigjmp_buf j;sigsetjmp(j,1);}));M("sigaction",({struct sigaction s;sigaction(SIGUSR1,0,&s);}));M("signal",(long)signal(SIGUSR1,SIG_DFL));M("poll0",poll(0,0,0));M("socket",close(socket(1,1,0)));M("pipe",({int p[2];pipe(p);close(p[0]);close(p[1]);}));M("mmap",({void*q=mmap(0,4096,3,MAP_PRIVATE|MAP_ANON,-1,0);munmap(q,4096);}));M("getrlimit",({struct rlimit l;getrlimit(7,&l);}));M("fegetround",fegetround());M("feclear",feclearexcept(FE_ALL_EXCEPT));M("asctime",({struct tm t={0};t.tm_mday=1;(long)asctime(&t);}));M("timegm",({struct tm t={0};t.tm_mday=1;t.tm_year=100;timegm(&t);}));M("strptime",({struct tm t={0};(long)strptime("2024-05-06 07:08:09","%Y-%m-%d %H:%M:%S",&t);}));M("difftime",difftime(5,3));M("mkstemp",({strcpy(c,"/tmp/aXXXXXX");int f=mkstemp(c);unlink(c);close(f);}));M("hstrerror",(long)hstrerror(1));M("glob",({glob_t g;int r=glob("/usr/*",0,0,&g);globfree(&g);r;}));M("getentropy",getentropy(c,16));
F(sin);F(cos);F(tan);F(exp);F(log);F(log2);F(log10);F(sqrt);F(cbrt);F(atan);F(sinh);F(tanh);F(erf);F(tgamma);F(lgamma);F(floor);F(ceil);F(rint);F(round);F(trunc);F(expm1);F(log1p);F(asinh);F(fabs);F(sinf);F(cosf);F(expf);F(logf);F(floorf);F(sinl);F(expl);F(logl);M("pow",pow(dx,2.5+i*1e-6)*100);M("atan2",atan2(dx,2.5)*100);M("fmod",fmod(1234.5,dx)*100);M("hypot",hypot(dx,2)*100);M("fma",fma(dx,2,3));M("ldexp",ldexp(dx,3));M("frexp",({int e;frexp(dx,&e)*10;}));M("modf",({double e;modf(dx,&e)*10;}));M("powf",powf(dx,2.5f)*100);M("sincos",({double s,k;sincos(dx,&s,&k);s;}));M("cexp",creal(cexp(dx+1.0*I)));M("cmul",creal((dx+1*I)*(dx+2*I)));M("lround",lround(dx));M("lrint",lrint(dx));M("fmax",fmax(dx,2));M("nextafter",nextafter(dx,2));M("scalbn",scalbn(dx,2));M("copysign",copysign(dx,-1));M("ilogb",ilogb(dx));M("j0",j0(dx)*100);
fflush(stdout);}
