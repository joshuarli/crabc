#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <pthread.h>
#include <semaphore.h>
#include <unistd.h>
#include <fcntl.h>
#include <math.h>
#include <regex.h>
#include <fnmatch.h>
#include <glob.h>
#include <dirent.h>
#include <wchar.h>
#include <wctype.h>
#include <locale.h>
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <search.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <pwd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <spawn.h>
#include <libgen.h>
#include <iconv.h>
#include <inttypes.h>
extern char**environ;
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e9+t.tv_nsec;}
static volatile unsigned long sink; static char buf[1<<20],b2[1<<20]; static volatile size_t zero;
#define B(name,...) do{ long n=1; double t; for(;;){ double s_=now(); for(long i=0;i<n;i++){ __VA_ARGS__; } t=now()-s_; if(t>4e6) break; n=t<4e5?n*10:n*2; } double best=t/n; for(int k=0;k<4;k++){ double s_=now(); for(long i=0;i<n;i++){ __VA_ARGS__; } t=(now()-s_)/n; if(t<best)best=t; } printf("%-22s %.2f\n",name,best); }while(0)
static int ci(const void*a,const void*b){return *(int*)a-*(int*)b;}
static int pc(const void*a,const void*b){return a<b?-1:a>b;}
static void*nop(void*a){return a;}
static void sg(int s){}
static pthread_once_t on=PTHREAD_ONCE_INIT; static void of(void){}
static __thread int tl;
int main(int c,char**v){
 setlocale(LC_ALL,"C.UTF-8"); memset(buf,'a',sizeof buf-1); buf[sizeof buf-1]=0; char s[4096]; int ar[1000];
 #define Z (size_t)zero
 B("memcpy16",memcpy(b2,buf+Z,16+Z);sink+=b2[3]); B("memcpy100",memcpy(b2,buf,100+Z);sink+=b2[3]); B("memcpy1k",memcpy(b2+1,buf,1000+Z);sink+=b2[3]); B("memcpy64k",memcpy(b2,buf,65536+Z);sink+=b2[3]); B("memmove1k",memmove(b2+3,b2+Z,1000);sink+=b2[3]);
 B("memset16",memset(b2,i,16+Z);sink+=b2[3]); B("memset1k",memset(b2,i,1000+Z);sink+=b2[3]); B("memset64k",memset(b2,i,65536+Z);sink+=b2[3]);
 memcpy(b2,buf,sizeof buf); B("memcmp16",sink+=memcmp(buf,b2,16+Z)); B("memcmp1k",sink+=memcmp(buf,b2,1000+Z)); B("memchr1k",sink+=(long)memchr(buf,'b',1000+Z)); B("memrchr1k",sink+=(long)memrchr(buf,'b',1000+Z));
 buf[10]=0; B("strlen10",sink+=strlen(buf+Z)); B("strcmp10",sink+=strcmp(buf+Z,"aaaaaaaaaa")); B("strcpy10",strcpy(b2,buf+Z);sink+=b2[2]); B("strcasecmp10",sink+=strcasecmp(buf+Z,"AAAAAAAAAA")); B("strdup",char*p=strdup(buf);sink+=*p;free(p)); buf[10]='a';
 buf[1000]=0; B("strlen1k",sink+=strlen(buf+Z)); B("strchr1k",sink+=(long)strchr(buf+Z,'b')); B("strrchr1k",sink+=(long)strrchr(buf+Z,'a')); b2[1000]=0; B("strcmp1k",sink+=strcmp(buf+Z,b2)); B("strncmp1k",sink+=strncmp(buf+Z,b2,999)); B("strcspn1k",sink+=strcspn(buf+Z,"xyz")); B("strspn1k",sink+=strspn(buf+Z,"abc")); B("strstr1k",sink+=(long)strstr(buf+Z,"aaab")); B("memmem1k",sink+=(long)memmem(buf+Z,1000,"aaab",4)); B("strstr1klong",sink+=(long)strstr(buf+Z,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab")); B("strtok",strcpy(s,"a b c d e f g");char*q;for(char*p=strtok_r(s," ",&q);p;p=strtok_r(0," ",&q))sink++);
 B("strtol",sink+=strtol("123456789"+Z,0,10)); B("strtod",sink+=strtod("3.14159265358979"+Z,0)); B("strtodexp",sink+=strtod("1.7976931348623157e308"+Z,0)); B("atoi",sink+=atoi("12345"+Z));
 B("snprintf_d",sink+=snprintf(s,99,"%d",(int)i)); B("snprintf_s",sink+=snprintf(s,99,"%s %s","hello","world")); B("snprintf_mix",sink+=snprintf(s,99,"%s:%5d %#x %ld","abc",(int)i,(int)i,i)); B("snprintf_f",sink+=snprintf(s,99,"%f",i*1.1)); B("snprintf_g17",sink+=snprintf(s,99,"%.17g",i*1.1)); B("snprintf_e300",sink+=snprintf(s,999,"%f",1e300)); int a1,a2; B("sscanf",sink+=sscanf("12 34","%d %d",&a1,&a2)); B("sscanf_f",double d;sink+=sscanf("12.5","%lf",&d));
 B("malloc16",void*p=malloc(16);*(char*)p=1;free(p)); B("malloc1k",void*p=malloc(1000);*(char*)p=1;free(p)); B("malloc100k",void*p=malloc(100000);*(char*)p=1;free(p)); B("malloc1M",void*p=malloc(1<<20);*(char*)p=1;free(p)); B("malloc50M",void*p=malloc(50<<20);*(char*)p=1;free(p)); B("calloc1k",void*p=calloc(1,1000);sink+=*(char*)p;free(p)); B("calloc1M",void*p=calloc(1,1<<20);sink+=*(char*)p;free(p)); B("realloc_grow",char*p=0;for(int k=1;k<200;k++){p=realloc(p,k*64);p[0]=1;}free(p)); B("aligned64",void*p=aligned_alloc(64,640);*(char*)p=1;free(p));
 static void*pp[10000]; B("malloc10kburst",for(int k=0;k<10000;k++)pp[k]=malloc(16+k%200);for(int k=0;k<10000;k++)free(pp[k]));
 B("qsort1000",for(int k=0;k<1000;k++)ar[k]=(k*7919)%1000;qsort(ar,1000,4,ci)); int key=77; B("bsearch",sink+=(long)bsearch(&key,ar,1000,4,ci)); B("rand",sink+=rand());
 regex_t r; B("regcomp",regcomp(&r,"^([a-z]+)[0-9]*(foo|bar)?$",REG_EXTENDED);regfree(&r)); regcomp(&r,"([a-z]+)[0-9]+x",REG_EXTENDED); regmatch_t m[3]; B("regexec",sink+=regexec(&r,"hello world abc123x tail",3,m,0)); B("regexec1k",sink+=regexec(&r,buf,3,m,0)); regcomp(&r,"foo",0); B("regexecplain",sink+=regexec(&r,buf,0,0,0)); B("fnmatch",sink+=fnmatch("*.[ch]","some_file_name.c",0));
 struct tm tm; time_t T=1e9; setenv("TZ","Europe/Berlin",1); tzset(); B("gmtime_r",T=1e9+i;gmtime_r(&T,&tm);sink+=tm.tm_sec); B("localtime_r",T=1e9+i;localtime_r(&T,&tm);sink+=tm.tm_sec); B("mktime",tm.tm_isdst=-1;sink+=mktime(&tm)); B("strftime",sink+=strftime(s,99,"%Y-%m-%d %H:%M:%S",&tm)); B("strptime",sink+=(long)strptime("2026-12-27 10:20:30","%Y-%m-%d %H:%M:%S",&tm)); B("clock_gettime",struct timespec q;clock_gettime(0,&q);sink+=q.tv_nsec); B("time",sink+=time(0)); B("gettimeofday",struct timeval q;gettimeofday(&q,0);sink+=q.tv_usec);
 pthread_mutex_t mu=PTHREAD_MUTEX_INITIALIZER; B("mutex",pthread_mutex_lock(&mu);pthread_mutex_unlock(&mu)); pthread_mutexattr_t ma;pthread_mutexattr_init(&ma);pthread_mutexattr_settype(&ma,PTHREAD_MUTEX_RECURSIVE);pthread_mutex_t mr;pthread_mutex_init(&mr,&ma); B("mutex_rec",pthread_mutex_lock(&mr);pthread_mutex_unlock(&mr)); pthread_rwlock_t rw=PTHREAD_RWLOCK_INITIALIZER; B("rwlock",pthread_rwlock_rdlock(&rw);pthread_rwlock_unlock(&rw)); pthread_cond_t co=PTHREAD_COND_INITIALIZER; B("cond_signal",pthread_cond_signal(&co)); sem_t se;sem_init(&se,0,0); B("sem",sem_post(&se);sem_wait(&se)); B("once",pthread_once(&on,of)); pthread_key_t k;pthread_key_create(&k,0); B("tsd",pthread_setspecific(k,s);sink+=(long)pthread_getspecific(k)); B("pthread_self",sink+=(long)pthread_self()); B("thread",pthread_t t;pthread_create(&t,0,nop,0);pthread_join(t,0));
 B("getpid",sink+=getpid()); int dn=open("/dev/null",O_WRONLY); B("write",sink+=write(dn,"a",1)); B("stat",struct stat st;sink+=stat("/work",&st)); B("open",int f=open("/work/bn.c",O_RDONLY);close(f)); B("fopen",FILE*f=fopen("/work/bn.c","r");fclose(f)); 
 FILE*f=fopen("/dev/null","w"); B("fputc",fputc('a',f)); B("fputs",fputs("hello world",f)); B("fwrite1",fwrite("a",1,1,f)); B("fwrite4k",fwrite(buf,1,4096,f)); B("fprintf",fprintf(f,"%d %s\n",(int)i,"abc")); B("putc_unl",putc_unlocked('a',f)); B("fflush",fputc('a',f);fflush(f));
 FILE*g=fopen("/work/bn.c","r"); B("fgets",if(!fgets(s,4096,g))rewind(g)); char*l=0;size_t ln=0; B("getline",if(getline(&l,&ln,g)<0)rewind(g)); B("fgetc",if(fgetc(g)<0)rewind(g)); B("fread100",if(!fread(s,1,100,g))rewind(g)); B("fseek",fseek(g,i%1000,0)); B("ungetc",ungetc(fgetc(g),g)); B("fscanf",int z;if(fscanf(g,"%*s")<0)rewind(g)); B("fgetwc",static FILE*w;if(!w)w=fopen("/work/bn.c","r");if(fgetwc(w)==WEOF)rewind(w));
 B("popen",FILE*p=popen(":","r");pclose(p)); B("fork",pid_t p=fork();if(!p)_exit(0);waitpid(p,0,0)); B("spawn",pid_t p;char*a[]={"/bin/true",0};posix_spawn(&p,"/bin/true",0,0,a,environ);waitpid(p,0,0));
 B("readdir",DIR*d=opendir("/usr/bin");while(readdir(d))sink++;closedir(d)); B("glob",glob_t gl;glob("/usr/lib/lib[a-c]*.so*",0,0,&gl);sink+=gl.gl_pathc;globfree(&gl)); B("realpath",sink+=*realpath("/usr/lib/../bin/env",s)); B("getcwd",sink+=*getcwd(s,99)); B("mkstemp",char t[]="/tmp/aXXXXXX";int q=mkstemp(t);close(q);unlink(t));
 B("getenv",sink+=(long)getenv("NOPE")); B("setenv",setenv("AB","c",1)); B("getpwuid",sink+=(long)getpwuid(0)); B("getpwnam",sink+=(long)getpwnam("nobody")); B("getservbyname",sink+=(long)getservbyname("https","tcp")); B("getaddrinfo_n",struct addrinfo*ai,h={.ai_flags=AI_NUMERICHOST};getaddrinfo("127.0.0.1","80",&h,&ai);freeaddrinfo(ai)); B("getaddrinfo_l",struct addrinfo*ai;if(!getaddrinfo("localhost",0,0,&ai))freeaddrinfo(ai)); B("inet_pton",struct in6_addr x;sink+=inet_pton(AF_INET6,"fe80::1:2",&x)); B("inet_ntop",struct in6_addr x={{{0xfe,0x80}}};sink+=(long)inet_ntop(AF_INET6,&x,s,99));
 wchar_t w[2000];for(int q=0;q<999;q++)w[q]=L'é';w[999]=0; size_t W=wcstombs(b2,w,sizeof b2); B("mbstowcs1k",sink+=mbstowcs(w,b2,1000)); B("wcstombs1k",sink+=wcstombs(s,w,4000)); B("mbrtowc",wchar_t x;mbstate_t st={0};sink+=mbrtowc(&x,"é",3,&st)); B("wcslen1k",sink+=wcslen(w)); B("towupper",sink+=towupper(L'é'+Z)); B("iswalpha",sink+=iswalpha(0x4e00+Z)); B("wcwidth",sink+=wcwidth(0x4e00+Z)); B("isalpha",sink+=isalpha('a'+Z)); B("tolower",sink+=tolower('A'+Z)); B("strcoll",sink+=strcoll("abc"+Z,"abd")); B("swprintf",sink+=swprintf(w,99,L"%d %ls",(int)i,L"é")); B("wcstol",sink+=wcstol(L"12345",0,10)); B("iconv",static iconv_t ic;if(!ic)ic=iconv_open("UTF-16LE","UTF-8");char*ip=b2;size_t il=1000,ol=4000;char*op=s;sink+=iconv(ic,&ip,&il,&op,&ol));
 volatile double x=1.2345; volatile float xf=1.2345f; B("sin",sink+=sin(x)*9); B("cos",sink+=cos(x)*9); B("tan",sink+=tan(x)*9); B("exp",sink+=exp(x)); B("log",sink+=log(x)*9); B("pow",sink+=pow(x,2.5)); B("atan2",sink+=atan2(x,2)*9); B("fmod",sink+=fmod(x*1000,3)); B("sqrt",sink+=sqrt(x)); B("floor",sink+=floor(x)); B("cbrt",sink+=cbrt(x)); B("sinf",sink+=sinf(xf)*9); B("powf",sink+=powf(xf,2.5f)); B("expf",sink+=expf(xf)); B("tgamma",sink+=tgamma(x)*9); B("erf",sink+=erf(x)*9); B("hypot",sink+=hypot(x,2)); B("sinhl",sink+=sinhl(x)*9); B("expl",sink+=expl(x)); B("powl",sink+=powl(x,2.5L)); B("lround",sink+=lround(x)); B("rint",sink+=rint(x)); B("sin1e22",sink+=9*sin(x*1e22));
 jmp_buf jb; B("setjmp",if(!setjmp(jb))longjmp(jb,1)); sigjmp_buf sj; B("sigsetjmp",if(!sigsetjmp(sj,1))siglongjmp(sj,1)); struct sigaction sa={.sa_handler=sg}; B("sigaction",sigaction(SIGUSR1,&sa,0)); B("raise",raise(SIGUSR1)); sigset_t ss;sigemptyset(&ss); B("sigprocmask",sigprocmask(0,&ss,0)); B("sigaddset",sigaddset(&ss,3)); B("dlsym",sink+=(long)dlsym(RTLD_DEFAULT,"printf")); B("dlopen",void*h=dlopen("libc.so",RTLD_NOW);if(h)dlclose(h)); B("dladdr",Dl_info di;sink+=dladdr((void*)printf,&di)); B("strerror",sink+=(long)strerror(2)); B("strerror_r",strerror_r(2,s,99)); B("strsignal",sink+=(long)strsignal(2)); void*root=0; B("tsearch",tsearch((void*)(i%1000),&root,pc)); B("lfind",size_t nn=1000;int kk=-1;sink+=(long)lfind(&kk,ar,&nn,4,ci)); B("tls",tl+=i;sink+=tl); B("sysconf",sink+=sysconf(_SC_NPROCESSORS_ONLN)); B("sysconf_page",sink+=sysconf(_SC_PAGESIZE)); B("isatty",sink+=isatty(0)); B("usleep0",usleep(0)); B("mmap",void*p=mmap(0,4096,3,34,-1,0);munmap(p,4096)); B("a64",sink+=imaxabs(i)); B("basename",sink+=(long)basename(strcpy(s,"/a/b/c"))); B("getopt",int ac=2;char*av[]={"a","-b",0};optind=0;sink+=getopt(ac,av,"b")); B("dprintf",dprintf(dn,"%d\n",(int)i)); B("asprintf",char*p;asprintf(&p,"%d",(int)i);free(p)); B("open_memstream",char*p;size_t n2;FILE*q=open_memstream(&p,&n2);fputs("a",q);fclose(q);free(p)); B("fmemopen",FILE*q=fmemopen(s,10,"r");fclose(q)); B("tmpfile",FILE*q=tmpfile();fclose(q));
}
