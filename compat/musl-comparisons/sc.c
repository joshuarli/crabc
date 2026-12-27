#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <glob.h>
#include <ftw.h>
#include <dirent.h>
#include <search.h>
#include <regex.h>
#include <wchar.h>
#include <locale.h>
#include <errno.h>
#include <signal.h>
#include <semaphore.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <dlfcn.h>
#include <link.h>
#include <pwd.h>
#include <grp.h>
#include <netdb.h>
#include <spawn.h>
#include <math.h>
#include <poll.h>
extern char**environ; static volatile long sink; static char big[32<<20];
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e3+t.tv_nsec/1e6;}
#define S(name,...) do{ fflush(stdout); double t_=now(); { __VA_ARGS__; } printf("%-20s %.3f\n",name,now()-t_); }while(0)
static int ci(const void*a,const void*b){int x=*(int*)a,y=*(int*)b;return x<y?-1:x>y;} static int cs(const void*a,const void*b){return strcmp(*(char**)a,*(char**)b);}
static void ex(void){sink++;} static int nf(const char*p,const struct stat*s,int t,struct FTW*f){sink++;return 0;} static int ph(struct dl_phdr_info*i,size_t s,void*d){sink++;return 0;}
static pthread_mutex_t mu=PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t co=PTHREAD_COND_INITIALIZER; static int go; static pthread_barrier_t ba; static pthread_rwlock_t rw=PTHREAD_RWLOCK_INITIALIZER; static sem_t se; static pthread_key_t ks[100];
static void*wt(void*a){pthread_mutex_lock(&mu);while(!go)pthread_cond_wait(&co,&mu);pthread_mutex_unlock(&mu);return 0;}
static void*lk(void*a){for(int i=0;i<200000;i++){pthread_mutex_lock(&mu);sink++;pthread_mutex_unlock(&mu);}return 0;}
static void*rl(void*a){for(int i=0;i<200000;i++){pthread_rwlock_rdlock(&rw);pthread_rwlock_unlock(&rw);}return 0;}
static void*br(void*a){for(int i=0;i<2000;i++)pthread_barrier_wait(&ba);return 0;}
static void*sp(void*a){for(int i=0;i<20000;i++)sem_post(&se);return 0;} static void*sw(void*a){for(int i=0;i<20000;i++)sem_wait(&se);return 0;}
static void*pf(void*a){FILE*f=a;for(int i=0;i<50000;i++)fprintf(f,"%d\n",i);return 0;}
static void*ma(void*a){void*p[100];for(int i=0;i<3000;i++){for(int k=0;k<100;k++)p[k]=malloc(1+(k*37+i)%2000);for(int k=0;k<100;k++)free(p[k]);}return 0;}
static void*tz(void*a){struct tm t;for(int i=0;i<50000;i++){time_t x=i*86400L;localtime_r(&x,&t);sink+=mktime(&t);}return 0;}
static void*ge(void*a){for(int i=0;i<100000;i++)sink+=(long)getenv("V999");return 0;}
static void*dl(void*a){for(int i=0;i<20000;i++)sink+=(long)dlsym(RTLD_DEFAULT,"printf");return 0;}
static void*pq(void*a){static pthread_mutex_t m2=PTHREAD_MUTEX_INITIALIZER; static pthread_cond_t c2=PTHREAD_COND_INITIALIZER; static int turn; long me=(long)a; for(int i=0;i<20000;i++){pthread_mutex_lock(&m2);while(turn!=me)pthread_cond_wait(&c2,&m2);turn=!me;pthread_cond_signal(&c2);pthread_mutex_unlock(&m2);}return 0;}
static void T(int n,void*(*f)(void*),void*a){pthread_t t[2000];pthread_attr_t at;pthread_attr_init(&at);pthread_attr_setstacksize(&at,65536);for(long i=0;i<n;i++)if(pthread_create(t+i,&at,f,a?a:(void*)i)){puts("create");exit(1);}for(int i=0;i<n;i++)pthread_join(t[i],0);}
int main(){ setvbuf(stdout,0,_IOFBF,65536); setlocale(LC_ALL,"C.UTF-8"); struct rlimit r={20000,20000};setrlimit(RLIMIT_NOFILE,&r); char s[4096];
 int n=2000000,*a=malloc(n*4); unsigned x=1; for(int i=0;i<n;i++){x=x*1103515245+12345;a[i]=x>>1;} S("qsort2M",qsort(a,n,4,ci)); S("qsortsorted",qsort(a,n,4,ci)); for(int i=0;i<n;i++)a[i]=i%10; S("qsortdup",qsort(a,n,4,ci));
 char**sv=malloc(300000*8); S("mallocstr300k",for(int i=0;i<300000;i++){x=x*1103515245+12345;asprintf(sv+i,"key%u",x);}); S("qsortstr",qsort(sv,300000,8,cs)); void*root=0; S("tsearch100k",for(int i=0;i<100000;i++)tsearch(sv[(i*7919L)%300000],&root,(int(*)(const void*,const void*))strcmp)); S("tdestroy",tdestroy(root,(void(*)(void*))ex)); S("freestr",for(int i=0;i<300000;i++)free(sv[i]));
 memset(big,'a',sizeof big-1); S("strlen32M",for(int i=0;i<10;i++)sink+=strlen(big)); S("strstrbad",big[200000]=0;memset(s,'a',2000);strcpy(s+2000,"b");sink+=(long)strstr(big,s);big[200000]='a'); S("strdup32M",free(strdup(big))); S("memmoveover",for(int i=0;i<10;i++)memmove(big+1,big,sizeof big-2)); S("snprintf32M",char*q=malloc(32<<20);sink+=snprintf(q,32<<20,"%s",big);free(q)); S("sscanfbig",int z;for(int i=0;i<3;i++)sink+=sscanf("5 x","%d",&z);sink+=sscanf(big,"%*3s")); S("strtodlong",memset(s,'3',4000);s[1]='.';s[4000]=0;for(int i=0;i<2000;i++)sink+=strtod(s,0)); S("printf1e308",for(int i=0;i<20000;i++)sink+=snprintf(s,4096,"%.300f",1e300/3)); S("printflong",for(int i=0;i<20000;i++)sink+=snprintf(s,4096,"%Lf",(long double)i/7));
 S("getlinelong",FILE*f=tmpfile();fwrite(big,1,sizeof big-1,f);fputc('\n',f);rewind(f);char*l=0;size_t c=0;sink+=getline(&l,&c,f);free(l);fclose(f)); S("realloc1by1",char*p=0;for(int i=1;i<300000;i++){p=realloc(p,i);p[i-1]=1;}free(p)); S("reallocbig",char*p=0;for(int i=1;i<3000;i++){p=realloc(p,i*10000L);p[i*10000L-1]=1;}free(p));
 S("setenv3k",for(int i=0;i<3000;i++){sprintf(s,"V%d",i);setenv(s,"value",1);}); S("getenvmany",for(int i=0;i<3000;i++){sprintf(s,"V%d",i);sink+=(long)getenv(s);}); S("getenv8t",T(8,ge,0)); S("spawnbigenv",for(int i=0;i<30;i++){pid_t p;char*av[]={"true",0};if(!posix_spawnp(&p,"true",0,0,av,environ))waitpid(p,0,0);}); S("unsetenv3k",for(int i=0;i<3000;i++){sprintf(s,"V%d",i);unsetenv(s);});
 mkdir("/tmp/sc",0755); S("create20k",for(int i=0;i<20000;i++){sprintf(s,"/tmp/sc/f%05d.txt",i);close(open(s,O_CREAT|O_WRONLY,0644));}); S("readdir20k",DIR*d=opendir("/tmp/sc");while(readdir(d))sink++;closedir(d)); S("scandir20k",struct dirent**e;int k=scandir("/tmp/sc",&e,0,alphasort);for(int i=0;i<k;i++)free(e[i]);free(e)); S("glob20k",glob_t g;glob("/tmp/sc/*[05].txt",0,0,&g);sink+=g.gl_pathc;globfree(&g)); S("nftw20k",nftw("/tmp/sc",nf,10,0)); S("nftwusr",nftw("/usr/lib/python3.14",nf,10,FTW_PHYS)); 
 static FILE*fs[8000]; S("fopen8k",for(int i=0;i<8000;i++)fs[i]=fopen("/dev/null","w")); S("fputs8kfiles",for(int i=0;i<8000;i++)fputs("x",fs[i])); S("fflushall",for(int i=0;i<20;i++)fflush(0)); S("fclose8k",for(int i=0;i<8000;i++)fclose(fs[i])); S("fclose8krev",for(int i=0;i<8000;i++)fs[i]=fopen("/dev/null","w");for(int i=8000;i--;)fclose(fs[i]));
 S("atexit20k",for(int i=0;i<20000;i++)atexit(ex)); S("thr1000",T(1000,(void*(*)(void*))ex,0)); go=0; S("condbroad1500",pthread_t t[1500];pthread_attr_t at;pthread_attr_init(&at);pthread_attr_setstacksize(&at,65536);for(int i=0;i<1500;i++)pthread_create(t+i,&at,wt,0);usleep(20000);pthread_mutex_lock(&mu);go=1;pthread_cond_broadcast(&co);pthread_mutex_unlock(&mu);for(int i=0;i<1500;i++)pthread_join(t[i],0));
 S("mutex8t",T(8,lk,0)); S("rwlock8t",T(8,rl,0)); pthread_barrier_init(&ba,0,8); S("barrier8t",T(8,br,0)); sem_init(&se,0,0); S("sem",pthread_t p[8];for(int i=0;i<8;i++)pthread_create(p+i,0,i&1?sp:sw,0);for(int i=0;i<8;i++)pthread_join(p[i],0)); FILE*nl=fopen("/dev/null","w"); S("fprintf8t",T(8,pf,nl)); S("malloc8t",T(8,ma,0)); S("localtime8t",T(8,tz,0)); S("pingpong",T(2,pq,0)); S("keys",for(int j=0;j<2000;j++){for(int i=0;i<100;i++)pthread_key_create(ks+i,0);for(int i=0;i<100;i++)pthread_key_delete(ks[i]);});
 S("dlopen200",DIR*d=opendir("/usr/lib");struct dirent*e;int k=0;while((e=readdir(d))&&k<200)if(strstr(e->d_name,".so.")&&!strstr(e->d_name,"san")&&!strstr(e->d_name,"jemalloc")&&!strstr(e->d_name,"mimalloc")){sprintf(s,"/usr/lib/%s",e->d_name);if(dlopen(s,RTLD_NOW|RTLD_GLOBAL))k++;}closedir(d)); S("dlsymmiss",for(int i=0;i<2000;i++)sink+=(long)dlsym(RTLD_DEFAULT,"no_such_symbol_x")); S("dlsym8t",T(8,dl,0)); S("dliterate",for(int i=0;i<300;i++)dl_iterate_phdr(ph,0)); S("dladdrmany",Dl_info di;for(int i=0;i<3000;i++)sink+=dladdr((void*)main,&di)); S("thr500libs",T(500,(void*(*)(void*))ex,0)); S("forklibs",for(int i=0;i<20;i++){pid_t p=fork();if(!p)_exit(0);waitpid(p,0,0);});
 FILE*h=fopen("/work/h.txt","w"); fclose(h); S("getpwall",struct passwd*p;for(int i=0;i<200;i++){setpwent();while((p=getpwent()))sink++;endpwent();}); S("getgrouplist",gid_t g[99];for(int i=0;i<300;i++){int m=99;getgrouplist("nobody",65534,g,&m);}); S("getaddrinfo",struct addrinfo*ai;for(int i=0;i<100;i++)if(!getaddrinfo("localhost","http",0,&ai))freeaddrinfo(ai));
 regex_t re; S("regexback",regcomp(&re,"(a*)*b",REG_EXTENDED);memset(s,'a',30);s[30]=0;sink+=regexec(&re,s,0,0,0);regfree(&re)); S("regexbig",regcomp(&re,"(foo|bar|baz)+[0-9]{2,5}(x|y)",REG_EXTENDED);big[100000]=0;regmatch_t m[3];for(int i=0;i<3;i++)sink+=regexec(&re,big,3,m,0);regfree(&re)); S("regcompbig",regcomp(&re,"([a-z]{1,100}){1,20}",REG_EXTENDED);regfree(&re)); S("regicase",regcomp(&re,"straße|ÄÖÜ",REG_EXTENDED|REG_ICASE);for(int i=0;i<3;i++)sink+=regexec(&re,big,0,0,0);regfree(&re));
 S("mbstowcs",big[5000000]=0;wchar_t*w=malloc(5000001*4);sink+=mbstowcs(w,big,5000001);sink+=wcstombs(big,w,5000001);free(w)); S("wprintf",FILE*q=fopen("/dev/null","w");for(int i=0;i<100000;i++)fwprintf(q,L"%d %ls\n",i,L"añb");fclose(q)); S("fgetws",FILE*q=tmpfile();for(int i=0;i<50000;i++)fputs("añb cdef\n",q);rewind(q);wchar_t wb[99];while(fgetws(wb,99,q))sink++;fclose(q)); S("mmap20k",static void*mp[20000];for(int i=0;i<20000;i++)mp[i]=mmap(0,8192,3,34,-1,0);for(int i=0;i<20000;i++)munmap(mp[i],8192)); S("malloc1Mx500",static void*mm[500];for(int j=0;j<4;j++){for(int i=0;i<500;i++){mm[i]=malloc(1<<20);*(char*)mm[i]=1;}for(int i=0;i<500;i++)free(mm[i]);}); S("rmtree",for(int i=0;i<20000;i++){sprintf(s,"/tmp/sc/f%05d.txt",i);unlink(s);}rmdir("/tmp/sc")); fflush(stdout); _exit(0);
}
