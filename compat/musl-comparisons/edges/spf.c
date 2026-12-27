#define _GNU_SOURCE
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <sched.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <dirent.h>
extern char**environ;
static int CNT;
/* the child program: reports what it got */
static int child(int c,char**v){int f=atoi(v[2]);char o[4096];int n=0;for(int i=0;i<20;i++){struct stat s;if(i!=f&&!fstat(i,&s)){char l[32],p[200];sprintf(l,"/proc/self/fd/%d",i);int k=readlink(l,p,199);p[k<0?0:k]=0;if(!strncmp(p,"pipe",4))strcpy(p,"pipe");int fl=fcntl(i,F_GETFL);n+=sprintf(o+n," %d:%s:%o",i,p,fl&~0100000);}}
 char w[300];getcwd(w,300);sigset_t m;sigprocmask(0,0,&m);n+=sprintf(o+n," cwd=%s mask=",w);for(int i=1;i<65;i++)if(sigismember(&m,i))n+=sprintf(o+n,"%d,",i);n+=sprintf(o+n," ign=");for(int i=1;i<65;i++){struct sigaction a;if(!sigaction(i,0,&a)&&a.sa_handler==SIG_IGN)n+=sprintf(o+n,"%d,",i);}
 n+=sprintf(o+n," pg=%s sid=%s sched=%d uid=%d/%d args=",getpgrp()==getpid()?"own":"parent",getsid(0)==getpid()?"own":"parent",sched_getscheduler(0),getuid(),geteuid());for(int i=3;i<c;i++)n+=sprintf(o+n,"[%s]",v[i]);char*e=getenv("ZZ");n+=sprintf(o+n," ZZ=%s umask=%o\n",e?e:"-",umask(0));write(f,o,n);return 7;}
static int R[2];static char fs[10];
static void go(const char*t,const char*prog,posix_spawn_file_actions_t*fa,posix_spawnattr_t*at,int path,char*const env[]){pid_t p=-5;char*av[]={"spf","child",fs,"a b","",0};errno=0;fcntl(R[1],F_SETFD,0);int r=(path?posix_spawnp:posix_spawn)(&p,prog,fa,at,av,env?env:environ);int e=errno;printf("%-26s r=%d errno=%d pid%s",t,r,e,p>0?">0":p==-5?" untouched":"<=0");if(!r){int s;waitpid(p,&s,0);printf(" st=%x",s);}else{int s;int w=waitpid(-1,&s,WNOHANG);printf(" left=%d %s",w,errno==ECHILD?"nochild":"");}fflush(stdout);
 fcntl(R[0],F_SETFL,O_NONBLOCK);char b[5000];int n=read(R[0],b,4999);if(n>0){b[n]=0;printf(" |%s",b);}else puts("");int c=0;for(int i=0;i<1024;i++)if(fcntl(i,F_GETFD)>=0)c++;if(!CNT)CNT=c;if(c!=CNT)printf("   FDS %d->%d\n",CNT,c),CNT=c;}
#define FA posix_spawn_file_actions_t a;posix_spawn_file_actions_init(&a);
#define AT(fl) posix_spawnattr_t t;posix_spawnattr_init(&t);if(posix_spawnattr_setflags(&t,fl))printf("  setflags %x bad\n",fl);
static void*spin(void*v){while(1){free(malloc(100));fflush(0);}return 0;}
int main(int c,char**v){if(c>2&&!strcmp(v[1],"child"))return child(c,v);setvbuf(stdout,0,_IOLBF,0);umask(022);signal(SIGPIPE,SIG_IGN);char S[300];int sn=readlink("/proc/self/exe",S,299);S[sn]=0;pipe2(R,O_CLOEXEC);dup2(R[1],15);close(R[1]);R[1]=15;dup2(R[0],16);close(R[0]);R[0]=16;fcntl(16,F_SETFD,1);sprintf(fs,"%d",R[1]);chdir("/work");
 go("plain",S,0,0,0,0);
 {FA;posix_spawn_file_actions_addopen(&a,0,"/dev/null",O_RDONLY,0);posix_spawn_file_actions_addopen(&a,1,"/tmp/out",O_WRONLY|O_CREAT|O_TRUNC,0640);posix_spawn_file_actions_adddup2(&a,1,2);go("open/dup2",S,&a,0,0,0);struct stat s;stat("/tmp/out",&s);printf("  mode %o\n",s.st_mode);}
 {FA;posix_spawn_file_actions_adddup2(&a,R[1],R[1]);fcntl(R[1],F_SETFD,FD_CLOEXEC);go("dup2 same",S,&a,0,0,0);}
 {FA;int f=open("/dev/zero",O_RDONLY|O_CLOEXEC);posix_spawn_file_actions_adddup2(&a,f,f);go("dup2 same cloexec",S,&a,0,0,0);posix_spawn_file_actions_adddup2(&a,f,11);go("dup2 cloexec",S,&a,0,0,0);close(f);}
 {FA;posix_spawn_file_actions_addclose(&a,0);posix_spawn_file_actions_addclose(&a,9);go("close unopened",S,&a,0,0,0);}
 {FA;posix_spawn_file_actions_adddup2(&a,9,1);go("dup2 bad",S,&a,0,0,0);}
 {FA;posix_spawn_file_actions_addopen(&a,1,"/no/such",O_RDONLY,0);go("open bad",S,&a,0,0,0);}
 {FA;posix_spawn_file_actions_addopen(&a,12,"/etc/passwd",O_RDONLY|O_CLOEXEC,0);posix_spawn_file_actions_addopen(&a,13,"/etc/passwd",O_RDWR|O_APPEND,0);go("open cloexec",S,&a,0,0,0);}
 {FA;posix_spawn_file_actions_addchdir_np(&a,"/etc");posix_spawn_file_actions_addopen(&a,3,"passwd",O_RDONLY,0);go("chdir",S,&a,0,0,0);go("chdir rel prog","../work/spf",&a,0,0,0);posix_spawn_file_actions_addchdir_np(&a,"/no");go("chdir bad",S,&a,0,0,0);}
 {FA;int d=open("/etc",O_DIRECTORY|O_CLOEXEC);posix_spawn_file_actions_addfchdir_np(&a,d);go("fchdir",S,&a,0,0,0);posix_spawn_file_actions_addfchdir_np(&a,99);go("fchdir bad",S,&a,0,0,0);close(d);}
 {FA;printf("neg: %d %d %d %d %d\n",posix_spawn_file_actions_addclose(&a,-1),posix_spawn_file_actions_adddup2(&a,-1,2),posix_spawn_file_actions_adddup2(&a,2,-1),posix_spawn_file_actions_addopen(&a,-1,"/",0,0),posix_spawn_file_actions_addfchdir_np(&a,-1));posix_spawn_file_actions_adddup2(&a,0,5000);go("dup2 over limit",S,&a,0,0,0);}
 {FA;for(int i=0;i<300;i++){posix_spawn_file_actions_addopen(&a,3+i%5,"/dev/null",O_RDONLY,0);posix_spawn_file_actions_addclose(&a,3+i%5);}go("600 actions",S,&a,0,0,0);posix_spawn_file_actions_destroy(&a);}
 {FA;for(int f=3;f<20;f++)if(f!=R[1])posix_spawn_file_actions_addclose(&a,f);go("close all, pipe too",S,&a,0,0,0);posix_spawn_file_actions_adddup2(&a,R[1],3);go("then dup",S,&a,0,0,0);go("and bad prog","/no",&a,0,0,0);}
 {FA;posix_spawn_file_actions_addclose(&a,0);posix_spawn_file_actions_addclose(&a,1);posix_spawn_file_actions_addclose(&a,2);go("close std",S,&a,0,0,0);go("close std bad prog","/no",&a,0,0,0);}
 {char q[400]="/tmp/";for(int i=0;i<250;i++)strcat(q,"x");FA;posix_spawn_file_actions_addopen(&a,4,q,O_CREAT|O_WRONLY,0600);go("long name",S,&a,0,0,0);}
 {char p[50]="/tmp/changes";FA;posix_spawn_file_actions_addopen(&a,4,p,O_CREAT|O_WRONLY,0600);strcpy(p,"/no");go("path copied",S,&a,0,0,0);}
 for(int i=3;i<9;i++)dup2(0,i);CNT=0;{FA;posix_spawn_file_actions_adddup2(&a,R[1],3);posix_spawn_file_actions_adddup2(&a,R[1],4);posix_spawn_file_actions_adddup2(&a,R[1],5);posix_spawn_file_actions_adddup2(&a,R[1],6);posix_spawn_file_actions_adddup2(&a,R[1],7);go("many fds",S,&a,0,0,0);go("many fds bad","/no",&a,0,0,0);}for(int i=3;i<9;i++)close(i);CNT=0;
 {AT(POSIX_SPAWN_SETSIGMASK);sigset_t m;sigfillset(&m);posix_spawnattr_setsigmask(&t,&m);go("mask full",S,0,&t,0,0);sigemptyset(&m);sigaddset(&m,40);posix_spawnattr_setsigmask(&t,&m);go("mask 40",S,0,&t,0,0);}
 {sigset_t m,o;sigemptyset(&m);sigaddset(&m,SIGTERM);sigaddset(&m,SIGRTMAX);pthread_sigmask(SIG_BLOCK,&m,&o);go("inherit mask",S,0,0,0,0);pthread_sigmask(SIG_SETMASK,&o,0);}
 {AT(POSIX_SPAWN_SETSIGDEF);sigset_t m;sigemptyset(&m);sigaddset(&m,SIGPIPE);posix_spawnattr_setsigdefault(&t,&m);go("sigdef pipe",S,0,&t,0,0);sigfillset(&m);posix_spawnattr_setsigdefault(&t,&m);go("sigdef all",S,0,&t,0,0);}
 signal(SIGHUP,SIG_IGN);signal(SIGUSR1,(void(*)(int))abort);go("ign and handler",S,0,0,0,0);
 {AT(POSIX_SPAWN_SETPGROUP);go("pgrp 0",S,0,&t,0,0);posix_spawnattr_setpgroup(&t,99999);go("pgrp bad",S,0,&t,0,0);}
 {AT(POSIX_SPAWN_SETSID);go("setsid",S,0,&t,0,0);} {AT(POSIX_SPAWN_SETSID|POSIX_SPAWN_SETPGROUP);go("setsid+pgrp",S,0,&t,0,0);}
 {AT(POSIX_SPAWN_RESETIDS);go("resetids",S,0,&t,0,0);} {AT(POSIX_SPAWN_USEVFORK);go("usevfork",S,0,&t,0,0);} {AT(0xffff);go("all flags",S,0,&t,0,0);}
 {posix_spawnattr_t t;posix_spawnattr_init(&t);printf("sched %d %d %d\n",posix_spawnattr_setflags(&t,POSIX_SPAWN_SETSCHEDULER),posix_spawnattr_setschedpolicy(&t,SCHED_BATCH),posix_spawnattr_setschedparam(&t,&(struct sched_param){0}));go("sched",S,0,&t,0,0);}
 go("missing","/no/such",0,0,0,0);go("dir","/etc",0,0,0,0);go("not exec","/etc/passwd",0,0,0,0);go("p missing","nosuchprog",0,0,1,0);go("p empty","",0,0,1,0);go("empty","",0,0,0,0);
 {int f=open("/tmp/scr",O_CREAT|O_WRONLY,0755);dprintf(f,"echo script $0 $1 $2 >&%s\n",fs);close(f);go("no shebang","/tmp/scr",0,0,0,0);setenv("PATH","/tmp",1);go("p no shebang","scr",0,0,1,0);f=open("/tmp/bad",O_CREAT|O_WRONLY,0755);dprintf(f,"#!/no/interp\n");close(f);go("bad interp","/tmp/bad",0,0,0,0);
  setenv("PATH","/nope:/etc:/work:/tmp",1);go("p later dir","spf",0,0,1,0);chmod("/tmp/scr",0644);go("p not exec","scr",0,0,1,0);setenv("PATH","",1);go("p PATH empty","spf",0,0,1,0);unsetenv("PATH");go("p no PATH","sh",0,0,1,0);setenv("PATH","::",1);go("p PATH ::","spf",0,0,1,0);char*q=malloc(6000);memset(q,'a',5999);q[5999]=0;go("p long","x",0,0,1,0);setenv("PATH",q,1);go("p long dir","spf",0,0,1,0);go("p too long",q,0,0,1,0);setenv("PATH","/bin:/usr/bin",1);}
 {char*e[]={"ZZ=9","ZZ=8",0};go("env",S,0,0,0,e);char*e0[]={0};go("env none",S,0,0,0,e0);}
 {FA;posix_spawn_file_actions_addchdir_np(&a,"/work");go("p rel after chdir","./spf",&a,0,1,0);}
 {struct rlimit l;getrlimit(RLIMIT_NOFILE,&l);int fd[1100],n=0;struct rlimit s={40,l.rlim_max};setrlimit(RLIMIT_NOFILE,&s);while((fd[n]=open("/dev/null",O_CLOEXEC))>=0)n++;go("no fds left",S,0,0,0,0);go("no fds, bad","/no",0,0,0,0);close(fd[--n]);go("one fd left",S,0,0,0,0);go("one fd left bad","/no",0,0,0,0);while(n)close(fd[--n]);setrlimit(RLIMIT_NOFILE,&l);CNT=0;}
 {char big[200000];memset(big,'e',199999);big[199999]=0;char*e[]={big,0};go("env too big",S,0,0,0,e);}
 pthread_t th[4];for(int i=0;i<4;i++)pthread_create(th+i,0,spin,0);CNT=0;int bad=0;for(int i=0;i<500;i++){FA;posix_spawn_file_actions_addopen(&a,1,"/dev/null",1,0);pid_t p;char*av[]={"true",0};if(posix_spawnp(&p,i&1?"true":"nosuch",&a,0,av,environ)!=(i&1?0:ENOENT))bad++;else if(i&1){int s;waitpid(p,&s,0);bad+=s!=0;}posix_spawn_file_actions_destroy(&a);}printf("with threads bad %d\n",bad);_exit(0);}
