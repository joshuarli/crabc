#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <signal.h>
extern char**environ;static unsigned long long x=88172645463325252ull;static unsigned R(unsigned n){x^=x<<13;x^=x>>7;x^=x<<17;return (x>>20)%n;}
static void put(const char*p,const char*s,int m){int f=open(p,O_CREAT|O_WRONLY|O_TRUNC,0700);write(f,s,strlen(s));close(f);chmod(p,m);}
static void env(void){for(char**e=environ;e&&*e;e++)if(strncmp(*e,"LD_",3))printf(" [%s]",*e);puts("");}
int main(int ac,char**av){setvbuf(stdout,0,_IOFBF,1<<16);
 if(ac>1&&!strcmp(av[1],"show")){printf("argc %d",ac);for(int i=0;i<ac&&i<8;i++)printf(" <%.40s>",av[i]);env();return 3;}
 /* environment */
 char*st[8]={0};const char*N[]={"A","B","AB","LONGNAME","","A=B","C"},*V[]={"","1","two words","=","zz=yy"};
 for(int i=0;i<200000;i++){if(i%50==0){if(R(3)==0)clearenv();else if(R(4)==0){char**own=malloc(80);memcpy(own,(char*[]){"A=own","B=own","A=dup","junk","=x",0},48);environ=own;}printf("%d:",i);env();}
  const char*n=N[R(7)],*v=V[R(5)];errno=0;switch(R(6)){case 0:printf("s%d/%d ",setenv(n,v,R(2)),errno);break;case 1:printf("u%d/%d ",unsetenv(n),errno);break;case 2:{char*p=malloc(40);snprintf(p,40,"%s%s%s",n,R(4)?"=":"",v);printf("p%d/%d ",putenv(p),errno);break;}case 3:{char*p=getenv(n);printf("g%s ",p?p:"(null)");break;}case 4:{char*p=secure_getenv(n);printf("S%s ",p?p:"(null)");break;}case 5:if(environ&&environ[0]&&R(9)==0){char**e=calloc(20,8);int k=0;for(char**f=environ;*f&&k<18;f++)e[k++]=*f;environ=e;}break;}}
 puts("");clearenv();setenv("K","v",1);
 /* exec family */
 mkdir("/tmp/x1",0755);mkdir("/tmp/x2",0755);mkdir("/tmp/x3",0755);mkdir("/tmp/x2/dirprog",0755);char self[200];int l=readlink("/proc/self/exe",self,199);self[l]=0;
 put("/tmp/x1/noexec","#!/bin/sh\necho no\n",0600);put("/tmp/x2/noexec","#!/bin/sh\necho yes $0 $@\n",0700);put("/tmp/x1/plain","echo plain $0 $@\n",0700);put("/tmp/x1/badint","#!/nope\n",0700);put("/tmp/x2/badint","#!/bin/sh\necho second\n",0700);put("/tmp/x1/empty","",0700);put("/tmp/x1/garb","\177ELF garbage",0700);put("/tmp/x3/onlyno","x",0600);symlink(self,"/tmp/x2/prog");symlink("loop","/tmp/x1/loop");chmod("/tmp/x3",0755);
 const char*P[]={"/tmp/x1:/tmp/x2:/tmp/x3","/tmp/x2:/tmp/x1","","/nope:/tmp/x1",":/tmp/x2","/tmp/x2:","/tmp/x1/plain:/tmp/x2",0,"/tmp/x3","/tmp/x1::/tmp/x2"};const char*F[]={"noexec","plain","badint","empty","garb","onlyno","prog","dirprog","missing","loop","","/tmp/x2/prog","./prog","x2/prog","/tmp/x1","/tmp/x1/plain/z"};
 char*big=malloc(1<<20);memset(big,'q',1<<20);big[(1<<20)-1]=0;char*nm=malloc(5000);memset(nm,'n',4999);nm[4999]=0;
 for(int p=0;p<10;p++)for(int f=0;f<20;f++)for(int how=0;how<6;how++){const char*file=f<16?F[f]:f==16?"prog":f==17?nm:f==18?nm+4999-255:nm+4999-256;if(f>15&&how>3)continue;fflush(stdout);printf("P%d F%d how%d: ",p,f,how);fflush(stdout);pid_t c=fork();if(!c){alarm(5);chdir("/tmp/x2");if(P[p])setenv("PATH",P[p],1);else unsetenv("PATH");char*a[]={"arg0","show","b c",f==16?big:"",0},*e[]={"E=1","PATH=/tmp/x2",0};errno=0;dup2(1,2);
   switch(how){case 0:execvp(file,a);break;case 1:execvpe(file,a,e);break;case 2:execlp(file,"zero","show",(char*)0);break;case 3:execv(file,a);break;case 4:execle(file,"zero","show","x",(char*)0,e);break;case 5:execl(file,"zero","show",(char*)0);}
   printf("errno %d\n",errno);fflush(stdout);_exit(9);}int s;waitpid(c,&s,0);printf("  status %x\n",s);}
 const char*C[]={"exit 3","kill -9 $$","echo out; exit 1","nosuchcmd","true",":","cat </dev/null","exec 1>&-; echo z","trap '' INT; kill -INT $$; echo alive"};for(int i=0;i<9;i++){fflush(stdout);int r=system(C[i]);printf("system %x\n",r);fflush(stdout);FILE*q=popen(C[i],"r");char b[100];int k=0;while(q&&fgets(b,100,q))k+=strlen(b);printf("popen %d %x\n",k,pclose(q));}
 printf("%d %d\n",!!system(0),popen("true","q")==0);signal(SIGCHLD,SIG_IGN);printf("ign %d",system("exit 4"));printf(" %d\n",errno);puts("end");}
