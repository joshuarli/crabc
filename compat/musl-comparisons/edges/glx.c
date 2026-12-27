#define _GNU_SOURCE
#include <glob.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <fnmatch.h>
#include <regex.h>
#include <wordexp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <locale.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
static unsigned s;static unsigned R(unsigned n){s=s*1103515245+12345;return(s>>16)%n;}
static void prs(const char*p){for(;*p;p++)if((unsigned char)*p<32||(unsigned char)*p>126)printf("\\%02x",(unsigned char)*p);else putchar(*p);}
static int eN;static int ef(const char*p,int e){eN++;return 0;}
static void dog(const char*p,int f){glob_t g;memset(&g,0,sizeof g);eN=0;g.gl_offs=2;errno=0;int r=glob(p,f,ef,&g);printf("glob ");prs(p);printf(" %x r=%d n=%zu e=%d",f,r,r?0:g.gl_pathc,eN);if(!r){for(size_t i=0;i<g.gl_pathc&&i<12;i++){putchar(' ');prs(g.gl_pathv[i+((f&GLOB_DOOFFS)?2:0)]);}globfree(&g);}puts("");}
static const char*A[]={"*","?","[","]","a","b","c",".","/","\\","-","!","^","{","}",",","~","é","\xff","\xc3","[a-c]","[!a]","[^b]","[[:alpha:]]","[[:foo:]]","[[=a=]]","[[.a.]]","[]a]","[a","[a-","\\*","**","A","0"," ","x/","../","./","$"};
static const char*B[]={".","*","+","?","(",")","[","]","{","}","|","^","$","\\","a","b","c","1","2",",","-","[^a]","[a-c]","[[:digit:]]","[[:x:]]","{1,2}","{2}","{,3}","{2,}","\\1","\\(","\\)","\\{","\\}","\\|","\\+","\\?","\\w","\\b","\\<","é","\xff","[é]","[b-a]","{300}","{1000000}","(a|b)","()","a*","\\","\n","A","_"," ","\\.","\\S","\\s","[]a]","[a]"};
static const char*C[]={"a","b","c","1","2","é","\xff","A","_"," ","\n",".","+","*","ab","{","}","(","\\"};
int main(int c,char**v){long N=atol(v[1]);s=atoi(v[2]);int show=c>3;setlocale(LC_ALL,"C.UTF-8");mkdir("/tmp/g",0755);chdir("/tmp/g");char*F[]={"a","b","ab","abc",".hid","A","é","a b","a*b","[a]","\\x","0","\xff\xfe","-","!","{a,b}","~","$x",0};for(char**p=F;*p;p++)close(open(*p,O_CREAT,0644));char*D[]={"d","d/e","d/.f","d/e/a","é1","x","ro",0};for(char**p=D;*p;p++)mkdir(*p,0755);close(open("d/e/abc",O_CREAT,0644));close(open("x/a",O_CREAT,0644));symlink("nowhere","broken");symlink("d","ln");
 unsigned long h=1;int G[]={0,GLOB_MARK,GLOB_NOSORT,GLOB_NOCHECK,GLOB_PERIOD,GLOB_NOESCAPE,GLOB_TILDE,GLOB_TILDE_CHECK,GLOB_DOOFFS,GLOB_APPEND*0,GLOB_ERR,GLOB_MARK|GLOB_PERIOD,GLOB_NOESCAPE|GLOB_NOCHECK};
 char*k=v[2]+strlen(v[2])-0;volatile long*I=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);fflush(stdout);for(;;){pid_t q=fork();if(!q){alarm(20);break;}int st;waitpid(q,&st,0);if(!st)return 0;printf(" CRASH\n");fflush(stdout);I[0]++;}
 for(long i=I[0];i<N;i++){I[0]=i;alarm(5);fflush(stdout);char p[300]="",t[300]="";s=atoi(v[2])*1000003u+i;int kind=R(3);if(kind==0){int n=1+R(5);while(n--)strcat(p,A[R(sizeof A/sizeof*A)]);int f=R(3)?G[R(13)]:G[R(13)]|G[R(13)];if(f&GLOB_NOSORT)f&=~GLOB_NOSORT;dog(p,f);}
  else if(kind==1){int n=1+R(6);while(n--)strcat(p,A[R(sizeof A/sizeof*A)]);n=R(6);while(n--)strcat(t,A[R(sizeof A/sizeof*A)]);int f=R(64);if(mbstowcs(0,p,0)==(size_t)-1)f&=~1;printf("fnm ");prs(p);printf(" ~ ");prs(t);printf(" %x %d\n",f,fnmatch(p,t,f));}
  else{int n=1+R(7);while(n--)strcat(p,B[R(sizeof B/sizeof*B)]);n=R(12);while(n--)strcat(t,C[R(sizeof C/sizeof*C)]);int f=R(2)?REG_EXTENDED:0;if(!R(4))f|=REG_ICASE;if(!R(4))f|=REG_NEWLINE;regex_t r;memset(&r,0,sizeof r);printf("re ");prs(p);printf(" ~ ");prs(t);printf(" %x",f);fflush(stdout);int e=regcomp(&r,p,f);char eb[100];size_t en=regerror(e,&r,eb,R(100));printf(" c=%d %zu",e,en);if(!e){regmatch_t m[10];memset(m,7,sizeof m);int ef=R(4);int x=regexec(&r,t,10,m,ef);printf(" nsub=%zu x=%d",r.re_nsub,x);if(!x)for(int i=0;i<=r.re_nsub&&i<10;i++)printf(" %d,%d",(int)m[i].rm_so,(int)m[i].rm_eo);regfree(&r);}puts("");}
 }}
