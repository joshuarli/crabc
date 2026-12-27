#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/mman.h>
static void cpy(const char*z,const char*to){char s[200],b[8192];sprintf(s,"/usr/share/zoneinfo/%s",z);int f=open(s,0),o=open("/tmp/zz.new",O_CREAT|O_TRUNC|O_WRONLY,0644);long n;while((n=read(f,b,8192))>0)write(o,b,n);close(f);close(o);rename("/tmp/zz.new",to);}
static void show(const char*w,time_t t){struct tm*a=localtime(&t);char b[80];strftime(b,80,"%F %T %Z %z",a);printf("%-34s %s | %s %s %ld %d | %s",w,b,tzname[0],tzname[1],timezone,daylight,ctime(&t));}
static _Atomic int stop,bad;static void*th(void*v){long k=(long)v;while(!stop){time_t t=1700000000+k;struct tm a;localtime_r(&t,&a);if(a.tm_gmtoff!=3600&&a.tm_gmtoff!=-18000)bad++;if(strcmp(a.tm_zone,"CET")&&strcmp(a.tm_zone,"EST"))bad++;char b[50];strftime(b,50,"%Z",&a);time_t u=mktime(&a);if(u-t!=0&&labs(u-t)!=6*3600)bad++;}return 0;}
static char E1[]="TZ=Europe/Berlin",E2[]="TZ=America/New_York";
int main(){setvbuf(stdout,0,_IOLBF,0);time_t W=1700000000,S=1690000000;unsetenv("TZ");show("no TZ no /etc/localtime",W);
 cpy("Asia/Tokyo","/etc/localtime");show("localtime appears later",W);setenv("TZ","UTC0",1);show("UTC0",W);unsetenv("TZ");show("unset again",W);
 cpy("Europe/Paris","/etc/localtime");show("file replaced",W);tzset();show("file replaced, tzset",W);setenv("TZ","",1);show("empty",W);unsetenv("TZ");show("unset after replace",W);
 cpy("Europe/Berlin","/tmp/z");setenv("TZ",":/tmp/z",1);show(":/tmp/z",S);cpy("Asia/Kolkata","/tmp/z");tzset();show("replaced same TZ",S);setenv("TZ","/tmp/z",1);show("other spelling",S);
 unlink("/tmp/z");setenv("TZ",":/tmp/z",1);show("gone",S);
 {char b[9000];int f=open("/usr/share/zoneinfo/Europe/Berlin",0);long n=read(f,b,9000);for(long c=0;c<0;c++){int o=open("/tmp/cut",O_CREAT|O_TRUNC|O_WRONLY,0644);write(o,b,c);close(o);char z[20];sprintf(z,"/tmp//////cut%s","");setenv("TZ","A0",1);tzset();setenv("TZ","/tmp/cut",1);char w[30];sprintf(w,"cut at %ld",c);if(c==0||c>=44&&0||c>2000)show(w,S);}}
 int o=open("/tmp/junk",O_CREAT|O_WRONLY,0644);char j[500];memset(j,'x',500);write(o,j,500);close(o);setenv("TZ","/etc",1);show("dir",S);setenv("TZ","Etc/../Europe/Berlin",1);show("dots",S);
 setenv("TZDIR","/tmp",1);setenv("TZ","Europe/Berlin",1);show("TZDIR",S);
 putenv(E1);pthread_t t[8];for(long i=0;i<8;i++)pthread_create(t+i,0,th,(void*)i);for(int i=0;i<200000;i++){putenv(i&1?E1:E2);if(i%16==0)tzset();}stop=1;for(int i=0;i<8;i++)pthread_join(t[i],0);printf("threads bad %d\n",bad);
 unlink("/etc/localtime");}
