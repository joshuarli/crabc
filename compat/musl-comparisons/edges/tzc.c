#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ftw.h>
#include <unistd.h>
#include <sys/stat.h>
#include <pthread.h>
#include <errno.h>
static unsigned long h;static long cnt;static int V;
static void mix(unsigned long v){h=(h^v)*0x100000001b3ul;h^=h>>29;}
static void mixs(const char*s){while(*s)mix((unsigned char)*s++);mix(256);}
static void one(time_t t){struct tm a;memset(&a,0,sizeof a);if(!localtime_r(&t,&a)){mix(errno);return;}cnt++;mix(a.tm_sec|a.tm_min<<6|a.tm_hour<<12|a.tm_mday<<18);mix(a.tm_mon|a.tm_wday<<4|a.tm_yday<<8);mix(a.tm_year);mix(a.tm_isdst);mix(a.tm_gmtoff);mixs(a.tm_zone);char b[100];strftime(b,100,"%c %Z %z %s %G-%V",&a);mixs(b);
 if(V)printf("%ld %s\n",(long)t,b);
 for(int d=-1;d<3;d++)for(int o=-3600;o<=3600;o+=1800){struct tm c=a;c.tm_isdst=d;c.tm_sec+=o;errno=0;time_t r=mktime(&c);mix(r);mix(c.tm_hour*100+c.tm_isdst);mix(c.tm_gmtoff);mixs(c.tm_zone);if(V)printf("   mk %d %d %ld %d\n",d,o,(long)r,c.tm_isdst);}}
static void zone(const char*z){setenv("TZ",z,1);tzset();h=1;extern char*tzname[2];extern long timezone;extern int daylight;mixs(tzname[0]);mixs(tzname[1]);mix(timezone);mix(daylight);
 /* find offsets changes by stepping */ long prev=1e9;struct tm a;for(time_t t=-4000000000L;t<7000000000L;t+=5*86400+3601){localtime_r(&t,&a);long k=a.tm_gmtoff*2+a.tm_isdst;if(k!=prev&&prev!=1000000000){time_t lo=t-(5*86400+3601),hi=t;while(hi-lo>1){time_t m=lo+(hi-lo)/2;localtime_r(&m,&a);if(a.tm_gmtoff*2+a.tm_isdst==prev)lo=m;else hi=m;}one(lo);one(hi);one(hi-1800);one(hi+1800);localtime_r(&t,&a);k=a.tm_gmtoff*2+a.tm_isdst;}prev=k;if((t/86400)%50==0)one(t);}
 time_t x[]={0,-1,1L<<40,-(1L<<40),1L<<55,-(1L<<55),1L<<62,-67768040609740800,67767976233532799,67767976233532800,253402300799};for(int i=0;i<11;i++)one(x[i]);printf("%-32s %016lx %ld\n",z,h,cnt);cnt=0;}
static int w(const char*p,const struct stat*s,int f,struct FTW*q){if(f==FTW_F)zone(p+20);return 0;}
int main(int c,char**v){if(c>1){V=c>2;zone(v[1]);return 0;}
 const char*Z[]={"","UTC","UTC0","EST5EDT","EST5EDT,M3.2.0,M11.1.0","CET-1CEST,M3.5.0,M10.5.0/3","<+0330>-3:30<+0430>,J79/24,J263/24","AEST-10AEDT,M10.1.0,M4.1.0/3","IST-1GMT0,M10.5.0,M3.5.0/1","NZST-12NZDT,M9.5.0,M4.1.0/3","<-02>2<-01>,M3.5.0/-1,M10.5.0/0","XXX3","A1B","AB1","ABC","ABC25","ABC24:59:59","ABC-24:59:59DEF","EST5EDT4,0,364","EST5EDT,0/0,J365/23","EST5EDT,J60,J300","EST5EDT,59/2,300/2","WART4WARST,J1/0,J365/25","EST5EDT,M3.2.0/167,M11.1.0/-167",":Europe/Berlin","/nonexistent","garbage","../etc/passwd","EST5EDT,M13.1.0,M1.1.0","EST5EDT,M3.2.0","<A","<ABC>5","<ABC","LONGNAMEZONE5","X5","ABC+5","ABC-5:3:2","ABC5DEF+4:30,M3.2.0/2:30:15,M11.1.0/+3","Europe/Berlin ","EST5EDT ","UTC,M3.2.0,M11.1.0"};for(unsigned i=0;i<sizeof Z/sizeof*Z;i++)zone(Z[i]);
 nftw("/usr/share/zoneinfo",w,20,FTW_PHYS);}
