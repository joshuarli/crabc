#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <locale.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/time.h>
static unsigned long s;static unsigned R(unsigned n){s=s*6364136223846793005ul+1442695040888963407ul;return(s>>33)%n;}
static void pt(struct tm*t){printf(" %d %d %d %d %d %d %d %d %d %ld %s",t->tm_sec,t->tm_min,t->tm_hour,t->tm_mday,t->tm_mon,t->tm_year,t->tm_wday,t->tm_yday,t->tm_isdst,(long)t->tm_gmtoff,t->tm_zone?t->tm_zone:"-");}
static const char*Z[]={"UTC0","Europe/Berlin","America/New_York","Australia/Lord_Howe","Asia/Kolkata","America/St_Johns","Africa/Casablanca","Asia/Tehran","Pacific/Apia","Europe/Dublin","EST5EDT,M3.2.0,M11.1.0","<-03>3<-02>,M3.5.0/-2,M10.5.0/-1","America/Sao_Paulo","Antarctica/Troll","Asia/Gaza","XXX-14:30YYY,J1,J365/24"};
static const char*D="aAbBcCdDeFgGhHIjklmMnpPrRsStTuUvVwWxXyYzZ%+E";
static const char*S[]={"Mon","Tuesday","jan","February","may","12","07","2026","26","31","59","60","24","0","1","am","PM","+0100","-05:30","Z","UTC","CET","1700000000",":","/","-"," ","  ","T","%","-5","366","99999","1/2/03","10:20:30","é","53","100","+12026"};
static int ri(int k){return R(8)?R(k*2+3)-1:R(3)?(int)R(100000)-50000:(int)(R(2)?2147483647-R(100):-2147483647+R(100));}
int main(int c,char**v){setvbuf(stdout,0,_IOFBF,1<<16);setlocale(LC_ALL,"C.UTF-8");long N=atol(v[1]);volatile long*I=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);for(;;){pid_t p=fork();if(!p)break;int st;waitpid(p,&st,0);if(!st)return 0;printf(" CRASH %ld\n",I[0]);fflush(stdout);I[0]++;}
 for(long i=I[0];i<N;i++){I[0]=i;s=atoi(v[2])*1000003ul+i;R(1);R(1);alarm(5);if(i%64==0||i==I[0]&&!getenv("TZ")){}setenv("TZ",Z[(i/50)%16],1);
  int k=R(5);struct tm t={0};char o[500],f[100]="";errno=0;
  if(k==0){t.tm_sec=ri(60);t.tm_min=ri(60);t.tm_hour=ri(24);t.tm_mday=ri(31);t.tm_mon=ri(12);t.tm_year=R(4)?70+R(100):ri(200);t.tm_isdst=(int)R(4)-1;t.tm_wday=77;time_t r=R(4)?mktime(&t):timegm(&t);printf("mk %ld e=%d",(long)r,errno);pt(&t);}
  else if(k==1){/* near a change */int y=2000+R(37);struct tm a={R(60),R(60),R(5),1+R(31),R(2)?2+R(2):8+R(3),y-1900,0,0,(int)R(3)-1};t=a;time_t r=mktime(&t);printf("ch %ld",(long)r);pt(&t);struct tm b=a;b.tm_isdst=-1;b.tm_hour+=1;r=mktime(&b);printf(" | %ld",(long)r);pt(&b);char q[60];strftime(q,60,"%s %z %Z %c",&b);printf(" %s",q);}
  else if(k==2){t.tm_sec=R(61);t.tm_min=R(60);t.tm_hour=R(24);t.tm_mday=1+R(31);t.tm_mon=R(12);t.tm_year=R(3)?R(300)-100:(int)R(200000)-100000;t.tm_wday=R(7);t.tm_yday=R(366);t.tm_isdst=R(3)-1;t.tm_gmtoff=((int)R(30)-15)*1800;t.tm_zone="ZN";if(!R(6)){t.tm_mon=ri(12);t.tm_wday=ri(7);t.tm_hour=ri(24);t.tm_yday=ri(366);}int n=1+R(4);while(n--){char*p=f+strlen(f);if(!R(5))*p++="x é"[R(3)?0:1];*p++='%';if(!R(4))*p++="+-_0^#"[R(4)];if(!R(4))p+=sprintf(p,"%d",R(14));if(!R(6))*p++="EO"[R(2)];*p++=D[R(strlen(D)-1)];*p=0;}int m=R(3)?400:R(30);memset(o,'#',400);size_t r=strftime(o,m,f,&t);o[400]=0;printf("sf %s | %d %zu ",f,m,r);if(r)printf("%s",o);}
  else if(k==3){int n=1+R(4);char in[300]="";while(n--){char*p=f+strlen(f);*p++='%';if(!R(8))*p++="+-_0"[R(4)];if(!R(8))p+=sprintf(p,"%d",1+R(6));if(!R(8))*p++="EO"[R(2)];*p++=D[R(strlen(D)-1)];if(R(3))*p++=" :/-T"[R(5)];*p=0;}n=1+R(6);while(n--)strcat(in,S[R(sizeof S/sizeof*S)]);memset(&t,0,sizeof t);char*e=strptime(in,f,&t);printf("sp %s | %s | %ld",f,in,e?(long)(e-in):-1L);if(e)pt(&t);}
  else{/* round trip */time_t w=(long)R(2147483647)*(R(4)?1:3)-(R(4)?0:3000000000L);struct tm g;localtime_r(&w,&g);static const char*F[]={"%Y-%m-%d %H:%M:%S","%c","%a, %d %b %Y %T %z","%D %r","%s","%F %R","%j %Y %H","%G-W%V-%u","%U %w %Y","%C%y %B %e %I%p"};int q=R(10);strftime(o,200,F[q],&g);memset(&t,0,sizeof t);t.tm_isdst=-1;char*e=strptime(o,F[q],&t);printf("rt %d %s %ld",q,o,e?(long)(e-o):-1L);if(e)pt(&t);struct tm u=t;if(e)printf(" %ld",(long)mktime(&u));char ab[40];if(g.tm_year<8000){asctime_r(&g,ab);printf(" %.24s",ab);}}
  putchar('\n');fflush(stdout);}}
