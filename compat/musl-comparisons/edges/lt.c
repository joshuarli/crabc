#include <stdio.h>
#include <stdlib.h>
#include <time.h>
static double T(void){struct timespec t;clock_gettime(1,&t);return t.tv_sec*1e9+t.tv_nsec;}
volatile long sink;
#define M(n,e) do{double best=1e99;for(int r=0;r<9;r++){double a=T();for(int i=0;i<100000;i++){sink+=(long)(e);}a=(T()-a)/100000;if(a<best)best=a;}printf("%s %.1f\n",n,best);}while(0)
int main(void){const char*z[]={0,"UTC","Europe/Berlin","EST5EDT,M3.2.0,M11.1.0"};for(int k=0;k<4;k++){if(z[k])setenv("TZ",z[k],1);char n[60];
#define Q(s) (sprintf(n,"%s/%s",z[k]?k==3?"posix":z[k]:"none",s),n)
M(Q("localtime_r"),({time_t t=1700000000+i*1000l;struct tm m;(long)localtime_r(&t,&m);}));M(Q("mktime"),({struct tm t={0};t.tm_year=120;t.tm_mday=i%28;t.tm_isdst=-1;mktime(&t);}));M(Q("tzset"),(tzset(),0));}}
