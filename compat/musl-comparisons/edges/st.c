#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>
#include <ctype.h>
#include <inttypes.h>
#include <arpa/inet.h>
static double T(void){struct timespec t;clock_gettime(1,&t);return t.tv_sec*1e9+t.tv_nsec;}
volatile long sink;
#define M(n,e) do{double best=1e99;for(int r=0;r<7;r++){double a=T();for(int i=0;i<200000;i++){sink+=(long)(e);}a=(T()-a)/200000;if(a<best)best=a;}printf("%s %.1f\n",n,best);}while(0)
int main(void){char*e;wchar_t*w;struct in6_addr a6;char b[200];char*v[]={"7","12345","-1234567890123456789","deadbeefcafebabe","0x7fff"};int x,y;
M("atoi1",atoi(v[0]));M("atoi5",atoi(v[1]));M("strtol5",strtol(v[1],&e,10));M("strtol19",strtol(v[2],&e,10));M("strtoul16",strtoul(v[3],&e,16));M("strtol0x",strtol(v[4],&e,0));M("strtoull19",strtoull(v[2]+1,&e,10));M("wcstol5",wcstol(L"12345",&w,10));M("strtod",strtod("3.14159",&e));M("strtod17",strtod("0.12345678901234567",&e));M("strtof",strtof("3.5",&e));M("sscanf",sscanf("12 34","%d %d",&x,&y));M("inet_pton4",inet_pton(2,"192.168.1.1",&a6));M("inet_pton6",inet_pton(10,"2001:db8::1:2",&a6));M("ntop6",(long)inet_ntop(10,&a6,b,99));M("itoa",sprintf(b,"%d",12345));M("dtoa",sprintf(b,"%g",3.14159));M("dtoa17",sprintf(b,"%.17g",0.1));M("strs",sprintf(b,"%s-%s","abc","def"));M("tolower",tolower('A'+(i&15)));M("strcasecmp",strcasecmp("Content-Length","content-length"));M("strtoimax",strtoimax("99",&e,10));M("strcmp",strcmp(v[1],"12346"));M("strncasecmp",strncasecmp("Content-Length","content-lengtx",14));M("strtok",({char q[]="a b c d";char*s;long n=0;for(char*p=strtok_r(q," ",&s);p;p=strtok_r(0," ",&s))n++;n;}));M("qsort8",({int q[8]={5,3,8,1,9,2,7,4};int c(const void*a,const void*b){return*(int*)a-*(int*)b;}qsort(q,8,4,c);q[0];}));M("bsearch",(long)strpbrk("hello world","xyzw"));M("strsep",({char q[]="a:b:c";char*p=q;long n=0;while(strsep(&p,":"))n++;n;}));M("mktime",({struct tm t={0};t.tm_year=120;t.tm_mday=i%28;mktime(&t);}));M("gmtime",({time_t t=i*100000l;struct tm m;(long)gmtime_r(&t,&m);}));M("localtime",({time_t t=i*100000l;struct tm m;(long)localtime_r(&t,&m);}));M("strftime",({struct tm t={0};t.tm_mday=1;strftime(b,99,"%Y-%m-%d %H:%M:%S",&t);}));M("mbrtowc",({wchar_t c;mbstate_t s={0};mbrtowc(&c,"\xc3\xa9",2,&s);}));M("rand",rand());M("getenv",(long)getenv("NOPE"));M("strdup",({char*p=strdup("hello");free(p);0;}));M("strerror",(long)strerror(2));M("snprintf_x",snprintf(b,99,"%08x",i));}
