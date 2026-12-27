/* random scanf/printf formats with positional arguments, widths, flags, wide variants */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
#include <locale.h>
#include <errno.h>
static uint64_t S=1234567,H=14695981039346656037ull;static uint32_t R(void){S^=S<<13;S^=S>>7;S^=S<<17;return S>>16;}
static void h(const void*p,size_t n){const unsigned char*c=p;while(n--){H^=*c++;H*=1099511628211ull;}}
int main(int c,char**v){setlocale(LC_ALL,"C.UTF-8");long V=c>1?atol(v[1]):-1;for(long it=0;it<400000;it++){char f[80];int o=0;int pos=R()%3==0;int k=1+R()%3;for(int j=0;j<k;j++){if(R()%3==0)f[o++]=" x%:"[R()%4]=='%'?'y':"ab"[R()%2];f[o++]='%';if(pos){f[o++]='1'+R()%2;f[o++]='$';}for(int q=R()%3;q--;)f[o++]="-+ #0'"[R()%6];if(R()%2)o+=sprintf(f+o,"%d",R()%30);if(R()%3==0){f[o++]='.';if(R()%3)o+=sprintf(f+o,"%d",R()%25);}f[o++]='j';f[o++]="diouxX"[R()%6];}f[o]=0;int64_t a=(int64_t)((uint64_t)R()<<32|R())>>(R()%64),b=(int64_t)R()-R();char s[200];memset(s,1,200);errno=0;int n=snprintf(s,R()%100+1,f,a,b,a);int e=n<0?errno:0;h(&n,4);h(&e,4);h(s,200);
wchar_t wf[80],ws[100];mbstowcs(wf,f,80);wmemset(ws,1,100);errno=0;int m=swprintf(ws,R()%80+1,wf,a,b,a);h(&m,4);if(m>=0)h(ws,4*(m+1));
/* floats */ char g[40];int q=sprintf(g,"%%");for(int z=R()%3;z--;)g[q++]="-+ #0"[R()%5];if(R()%2)q+=sprintf(g+q,"%d",R()%40);if(R()%2)q+=sprintf(g+q,".%d",R()%40);if(R()%4==0)g[q++]='L';g[q++]="fFeEgGaA"[R()%8];g[q]=0;union{uint64_t u;double d;}x;x.u=(uint64_t)R()<<32|R();if(R()%2)x.d=(int)R()/(double)(1+R()%1000);char w[900];int l=strchr(g,'L')?snprintf(w,900,g,(long double)x.d):snprintf(w,900,g,x.d);h(&l,4);h(w,strlen(w));
/* scanf */ char in[60];int L=R()%40;for(int i=0;i<L;i++)in[i]="0123456789+-.eExXabnif ,\t%"[R()%27>25?0:R()%26];in[L]=0;const char*sf[]={"%d%n","%i%n","%x %n","%lf%n","%f,%n","%5d%3d%n","%*d%d%n","%[0-9]%n","%[^,],%n","%3c%n","%s %s%n","%u%n","%o%n","%a%n","%2$s%1$n","%hhd%n","%%%d%n"};int si=R()%17;char r1[64]={0},r2[64]={0};int nn=-5;int rr;if(si==5)rr=sscanf(in,sf[si],(int*)r1,(int*)r2,&nn);else if(si==10)rr=sscanf(in,sf[si],r1,r2,&nn);else if(si==14)rr=sscanf(in,sf[si],&nn,r1);else rr=sscanf(in,sf[si],r1,&nn);h(&rr,4);h(&nn,4);if(rr>0){double t;if(si==3){memcpy(&t,r1,8);if(t!=t)memset(r1,0,8);}if(si==4||si==13){float u;memcpy(&u,r1,4);if(u!=u)memset(r1,0,4);}h(r1,64);h(r2,64);}
if(it==V){printf("[%s] a=%ld b=%ld n=%d s=[%.100s]\nw m=%d [%ls]\n[%s] %a [%s]\nin=[%s] %s rr=%d nn=%d r1=%.20s\n",f,(long)a,(long)b,n,s,m,m>=0?ws:L"",g,x.d,w,in,sf[si],rr,nn,r1);return 0;}
if(V<0&&it%1000==999)printf("%ld %016llx\n",it,(unsigned long long)H);if(V<-1)printf("%ld %016llx\n",it,(unsigned long long)H);}}
