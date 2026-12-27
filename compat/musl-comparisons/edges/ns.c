#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <resolv.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <net/ethernet.h>
#include <netinet/ether.h>
#include <sys/mman.h>
#include <signal.h>
#include <unistd.h>
static unsigned long long x=88172645463325252ull;static unsigned R(unsigned n){x^=x<<13;x^=x>>7;x^=x<<17;return (x>>20)%n;}
static uint64_t HH[9];static int sec;static int trace;
#define H HH[sec]
static void h(const void*p,size_t n){const unsigned char*q=p;while(n--)H=(H^*q++)*1099511628211ull;}static void hi(long v){h(&v,8);if(trace)printf("%d:%ld ",sec,v);}
static long it;static void fault(int s,siginfo_t*i,void*c){dprintf(1,"FAULT %ld\n",it);_exit(1);}
static const char*nm(char*b){int l=0;int n=R(6);for(int i=0;i<n;i++){int k=R(20)?1+R(9):R(70);while(k--)b[l++]=R(30)?"abcXYZ019-_"[R(11)]:R(255)+1;if(R(12))b[l++]='.';if(R(40)==0)b[l++]='.';}b[l]=0;return b;}
int main(int ac,char**av){long N=atol(av[1]);x+=atol(av[2]);struct sigaction sa={.sa_sigaction=fault,.sa_flags=SA_SIGINFO};sigaction(SIGSEGV,&sa,0);
 unsigned char*G=mmap(0,12288,3,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);mprotect(G+8192,4096,0);unsigned char*E=G+8192;
 trace=ac>4;for(it=0;it<N;it++){if(it%atoi(av[3])==0){printf("%ld",it);for(int i=0;i<9;i++)printf(" %016lx",HH[i]),HH[i]=0;puts("");fflush(stdout);}
  int n=R(4)?12+R(200):R(1200);unsigned char*m=E-n;for(int i=0;i<n;i++)m[i]=R(3)?R(8):R(256);
  if(n>=12){memset(m,0,12);m[0]=R(256);m[2]=R(256);m[5]=R(3);m[7]=R(6);m[9]=R(3);m[11]=R(3);
   /* mostly well formed records, then damage */
   int p=12,q=m[5];int rr=m[7]+m[9]+m[11];for(int i=0;i<q+rr&&p<n;i++){for(int l=R(4);l>0&&p<n-2;l--){int k=1+R(6);m[p++]=k;while(k--&&p<n)m[p++]='a'+R(26);}if(p<n){if(R(2)&&p<n-1){m[p++]=0xc0;m[p++]=R(3)?12:R(p);}else m[p++]=0;}
    if(p+4>n)break;m[p++]=0;m[p++]="\1\34\5\17\20\41"[R(6)];m[p++]=0;m[p++]=1;if(i>=q){if(p+6>n)break;for(int k=0;k<4;k++)m[p++]=R(256);int d=R(20)?R(24):R(300);m[p++]=d>>8;m[p++]=d;p+=d;}}
   if(R(3)==0)m[R(n)]=R(256);if(R(5)==0){n=12+R(n-11);memmove(E-n,m,n);m=E-n;}}
  char b[1100],c[1100];int o=n?R(n+1):0;
  sec=1;if(o<n){memset(b,0,1100);int sz=R(5)?1024:R(60);int r=dn_expand(m,E,m+o,b,sz);hi(r);if(r>=0)h(b,strlen(b));r=dn_skipname(m+o,E);hi(r);r=ns_name_uncompress(m,E,m+o,b,sz);hi(r);}
  sec=2;ns_msg M;errno=0;int r=ns_initparse(m,n,&M);hi(r);if(r)hi(0);else{hi(ns_msg_id(M));for(int f=0;f<ns_f_max;f++)hi(ns_msg_getflag(M,f));for(int s=0;s<4;s++){int k=ns_msg_count(M,s);hi(k);for(int j=0;j<=k&&j<9;j++){ns_rr rr;int w=R(4)?j:(int)R(k+2)-1;errno=0;r=ns_parserr(&M,s,w,&rr);hi(r);if(r)hi(0);else{h(ns_rr_name(rr),strlen(ns_rr_name(rr)));sec=7;hi(ns_rr_type(rr));hi(ns_rr_class(rr));hi(ns_rr_ttl(rr));hi(ns_rr_rdlen(rr));hi(ns_rr_rdata(rr)?ns_rr_rdata(rr)-m:-1);sec=2;}}}}
sec=3;
  unsigned char out[600];memset(out,0,600);const unsigned char*dp[12]={out+2,0};int at=2;if(R(4)==0)dp[0]=0;for(int j=0;j<5;j++){nm(c);int room=R(6)?300:R(30);if(at+room>590)break;r=dn_comp(c,out+at,room,0,0);hi(r);if(r>0){h(out+at,r);at+=r;}}
  sec=4;nm(c);r=res_mkquery(0,c,1,1+R(255),0,0,0,out,R(9)?512:R(80));hi(r);if(r>2)h(out+2,r-2);
  /* text forms */
sec=5;{struct ether_addr e,*ep;char t[60];int l=0;for(int j=0;j<(R(9)?6:R(8));j++)l+=sprintf(t+l,"%s%x",j?R(30)?":":"-":"",R(9)?R(256):R(4096));ep=ether_aton_r(t,&e);hi(!!ep);if(ep){h(&e,6);char u[30];h(ether_ntoa_r(&e,u),strlen(u));}}
sec=6;if(R(4)==0){char t[80];nm(t);if(R(2))snprintf(t,80,"%d.%d.%d.%d",R(300),R(256),R(256),R(256));if(R(3)==0)snprintf(t,80,"%x:%x::%x%s",R(65536),R(70000),R(65536),R(3)?"":"%1");struct addrinfo hn={.ai_flags=AI_NUMERICHOST|(R(2)?AI_PASSIVE:0),.ai_family=(int[]){0,AF_INET,AF_INET6}[R(3)],.ai_socktype=R(4)},*ai=0;char sv[20];snprintf(sv,20,R(4)?"%d":"0%x",R(70000));int rc=getaddrinfo(R(8)?t:0,R(5)?sv:0,&hn,&ai);hi(rc);for(struct addrinfo*a=ai;!rc&&a;a=a->ai_next){hi(a->ai_family*100+a->ai_socktype*10+a->ai_protocol);h(a->ai_addr,a->ai_addrlen);char hh[100],ss[40];int g=getnameinfo(a->ai_addr,a->ai_addrlen,hh,R(9)?100:R(20),ss,R(9)?40:R(5),NI_NUMERICHOST|NI_NUMERICSERV);hi(g);if(!g){h(hh,strlen(hh));h(ss,strlen(ss));}}if(!rc)freeaddrinfo(ai);}
 }printf("end %016lx\n",H);}
