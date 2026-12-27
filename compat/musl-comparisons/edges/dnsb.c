#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <signal.h>
#include <netdb.h>
#include <resolv.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <pthread.h>
typedef unsigned char u8;
static int seen;
/* the first label of the name says what the server does */
static int put16(u8*p,int v){p[0]=v>>8;p[1]=v;return 2;}
static int rr(u8*p,int type,int ttl,const void*d,int n){int k=0;k+=put16(p,0xc00c);k+=put16(p+k,type);k+=put16(p+k,1);k+=put16(p+k,0);k+=put16(p+k,ttl);k+=put16(p+k,n);memcpy(p+k,d,n);return k+n;}
static int build(const u8*q,int qn,u8*o,int tcp,char*op,int*delay,int*type){
  int l=q[12];memcpy(op,q+13,l);op[l]=0;int i=12;while(q[i])i+=q[i]+1;i++;*type=q[i]<<8|q[i+1];int e=i+4;memcpy(o,q,e);o[2]=0x81;o[3]=0x80;o[10]=o[11]=0;put16(o+6,0);put16(o+8,0);int n=e,c=0;*delay=0;int T=*type;
  #define A4(a,b) ({u8 x[4]={10,0,a,b};n+=rr(o+n,1,60,x,4);c++;})
  #define A6(b) ({u8 x[16]={0xfd,0,[15]=b};n+=rr(o+n,28,60,x,16);c++;})
  #define IS(s) (!strcmp(op,s))
  if(!strncmp(op,"slow",4))*delay=atoi(op+4);
  if(IS("silent"))return 0;
  if(IS("quiet4")&&T==1)return 0; if(IS("quiet6")&&T==28)return 0;
  if(IS("nx")){o[3]=0x83;return n;} if(IS("sf")){o[3]=0x82;return n;} if(IS("refused")){o[3]=0x85;return n;} if(IS("notimp")){o[3]=0x84;return n;} if(IS("formerr")){o[3]=0x81;return n;}
  if(IS("nx4")){if(T==1)o[3]=0x83;else A6(1);} else if(IS("sf6")){if(T==28)o[3]=0x82;else A4(1,1);} else if(IS("sf4")){if(T==1)o[3]=0x82;else A6(1);}
  else if(IS("nodata"));
  else if(IS("only4")){if(T==1)A4(1,1);} else if(IS("only6")){if(T==28)A6(1);}
  else if(IS("many")){if(T==1)for(int k=0;k<(tcp?100:20);k++)A4(k,1);if(!tcp)o[2]|=2;}
  else if(IS("tc")){if(!tcp)o[2]|=2;else if(T==1)A4(9,9);}
  else if(IS("tcdead")||IS("tcclose")||IS("tcpart")||IS("tcsilent")||IS("tcshort")){if(!tcp)o[2]|=2;if(T==1)A4(8,8);}
  else if(IS("cname")){u8 x[]={3,'f','o','o',3,'b','a','r',0};n+=rr(o+n,5,60,x,9);c++;int off=n-9;if(T==1){u8 y[4]={10,1,1,1};int s=n;n+=rr(o+n,1,60,y,4);put16(o+s,0xc000|off);c++;}}
  else if(IS("loop")){u8 x[]={0xc0,(u8)(n+12)};n+=rr(o+n,5,60,x,2);c++;}
  else if(IS("badlen")){A4(1,1);o[n-5]=200;} else if(IS("len3")){u8 x[3]={1,2,3};if(T==1){n+=rr(o+n,1,60,x,3);c++;}} else if(IS("len5")){u8 x[5]={1,2,3,4,5};if(T==1){n+=rr(o+n,1,60,x,5);c++;}}
  else if(IS("count")){A4(1,1);c=30;} else if(IS("cutoff")){A4(1,1);n-=3;} else if(IS("hdr"))return 12; else if(IS("tiny"))return 5;
  else if(IS("noq")){memmove(o+12,o+e,n-e);n=12;o[5]=0;u8 y[4]={10,2,2,2};n+=rr(o+n,1,60,y,4);c++;}
  else if(IS("class")){if(T==1){A4(1,1);o[n-11]=3;}}
  else if(IS("badchar")){u8 x[]={3,'f',' ','o',0};n+=rr(o+n,5,60,x,5);c++;if(T==1)A4(3,3);}
  else if(T==1)A4(1,l);else if(T==28)A6(l);else if(T==12){u8 x[]={4,'h','o','s','t',4,'t','e','s','t',0};n+=rr(o+n,12,60,x,11);c++;}else if(T==16){u8 x[]={3,'a','b','c'};n+=rr(o+n,16,60,x,4);c++;}
  put16(o+6,c);return n;}
static long ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000+t.tv_nsec/1000000;}
static void serve(const char*ip,int bad){int u=socket(AF_INET,SOCK_DGRAM,0),t=socket(AF_INET,SOCK_STREAM,0),one=1,u2=socket(AF_INET,SOCK_DGRAM,0);setsockopt(t,SOL_SOCKET,SO_REUSEADDR,&one,4);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(53)};inet_pton(AF_INET,ip,&a.sin_addr);if(bind(u,(void*)&a,sizeof a))perror("bind");bind(t,(void*)&a,sizeof a);listen(t,50);
 static struct{long at;int n;u8 b[4096];struct sockaddr_in to;}Q[64];static int cnt[4];char last[70]="";
 for(;;){struct pollfd p[]={{u,POLLIN},{t,POLLIN}};poll(p,2,20);for(int i=0;i<64;i++)if(Q[i].n&&Q[i].at<=ms()){sendto(u,Q[i].b,Q[i].n,0,(void*)&Q[i].to,sizeof a);Q[i].n=0;}
  if(p[0].revents){u8 b[4096],o[8192];struct sockaddr_in f;socklen_t fl=sizeof f;long n=recvfrom(u,b,4096,0,(void*)&f,&fl);if(n<12||bad)continue;char op[70];int d,T;int m=build(b,n,o,0,op,&d,&T);if(strcmp(op,last)){strcpy(last,op);cnt[0]=cnt[1]=0;}int k=cnt[T==28]++;
   if(!strcmp(op,"third")&&k<1)continue; if(!strcmp(op,"sfonce")&&k<1)o[3]=0x82;
   if(!strcmp(op,"wrongid")){o[0]^=1;sendto(u,o,m,0,(void*)&f,fl);o[0]^=1;} if(!strcmp(op,"wrongsrc")){u8 z=o[m-1];o[m-1]=99;sendto(u2,o,m,0,(void*)&f,fl);o[m-1]=z;usleep(20000);} if(!strcmp(op,"junk")){sendto(u,"hello",5,0,(void*)&f,fl);sendto(u,o,0,0,(void*)&f,fl);} if(!strcmp(op,"dup")){sendto(u,o,m,0,(void*)&f,fl);}
   if(!m)continue;if(d){for(int i=0;i<64;i++)if(!Q[i].n){Q[i].n=m;memcpy(Q[i].b,o,m);Q[i].to=f;Q[i].at=ms()+d;break;}}else sendto(u,o,m,0,(void*)&f,fl);}
  if(p[1].revents){int c=accept(t,0,0);if(fork()==0){alarm(20);u8 l[2],b[4096],o[8192];while(recv(c,l,2,MSG_WAITALL)==2){int n=l[0]<<8|l[1];recv(c,b,n,MSG_WAITALL);char op[70];int d,T;int m=build(b,n,o+2,1,op,&d,&T);put16(o,m);if(!strcmp(op,"tcclose"))exit(0);if(!strcmp(op,"tcsilent")){sleep(15);exit(0);}if(!strcmp(op,"tcpart")){write(c,o,m/2);sleep(1);write(c,o+m/2,m+2-m/2);}else if(!strcmp(op,"tcshort")){write(c,o,m/2);exit(0);}else write(c,o,m+2);}exit(0);}close(c);while(waitpid(-1,0,WNOHANG)>0);}
 }}
static void conf(const char*s){FILE*f=fopen("/etc/resolv.conf","w");fputs(s,f);fclose(f);}
static void look(FILE*out,const char*n,int fam){long t=ms();errno=0;struct addrinfo h={.ai_family=fam,.ai_socktype=SOCK_STREAM,.ai_flags=AI_CANONNAME},*r=0;int e=getaddrinfo(n,"80",&h,&r);int er=errno;t=ms()-t;fprintf(out,"%-10s fam %-2d %s%s ~%.1fs",n,fam,gai_strerror(e),e==EAI_SYSTEM?strerror(er):"",((t+150)/500)/2.0);int c=0;for(struct addrinfo*a=r;a;a=a->ai_next){char b[60];getnameinfo(a->ai_addr,a->ai_addrlen,b,60,0,0,NI_NUMERICHOST);if(c++<3)fprintf(out," %s",b);}fprintf(out," n=%d cn=%s\n",c,r&&r->ai_canonname?r->ai_canonname:"-");if(r)freeaddrinfo(r);}
struct j{const char*n;int f;char*b;size_t s;};static void*jr(void*v){struct j*j=v;FILE*f=open_memstream(&j->b,&j->s);look(f,j->n,j->f);fclose(f);return 0;}
static void all(const char*title,const char**names,int nn,int f0){static int fam[]={AF_UNSPEC,AF_INET,AF_INET6};printf("== %s\n",title);struct j j[200];pthread_t t[200];int k=0;for(int i=0;i<nn;i++)for(int f=f0;f<3;f++){j[k]=(struct j){names[i],fam[f]};pthread_create(t+k,0,jr,j+k);k++;if(f0==2)break;}for(int i=0;i<k;i++){pthread_join(t[i],0);fputs(j[i].b,stdout);}fflush(stdout);}
int main(){setvbuf(stdout,0,_IOLBF,0);int s=socket(AF_INET,SOCK_DGRAM,0);struct ifreq ir={.ifr_name="lo"};ioctl(s,SIOCGIFFLAGS,&ir);ir.ifr_flags|=IFF_UP;ioctl(s,SIOCSIFFLAGS,&ir);
 char sv[4096];FILE*o=fopen("/etc/resolv.conf","r");size_t sn=o?fread(sv,1,4095,o):0;sv[sn]=0;
 pid_t a=fork();if(!a)serve("127.0.0.1",0);pid_t b=fork();if(!b)serve("127.0.0.2",1);usleep(200000);
 const char*N[]={"ok.t","nx.t","sf.t","refused.t","notimp.t","formerr.t","nx4.t","sf6.t","sf4.t","nodata.t","only4.t","only6.t","many.t","tc.t","tcclose.t","tcpart.t","tcsilent.t","tcshort.t","cname.t","loop.t","badlen.t","len3.t","len5.t","count.t","cutoff.t","hdr.t","tiny.t","noq.t","class.t","badchar.t","quiet4.t","quiet6.t","slow1500.t","slow3000.t","third.t","sfonce.t","wrongid.t","wrongsrc.t","junk.t","dup.t","silent.t"};int nn=sizeof N/sizeof*N;
 conf("nameserver 127.0.0.1\n");for(int i=0;i<nn;i+=14)all("one server",N+i,nn-i<14?nn-i:14,0);
 const char*M[]={"ok.t","nx.t","sf.t","silent.t","tc.t","slow1500.t"};
 conf("nameserver 127.0.0.2\nnameserver 127.0.0.1\n");all("first silent",M,6,0);
 conf("nameserver 127.0.0.3\nnameserver 127.0.0.1\n");all("first closed",M,6,0);
 conf("nameserver 127.0.0.3\n");all("only closed",M,2,0);
 conf("nameserver 127.0.0.2\noptions timeout:1 attempts:3\n");all("timeout 1 attempts 3",M,2,0);
 conf("nameserver 127.0.0.2\noptions timeout:2 attempts:1\n");all("timeout 2 attempts 1",M,2,0);
 conf("search a.t b.t\nnameserver 127.0.0.1\noptions ndots:2\n");const char*S[]={"ok","nx","ok.x","sf","nodata","silent."};all("search",S,6,0);
 conf("");all("empty",M,1,0);unlink("/etc/resolv.conf");all("missing",M,1,0);conf("nameserver 1.2.3\nnameserver\nfoo\nnameserver 127.0.0.1");all("broken file",M,1,0);
 conf("nameserver 127.0.0.1\n");puts("== res");u8 an[600];for(int i=0;i<4;i++){long t=ms();errno=h_errno=0;int r=res_query(N[(int[]){0,1,2,13}[i]],1,16,an,600);printf("res_query %s %d h_errno %d ~%ld\n",N[(int[]){0,1,2,13}[i]],r,h_errno,(ms()-t+150)/500);}
 {struct sockaddr_in q={.sin_family=AF_INET,.sin_port=htons(80)};inet_pton(AF_INET,"10.9.8.7",&q.sin_addr);char h[100]="",v[100]="";int r=getnameinfo((void*)&q,sizeof q,h,100,v,100,0);printf("getnameinfo %d %s %s\n",r,h,v);r=getnameinfo((void*)&q,sizeof q,h,3,v,100,0);printf("getnameinfo small %d\n",r);}
 {struct hostent*h;const char*G[]={"ok.t","nx.t","sf.t","nodata.t","only6.t"};for(int i=0;i<5;i++){h_errno=0;h=gethostbyname(G[i]);printf("gethostbyname %s %d h_errno %d\n",G[i],h!=0,h_errno);}}
 /* a signal during a lookup, and many lookups at once */
 {struct sigaction sa={.sa_handler=(void(*)(int))ms};sigaction(SIGALRM,&sa,0);struct itimerval{struct timeval a,b;};ualarm(50000,50000);look(stdout,"slow1500.t",AF_INET);ualarm(0,0);}
 {pthread_t t[100];struct j jj[100];for(int i=0;i<100;i++){jj[i]=(struct j){"slow500.t",AF_UNSPEC};pthread_create(t+i,0,jr,jj+i);}int same=0;for(int i=0;i<100;i++){pthread_join(t[i],0);same+=!strcmp(jj[i].b,jj[0].b);}printf("100 at once same %d: %s",same>95,jj[0].b);}
 /* few files left */{int fd[1100],n=0;while(n<1100&&(fd[n]=open("/dev/null",0))>=0)n++;look(stdout,"ok.t",AF_INET);close(fd[--n]);look(stdout,"ok.t",AF_INET);close(fd[--n]);look(stdout,"tc.t",AF_INET);while(n)close(fd[--n]);}
 /* cancel */{pthread_t t;struct j k={"silent.t",AF_INET};pthread_create(&t,0,jr,&k);usleep(100000);long z=ms();pthread_cancel(t);void*r;pthread_join(t,&r);int fdn=dup(0);printf("cancel %d ~%ld next fd %d\n",r==PTHREAD_CANCELED,(ms()-z+150)/500,fdn);}
 conf(sv);kill(a,9);kill(b,9);}
