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
#include <sys/stat.h>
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

static void put(const char*p,const char*s){FILE*f=fopen(p,"w");fputs(s,f);fclose(f);}
struct q{const char*n,*sv;int fam,fl,st;char*b;size_t s;};
static void ask(FILE*out,struct q*q){long t=ms();errno=0;struct addrinfo h={.ai_family=q->fam,.ai_socktype=q->st,.ai_flags=q->fl},*r=0;int e=getaddrinfo(q->n,q->sv,&h,&r);t=ms()-t;fprintf(out,"%-14s %-6s f%-2d %4x st%d -> %d ~%.1fs",q->n?q->n:"(null)",q->sv?q->sv:"-",q->fam,q->fl,q->st,e,((t+150)/500)/2.0);int c=0;for(struct addrinfo*a=r;a;a=a->ai_next){char b[80],v[40];getnameinfo(a->ai_addr,a->ai_addrlen,b,80,v,40,NI_NUMERICHOST|NI_NUMERICSERV);if(c++<9)fprintf(out," %s#%s/%d/%d",b,v,a->ai_socktype,a->ai_protocol);}fprintf(out," n=%d cn=%s\n",c,r&&r->ai_canonname?r->ai_canonname:"-");if(r)freeaddrinfo(r);}
static void*qr(void*v){struct q*q=v;FILE*f=open_memstream(&q->b,&q->s);ask(f,q);fclose(f);return 0;}
static void run(const char*t,struct q*q,int n){printf("== %s\n",t);pthread_t h[300];for(int i=0;i<n;i++)pthread_create(h+i,0,qr,q+i);for(int i=0;i<n;i++){pthread_join(h[i],0);fputs(q[i].b,stdout);}}
static void grid(const char*t,const char*names){struct q q[300];int n=0;char*d=strdup(names);for(char*w=strtok(d," ");w;w=strtok(0," "))for(int f=0;f<3;f++)q[n++]=(struct q){w,"80",(int[]){0,2,10}[f],AI_CANONNAME,1};run(t,q,n);}
int main(int c_,char**v_){int part=c_>1?atoi(v_[1]):0;setvbuf(stdout,0,_IOLBF,0);int s=socket(AF_INET,SOCK_DGRAM,0);struct ifreq ir={.ifr_name="lo"};ioctl(s,SIOCGIFFLAGS,&ir);ir.ifr_flags|=IFF_UP;ioctl(s,SIOCSIFFLAGS,&ir);
 pid_t a=fork();if(!a)serve("127.0.0.1",0);pid_t b=fork();if(!b)serve("127.0.0.2",1);usleep(200000);
 if(part)goto L;conf("nameserver 127.0.0.1\n");
 static const char*H[]={"127.0.0.1 localhost\n10.1.1.1 one one.t alias\n::1 localhost ip6\nfd00::5 one\n10.1.1.2\tone two # three\n#10.9.9.9 four\n10.1.1.3 five#six\n   10.1.1.4   lead\n999.1.1.1 badip\n10.1 short\n0x7f.1 hex\n10.1.1.5 Upper.T\n10.1.1.6 onetwo\nfe80::1%lo scoped\n10.1.1.7 ok.t\n10.1.1.8 trail   \n10.1.1.9 dot.\n","10.2.2.2 noeol","","\n\n#\n \t\n10.3.3.3\n10.3.3.4 one\r\n"};
 for(int i=0;i<4;i++){put("/etc/hosts",H[i]);grid("hosts",i==0?"localhost one two three four five six five#six lead badip short hex upper.t Upper.T onetwo scoped ok.t trail dot dot. alias ONE nx.t localhost.localdomain foo.localhost":"localhost one noeol ok.t nx");for(int k=0;k<6;k++){const char*G[]={"one","localhost","ok.t","nx.t","10.4.4.4","dot"};h_errno=0;struct hostent*h=gethostbyname(G[k]);printf("ghbn %s %d %s",G[k],h?0:h_errno,h?h->h_name:"");for(int j=0;h&&h->h_addr_list[j]&&j<5;j++)printf(" %s",inet_ntoa(*(struct in_addr*)h->h_addr_list[j]));for(int j=0;h&&h->h_aliases[j]&&j<5;j++)printf(" a:%s",h->h_aliases[j]);puts("");}
  const char*NA[]={"10.1.1.1","127.0.0.1","10.1.1.2","10.1.1.7","10.7.7.7"};for(int k=0;k<5;k++)for(int f=0;f<4;f++){struct sockaddr_in q={.sin_family=2,.sin_port=htons(f&1?22:53)};inet_pton(2,NA[k],&q.sin_addr);char h[200]="",v[50]="";int r=getnameinfo((void*)&q,sizeof q,h,200,v,50,(int[]){0,NI_NAMEREQD,NI_DGRAM,NI_NOFQDN}[f]);printf("gni %s %d %d %s %s\n",NA[k],f,r,h,v);}
  {struct sockaddr_in6 q={.sin6_family=10,.sin6_port=0};inet_pton(10,"fd00::5",&q.sin6_addr);char h[200]="";int r=getnameinfo((void*)&q,sizeof q,h,200,0,0,0);printf("gni6 %d %s\n",r,h);inet_pton(10,"fe80::1",&q.sin6_addr);q.sin6_scope_id=1;r=getnameinfo((void*)&q,sizeof q,h,200,0,0,0);printf("gni6 %d %s\n",r,h);}}
 unlink("/etc/hosts");grid("no hosts","localhost one ok.t");mkdir("/etc/hosts",0755);grid("hosts is a dir","localhost ok.t");rmdir("/etc/hosts");
 put("/etc/hosts",H[0]);
 static const char*NM[]={"10.0.0.1","1","0x10","010.1.1.1","256.1.1.1","1.2.3","::","::1","::ffff:1.2.3.4","fe80::1%lo","fe80::1%1","fe80::1%nope","ff02::1%lo","1.2.3.4.","1.2.3.4 ","","a..b",".","..","-x.t","x_y.t","ok.t.","\xc3\xa9.t","1:2","[::1]","::1%"};
 {struct q q[300];int n=0;for(int i=0;i<26;i++)for(int f=0;f<3;f++){q[n++]=(struct q){NM[i],"80",(int[]){0,2,10}[f],i%2?AI_NUMERICHOST:0,1};}run("literals",q,n);}
 char lg[300];memset(lg,'a',299);lg[299]=0;for(int i=63;i<299;i+=64)lg[i]='.';char l2[64+70];memset(l2,'b',133);l2[133]=0;l2[64]='.';{struct q q[4]={{lg,"80",0,0,1},{lg+46,"80",0,0,1},{l2,"80",0,0,1},{l2+1,"80",0,0,1}};run("long",q,4);}
 {struct q q[300];int n=0;static const char*SV[]={0,"","0","80","65535","65536","-1","+80"," 80","80x","http","domain","ssh","nosuch","0x50"};for(int i=0;i<15;i++)for(int t=0;t<5;t++)q[n++]=(struct q){"10.0.0.1",SV[i],2,(i&t&1)?AI_NUMERICSERV:0,(int[]){0,1,2,3,5}[t]};run("services",q,n);n=0;static int fl[]={0,1,2,4,8,0x10,0x20,0x400,AI_V4MAPPED|AI_ALL,AI_PASSIVE,AI_ADDRCONFIG,0x8000,AI_CANONNAME|AI_NUMERICHOST};for(int i=0;i<13;i++)for(int f=0;f<4;f++){q[n++]=(struct q){0,"80",(int[]){0,2,10,1}[f],fl[i],1};q[n++]=(struct q){"ok.t","80",(int[]){0,2,10,1}[f],fl[i],1};q[n++]=(struct q){"only4.t","80",(int[]){0,2,10,99}[f],fl[i],2};}q[n++]=(struct q){0,0,0,0,0};q[n++]=(struct q){"ok.t",0,0,0,9};run("flags",q,n);}
 L:;static const char*CF[]={"nameserver 127.0.0.1\nsearch a.t b.t c.t\n","nameserver 127.0.0.1\ndomain a.t\n","domain x.t\nsearch b.t\nnameserver 127.0.0.1\n","search b.t\ndomain x.t\nnameserver 127.0.0.1\n","nameserver 127.0.0.1\nsearch a.t\noptions ndots:0\n","nameserver 127.0.0.1\nsearch a.t\noptions ndots:3\n","nameserver 127.0.0.1\noptions ndots:99 timeout:0\nsearch a.t\n","nameserver 127.0.0.1\nsearch\n","nameserver 127.0.0.1\nsearch .\n","nameserver 127.0.0.1\nsearch a.t.\n","nameserver 127.0.0.1\nsearch  a..t  b.t\n","nameserver\t127.0.0.1 # c\nsearch\ta.t\tb.t\n","NAMESERVER 127.0.0.1\n","  nameserver 127.0.0.1\n","nameserver 127.0.0.1#53\n","nameserver 127.0.0.1\r\nsearch a.t\r\n","options timeout:x attempts:y ndots:z\nnameserver 127.0.0.1\n","nameserver 127.0.0.2\nnameserver 127.0.0.2\nnameserver 127.0.0.2\nnameserver 127.0.0.1\noptions timeout:1\n","nameserver 127.0.0.2\nnameserver 127.0.0.1\noptions timeout:1\nsearch a.t\n","nameserver 127.0.0.3\nnameserver 127.0.0.2\nnameserver 127.0.0.1\noptions timeout:1 attempts:1\n","nameserver ::1\nnameserver 127.0.0.1\noptions timeout:1\n","nameserver 127.0.0.2\nnameserver 127.0.0.2\noptions timeout:1 attempts:2\n","options timeout:100\nnameserver 127.0.0.1","nameserver 127.0.0.1\nsearch aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.t b.t\n"};
 for(int i=part*8-8;i<part*8;i++){conf(CF[i]);printf("# conf %d\n",i);grid("conf","ok nx sf nodata ok.x nx.t ok.t. ok. a.b.c.d only4 cname tc nx4");}
 kill(a,9);kill(b,9);}
