#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <resolv.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <signal.h>
#include <stdlib.h>
static pid_t srv(const char*ip,int last){int s=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a={AF_INET,htons(53)};inet_pton(2,ip,&a.sin_addr);if(bind(s,(void*)&a,sizeof a))perror("bind");pid_t p=fork();if(!p){unsigned char b[600];for(;;){struct sockaddr_in c;socklen_t l=sizeof c;int n=recvfrom(s,b,500,0,(void*)&c,&l);dprintf(1,"   server %d gets id %02x%02x\n",last,b[0],b[1]);b[2]=0x81;b[3]=0x80;b[7]=1;memcpy(b+n,"\xc0\x0c\0\x01\0\x01\0\0\0\x09\0\x04\x0a\1\2",15);b[n+15]=last;sendto(s,b,n+16,0,(void*)&c,l);}}close(s);return p;}
static void conf(const char*t){FILE*f=fopen("/etc/resolv.conf","w");fputs(t,f);fclose(f);}
int main(){setvbuf(stdout,0,_IONBF,0);pid_t p=srv("127.0.0.1",1),q=srv("127.0.0.2",2);unsigned char r[600],m[600];conf("nameserver 127.0.0.1\n");
 for(int i=0;i<3;i++){int n=res_query("host.example",1,1,r,600);printf("res_query %d server %d\n",n,r[n-1]);}
 conf("nameserver 127.0.0.2\n");usleep(1100000);puts("resolv.conf changed");for(int i=0;i<2;i++){int n=res_query("host.example",1,1,r,600);printf("res_query %d server %d\n",n,r[n-1]);}
 for(int i=0;i<3;i++){int n=res_mkquery(0,"host.example",1,1,0,0,0,m,600);n=res_send(m,n,r,600);printf("mkquery and send %d server %d\n",n,r[n-1]);}
 struct addrinfo h={.ai_family=AF_INET},*ai;int e=getaddrinfo("host.example",0,&h,&ai);printf("getaddrinfo %d %s\n",e,e?gai_strerror(e):inet_ntoa(((struct sockaddr_in*)ai->ai_addr)->sin_addr));kill(p,9);kill(q,9);}
