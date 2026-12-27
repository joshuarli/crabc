#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <resolv.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <signal.h>
#include <stdlib.h>
/* a validating server: says AD only when the question asks for it, as RFC 6840 5.7 has it */
int main(){int s=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a={AF_INET,htons(53)};a.sin_addr.s_addr=htonl(0x7f000001);if(bind(s,(void*)&a,sizeof a))perror("bind");
 pid_t p=fork();if(!p){unsigned char b[600];for(;;){struct sockaddr_in c;socklen_t l=sizeof c;int n=recvfrom(s,b,500,0,(void*)&c,&l);dprintf(1,"  question flags %02x%02x\n",b[2],b[3]);int ad=b[3]&0x20;b[2]=0x81;b[3]=0x80|ad;b[7]=1;memcpy(b+n,"\xc0\x0c\0\x01\0\x01\0\0\0\x09\0\x04\x0a\1\2\3",16);b[n-3]==1||(b[7]=0);sendto(s,b,b[7]?n+16:n,0,(void*)&c,l);}}
 FILE*f=fopen("/etc/resolv.conf","w");fputs("nameserver 127.0.0.1\n",f);fclose(f);unsigned char r[600];int n=res_query("host.example",1,1,r,600);printf("res_query %d checked %d\n",n,!!(r[3]&0x20));fflush(stdout);struct addrinfo h={.ai_family=AF_INET},*ai;printf("getaddrinfo %d\n",getaddrinfo("host.example","1",&h,&ai));fflush(stdout);kill(p,9);}
