#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <resolv.h>
#include <netdb.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <fcntl.h>
static void t(const char*w){unsigned char r[600];errno=0;h_errno=0;int n=res_query("host.example",1,1,r,600);printf("%s: res_query %d errno %d h_errno %d",w,n,errno,h_errno);unsigned char m[600];errno=0;h_errno=0;int k=res_mkquery(0,"host.example",1,1,0,0,0,m,600);n=res_send(m,k,r,600);printf(" | send %d errno %d h_errno %d\n",n,errno,h_errno);}
static void conf(const char*x){unlink("/etc/resolv.conf");if(x){FILE*f=fopen("/etc/resolv.conf","w");fputs(x,f);fclose(f);}}
int main(){setvbuf(stdout,0,_IONBF,0);conf(0);t("no file");conf("options timeout:1 attempts:1\n");t("no server");conf("nameserver 127.0.0.9\noptions timeout:1 attempts:1\n");t("closed");conf("nameserver ::1\noptions timeout:1 attempts:1\n");t("ipv6");unlink("/etc/resolv.conf");mkdir("/etc/resolv.conf",0755);t("directory");rmdir("/etc/resolv.conf");conf("nameserver 127.0.0.1\n");struct rlimit l={3,3};setrlimit(RLIMIT_NOFILE,&l);t("no more files");conf("x");}
