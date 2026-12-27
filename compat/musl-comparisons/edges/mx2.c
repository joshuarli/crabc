#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <getopt.h>
#include <pwd.h>
#include <grp.h>
#include <ftw.h>
#include <dirent.h>
#include <libgen.h>
#include <limits.h>
#include <netdb.h>
#include <mntent.h>
#include <search.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/mman.h>
static unsigned long s;static unsigned R(unsigned n){s=s*6364136223846793005ul+1442695040888963407ul;return(s>>33)%n;}
static const char*pk(const char**a,int n){return a[R(n)];}
#define PK(a) pk(a,sizeof a/sizeof*a)
static void spit(const char*p,const char**w,int nw,int n){FILE*f=fopen(p,"w");while(n--)fputs(w[R(nw)],f);fclose(f);}
static const char*PW[]={"root",":","x",":0:","1000","\n","\n","u","user",":/home/u:",":/bin/sh\n","ann:x:5:6:G,E:/h:/s\n","bob:x:7:8::/:\n","+\n","#c\n","99999999999","-1"," ","ann",":x:5:"};
static const char*GR[]={"wheel:x:10:ann,bob\n","ann:x:5:\n","g:x:7:ann\n","\n",":",",","ann","bob","x","10","5","\n","wheel","a:x:9:,,\n"};
static int vis;static int nf(const char*p,const struct stat*t,int f,struct FTW*w){printf(" %s:%d:%d:%d",p+5,f,w->base,w->level);if(++vis>40)return 3;return R(30)==0?(R(2)?2:0):0;}
static void mk(const char*b,int d){char p[300];int n=R(5);for(int i=0;i<n;i++){sprintf(p,"%s/%c",b,'a'+i);switch(R(5)){case 0:case 1:if(d<4){mkdir(p,R(12)?0755:0755);mk(p,d+1);}break;case 2:close(open(p,O_CREAT|O_WRONLY,0644));break;case 3:symlink(R(2)?"nowhere":"..",p);break;case 4:symlink("a",p);break;}}}
static int rmf(const char*p,const struct stat*t,int f,struct FTW*w){return remove(p);}
static int cmpi(const void*a,const void*b){return*(const int*)a-*(const int*)b;}static long acc;static void tw(const void*n,VISIT v,int l){acc=acc*7+**(int**)n*3+v+l*5;}
static int filt(const struct dirent*d){return d->d_name[0]!='.';}
int main(int c,char**v){setvbuf(stdout,0,_IOFBF,1<<16);long N=atol(v[1]);volatile long*I=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);for(;;){pid_t p=fork();if(!p)break;int st;waitpid(p,&st,0);if(!st)return 0;printf(" CRASH %ld\n",I[0]);fflush(stdout);I[0]++;}
 char dn[40];sprintf(dn,"/tmp/m%s",v[2]);
 for(long i=I[0];i<N;i++){I[0]=i;s=atoi(v[2])*1000003ul+i;R(1);R(1);alarm(5);int k=R(9);errno=0;printf("%d ",k);char o[4200];
 if(k==0){static const char*O[]={"a","b:","c::","-",":","+","W;","d","é"};static const char*A[]={"-a","-b","-bX","-c","-cY","--","-","--long","--lon","--lo","--long=5","--req","--req=","--opt=x","--nosuch","-W","long","file","-ab","-dq","--req","v","-é","","--l=1","--loud","-?","-:"};char os[60]="";int n=1+R(5);while(n--)strcat(os,PK(O));int ac=1+R(7);char*av[12]={"prog"};for(int j=1;j<ac;j++)av[j]=(char*)PK(A);av[ac]=0;int fl=-5;struct option lo[]={{"long",R(3),0,'l'},{"loud",0,&fl,9},{"req",1,0,300},{"opt",2,&fl,8},{0}};optind=0;opterr=R(2);printf("%s |",os);for(int j=1;j<ac;j++)printf(" %s",av[j]);printf(" |");int md=R(3);char eb[1000]="";fflush(stdout);int sv=dup(2);int tf=memfd_create("e",0);dup2(tf,2);for(int q=0;q<20;q++){int li=-9;int r=md==0?getopt(ac,av,os):md==1?getopt_long(ac,av,os,lo,&li):getopt_long_only(ac,av,os,lo,&li);printf(" %d/%s/%d/%d/%d",r,optarg&&r!=-1?optarg:"-",optind,li,r=='?'||r==':'?optopt:0);if(r==-1)break;}dup2(sv,2);close(sv);lseek(tf,0,0);n=read(tf,eb,999);close(tf);eb[n<0?0:n]=0;for(char*q=eb;*q;q++)if(*q=='\n')*q='~';printf(" E%s |",eb);for(int j=1;j<ac;j++)printf(" %s",av[j]);}
 else if(k==1){spit("/etc/passwd",PW,20,1+R(14));struct passwd*p;int n=0;while((p=getpwent())&&n++<9)printf(" [%s|%s|%d|%d|%s|%s|%s]",p->pw_name,p->pw_passwd,p->pw_uid,p->pw_gid,p->pw_gecos,p->pw_dir,p->pw_shell);endpwent();errno=0;p=getpwnam("ann");printf(" nam %d %d",p?p->pw_uid:-1,p?0:errno);p=getpwuid(R(9));printf(" uid %s",p?p->pw_name:"-");struct passwd q,*r;char b[60];int e=getpwnam_r("ann",&q,b,R(60),&r);printf(" r %d %d",e,r!=0);}
 else if(k==2){spit("/etc/group",GR,14,1+R(14));struct group*p;int n=0;while((p=getgrent())&&n++<9){printf(" [%s|%s|%d",p->gr_name,p->gr_passwd,p->gr_gid);for(int j=0;p->gr_mem[j];j++)printf("|%s",p->gr_mem[j]);printf("]");}endgrent();p=getgrgid(R(12));printf(" gid %s",p?p->gr_name:"-");gid_t g[5];int ng=R(5);int r=getgrouplist("ann",77,g,&ng);printf(" gl %d %d",r,ng);for(int j=0;j<ng&&j<5&&r>=0;j++)printf(" %d",g[j]);struct group q,*u;char b[90];int e=getgrnam_r("wheel",&q,b,R(90),&u);printf(" r %d %d",e,u!=0);}
 else if(k==3||k==4){mkdir(dn,0755);mk(dn,0);vis=0;if(k==3){int f=(int[]){0,FTW_PHYS,FTW_DEPTH,FTW_MOUNT|FTW_PHYS,FTW_PHYS|FTW_DEPTH,FTW_CHDIR|FTW_PHYS}[R(5)];int r=nftw(dn,nf,1+R(9),f);printf(" = %d %d",r,r<0?errno:0);}else{struct dirent**l;int n=scandir(dn,&l,R(2)?filt:0,R(2)?alphasort:versionsort);printf(" %d",n);DIR*d=opendir(dn);int cnt=0;long pos[20];char nm[20][30];struct dirent*e;while(cnt<20){pos[cnt]=telldir(d);if(!(e=readdir(d)))break;strcpy(nm[cnt++],e->d_name);}for(int j=0;j<5&&cnt;j++){int q=R(cnt);seekdir(d,pos[q]);e=readdir(d);printf(" %d",e&&!strcmp(e->d_name,nm[q]));}rewinddir(d);printf(" %d",!strcmp(readdir(d)->d_name,nm[0]));closedir(d);}
   char q[100];sprintf(q,"%s/%c/%s%c",dn,'a'+R(3),R(2)?"../":"./",'a'+R(4));errno=0;char*r=realpath(q,o);printf(" rp %s %d",r?r+5:"-",r?0:errno);nftw(dn,rmf,9,FTW_PHYS|FTW_DEPTH);}
 else if(k==5){static const char*P[]={"/","a","b.c","..",".","//","","é"};char q[100]="",w[100];int n=R(6);while(n--)strcat(q,PK(P));strcpy(w,q);printf("%s b=%s",q,basename(w));strcpy(w,q);printf(" d=%s",dirname(w));}
 else if(k==6){static const char*A[]={"1","255","256",".","0x","a","0","010",":","::","ffff","1.2.3.4","%lo","/","12345"," "};char q[100]="";int n=1+R(8);while(n--)strcat(q,PK(A));struct in_addr a={0};unsigned char x[16]={0};int r=inet_aton(q,&a);printf("%s at%d %x ad%x p4 %d",q,r,r?a.s_addr:0,inet_addr(q),inet_pton(AF_INET,q,x));r=inet_pton(AF_INET6,q,x);char t[60];printf(" p6 %d %s",r,r==1?inet_ntop(AF_INET6,x,t,R(50)):"-");for(int j=0;j<16;j++)x[j]=R(3)?0:R(256);printf(" n %s",inet_ntop(AF_INET6,x,t,60));}
 else if(k==7){static const char*M[]={"/dev/a","/mnt","ext4","rw,noatime","0","1"," ","\\040","\n","\t","#x","nodev","\\011b","x=1"};spit("/tmp/mt",M,14,R(16));FILE*f=setmntent("/tmp/mt","r");struct mntent*e;int n=0;while((e=getmntent(f))&&n++<6)printf(" [%s|%s|%s|%s|%d|%d|%d]",e->mnt_fsname,e->mnt_dir,e->mnt_type,e->mnt_opts,e->mnt_freq,e->mnt_passno,hasmntopt(e,"rw")!=0);endmntent(f);}
 else{void*rt=0;static int ky[40];int n=R(40);acc=0;for(int j=0;j<40;j++)ky[j]=j;for(int j=0;j<n;j++){int q=R(40);if(R(3))tsearch(&ky[q],&rt,cmpi);else acc+=tdelete(&ky[q],&rt,cmpi)!=0;acc=acc*3+(tfind(&ky[R(40)],&rt,cmpi)!=0);}twalk(rt,tw);printf(" t%ld",acc);int ar[60];n=R(60);for(int j=0;j<n;j++)ar[j]=R(50);qsort(ar,n,4,cmpi);for(int j=1;j<n;j++)if(ar[j-1]>ar[j])printf(" BADSORT");int q=R(60);int*b=bsearch(&q,ar,n,4,cmpi);printf(" b%d",b?*b:-1);size_t m=n;int*l=lfind(&q,ar,&m,4,cmpi);printf(" l%d",l?(int)(l-ar):-1);}
 putchar('\n');fflush(stdout);}}
