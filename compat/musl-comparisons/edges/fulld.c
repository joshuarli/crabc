#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <wchar.h>
#include <locale.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <signal.h>
#include <stdarg.h>
#include <aio.h>
#include <semaphore.h>
#include <dirent.h>
#include <stdint.h>
static void st(const char*w,long r,FILE*f){int e=errno;printf("  %-22s %ld",w,r);if(r<0||r==0)printf(" e=%d",e);if(f)printf(" err=%d eof=%d pos=%ld",ferror(f),feof(f),ftell(f));puts("");errno=0;}
static void reset(void){umount2("/mnt",MNT_DETACH);mkdir("/mnt",0755);if(mount("tmpfs","/mnt","tmpfs",0,"size=64k,nr_inodes=20"))perror("mount");errno=0;}
static long sz(const char*p){struct stat s;return stat(p,&s)?-1:s.st_size;}
static unsigned sum(const char*p){int f=open(p,0);unsigned h=5;if(!strcmp(p,"/dev/full"))return 0;unsigned char b[4096];long n;while((n=read(f,b,4096))>0)for(long i=0;i<n;i++)h=h*33+b[i];close(f);return h;}
static void body(const char*path,int mode,int bs){FILE*f=fopen(path,"w");static char big[200000];memset(big,'q',sizeof big);if(bs>=0)setvbuf(f,0,mode,bs);
 int n=0;long r=0;errno=0;while(n<200000&&(r=fputc('a'+n%26,f))!=EOF)n++;printf("  fputc n=%d",n);st("",r,f);
 st("fputs",fputs("hello",f),f);st("fwrite",fwrite(big,1,5000,f),f);st("fwrite big",fwrite(big,1000,100,f),f);st("fprintf",fprintf(f,"%d %s",12,"abc"),f);st("fflush",fflush(f),f);
 clearerr(f);st("after clearerr fputc",fputc('z',f),f);st("fflush",fflush(f),f);st("fseek",fseek(f,0,SEEK_SET),f);clearerr(f);st("fseek2",fseek(f,10,SEEK_SET),f);
 st("over fputs",fputs("XYZ",f),f);st("fflush",fflush(f),f);
 st("fseek end",fseek(f,0,SEEK_END),f);st("fputs",fputs("tail",f),f);st("fclose",fclose(f),0);printf("  size %ld sum %u\n",sz(path),sum(path));errno=0;}
int main(){setvbuf(stdout,0,_IOLBF,0);setlocale(LC_ALL,"C.UTF-8");signal(SIGXFSZ,SIG_IGN);
 int modes[][2]={{_IOFBF,-1},{_IOFBF,1},{_IOFBF,100},{_IOFBF,4096},{_IOFBF,65536},{_IOLBF,1024},{_IONBF,0}};
 for(int d=0;d<3;d++)for(int i=0;i<7;i++){reset();struct rlimit l={30001,RLIM_INFINITY};if(d==2)setrlimit(RLIMIT_FSIZE,&l);printf("%s mode %d buf %d\n",d==0?"tmpfs":d==1?"/dev/full":"fsize",modes[i][0],modes[i][1]);body(d==1?"/dev/full":"/mnt/a",modes[i][0],modes[i][1]);l.rlim_cur=RLIM_INFINITY;setrlimit(RLIMIT_FSIZE,&l);}
 puts("wide");{reset();FILE*f=fopen("/dev/full","w");st("fputwc",fputwc(L'é',f),f);st("fputws",fputws(L"häh",f),f);st("fwprintf",fwprintf(f,L"%ls",L"é"),f);st("fclose",fclose(f),0);f=fopen("/dev/full","w");setvbuf(f,0,_IONBF,0);st("fputwc",fputwc(L'é',f),f);st("fputws",fputws(L"häh",f),f);st("fwprintf",fwprintf(f,L"%ls",L"é"),f);st("fclose",fclose(f),0);}
 puts("append/update");{reset();FILE*f=fopen("/mnt/b","w+");for(int i=0;i<70000;i++)if(fputc('b',f)==EOF)break;st("stop",0,f);rewind(f);st("rewind",0,f);char b[10];st("fread",fread(b,1,10,f),f);st("write after read",fputc('c',f),f);st("fflush",fflush(f),f);st("fclose",fclose(f),0);printf(" size %ld\n",sz("/mnt/b"));f=fopen("/mnt/b","a+");st("a+ fputs",fputs("more",f),f);st("fclose",fclose(f),0);}
 puts("others");{reset();int q=open("/mnt/fill",O_CREAT|O_WRONLY,0600);char z[4096]={1};while(write(q,z,4096)>0);errno=0;
  FILE*f=fopen("/mnt/new","w");st("fopen new",f!=0,0);if(f){st("fputs",fputs("x",f),f);st("fclose",fclose(f),0);}
  int k=open("/mnt/fa",O_CREAT|O_RDWR,0600);errno=0;st("posix_fallocate",posix_fallocate(k,0,100000),0);st("ftruncate",ftruncate(k,100000),0);st("pwrite",pwrite(k,z,4096,0),0);
  struct aiocb a={.aio_fildes=k,.aio_buf=z,.aio_nbytes=4096};aio_write(&a);const struct aiocb*L[]={&a};while(aio_error(&a)==EINPROGRESS)aio_suspend(L,1,0);int ae=aio_error(&a);long ar=aio_return(&a);printf("  aio %d %ld\n",ae,ar);
  char tm[]="/mnt/tXXXXXX";st("mkstemp",mkstemp(tm)>=0,0);for(int i=0;i<30;i++){char n[20];sprintf(n,"/mnt/i%d",i);if(open(n,O_CREAT|O_WRONLY,0600)<0){st("inodes out",i>0?-1:0,0);break;}}
  f=fopen("/mnt/zz","w");st("fopen",f!=0,0);char t2[]="/mnt/tXXXXXX";st("mkstemp",mkstemp(t2),0);char t3[]="/mnt/tXXXXXX";st("mkdtemp",mkdtemp(t3)!=0,0);
  mount("tmpfs","/dev/shm","tmpfs",0,"size=4k,nr_inodes=2");errno=0;sem_t*s=sem_open("/aa",O_CREAT,0600,1);st("sem_open",s!=SEM_FAILED,0);s=sem_open("/bb",O_CREAT,0600,1);st("sem_open 2",s!=SEM_FAILED,0);s=sem_open("/cc",O_CREAT,0600,1);st("sem_open 3",s!=SEM_FAILED,0);DIR*dd=opendir("/dev/shm");struct dirent*e;while((e=readdir(dd)))printf("  shm %s\n",e->d_name);umount2("/dev/shm",MNT_DETACH);}
 puts("stdout full at exit");fflush(stdout);for(int m=0;m<4;m++){pid_t p=fork();if(!p){int fd=open("/dev/full",O_WRONLY);dup2(fd,1);setvbuf(stdout,0,m==1?_IONBF:_IOFBF,m==1?0:4096);errno=0;int r=printf("hello");if(m==2){r=fflush(stdout);dprintf(2,"  fflush %d %d %d\n",r,errno,ferror(stdout));}else if(m==3){r=fclose(stdout);dprintf(2,"  fclose %d %d\n",r,errno);}else dprintf(2,"  printf %d %d %d\n",r,errno,ferror(stdout));exit(0);}int s;waitpid(p,&s,0);printf("  exit %d\n",s);fflush(stdout);}
 puts("perror/psignal/err to full");fflush(stdout);{int o=dup(2);int fd=open("/dev/full",O_WRONLY);dup2(fd,2);errno=5;perror("x");printf("  errno after perror %d err=%d\n",errno,ferror(stderr));dup2(o,2);}
 puts("memstream/fmemopen full");{char b[8];FILE*f=fmemopen(b,8,"w");errno=0;st("fputs",fputs("0123456789ab",f),f);st("fflush",fflush(f),f);st("fputc",fputc('x',f),f);st("fclose",fclose(f),0);}
 puts("dprintf");{int fd=open("/dev/full",O_WRONLY);errno=0;st("dprintf",dprintf(fd,"%s","hey"),0);char*bb=malloc(5000);memset(bb,'a',4999);bb[4999]=0;st("dprintf big",dprintf(fd,"%s",bb),0);}
 puts("broken pipe");{signal(SIGPIPE,SIG_IGN);int p[2];pipe(p);FILE*f=fdopen(p[1],"w");close(p[0]);errno=0;st("fputs",fputs("abc",f),f);st("fflush",fflush(f),f);st("fflush again",fflush(f),f);st("fclose",fclose(f),0);}
 puts("nonblock pipe");{int p[2];pipe2(p,O_NONBLOCK);FILE*f=fdopen(p[1],"w");errno=0;static char z[100000];memset(z,'k',sizeof z);st("fwrite",fwrite(z,1,100000,f),f);st("fflush",fflush(f),f);char r[4096];long t=0,n;while((n=read(p[0],r,4096))>0)t+=n;printf("  got %ld\n",t);clearerr(f);errno=0;st("fwrite",fwrite(z,1,10,f),f);st("fflush",fflush(f),f);st("fclose",fclose(f),0);t=0;while((n=read(p[0],r,4096))>0)t+=n;printf("  got %ld\n",t);}
}
