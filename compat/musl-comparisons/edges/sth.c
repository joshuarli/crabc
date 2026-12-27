#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <wchar.h>
#include <locale.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/stat.h>
/* N threads on one stream; content checked. Then fork with buffered data, popen, fclose races on own streams, fflush(0) */
static int N;static FILE*F;static _Atomic long bad;static volatile int stop;static _Atomic int ready;
#define GO(fn_) do{void*(*fn)(void*)=(fn_);pthread_t t[64];for(long i=0;i<N;i++)pthread_create(t+i,0,fn,(void*)i);for(int i=0;i<N;i++)pthread_join(t[i],0);}while(0)
static void*w_printf(void*v){long id=(long)v;for(int i=0;i<3000;i++)fprintf(F,"%ld:%d:%s\n",id,i,"abcdefghijklmnopqrstuvwxyz");return 0;}
static void*w_puts(void*v){char b[100];for(int i=0;i<3000;i++){sprintf(b,"%ld:%d:abcdefghijklmnopqrstuvwxyz\n",(long)v,i);fputs(b,F);}return 0;}
static void*w_fwrite(void*v){char b[100];for(int i=0;i<3000;i++){int n=sprintf(b,"%ld:%d:abcdefghijklmnopqrstuvwxyz\n",(long)v,i);fwrite(b,1,n,F);}return 0;}
static void*w_lock(void*v){char b[100];for(int i=0;i<1000;i++){sprintf(b,"%ld:%d:abcdefghijklmnopqrstuvwxyz\n",(long)v,i);flockfile(F);if(ftrylockfile(F))bad++;else funlockfile(F);for(char*p=b;*p;p++)putc_unlocked(*p,F);funlockfile(F);}return 0;}
static void*w_wide(void*v){for(int i=0;i<1000;i++)fwprintf(F,L"%ld:%d:abcdefghijklmnopqrstuvwxyz\n",(long)v,i);return 0;}
static void*w_vmix(void*v){for(int i=0;i<2000;i++){fprintf(F,"%ld:%d:abcdefghijklmnopqrstuvwxyz\n",(long)v,i);if(i%50==0)fflush(F);if(i%333==0)fflush(0);if(i%100==0)ftell(F);}return 0;}
static void check(const char*t,int per){fflush(F);rewind(F);static int nx[64];memset(nx,0,sizeof nx);char l[200];long c=0;int b=0;while(fgets(l,200,F)){long id;int i;char s[60];if(sscanf(l,"%ld:%d:%50s",&id,&i,s)!=3||strcmp(s,"abcdefghijklmnopqrstuvwxyz")||id<0||id>=N||nx[id]!=i)b++;else nx[id]++;c++;}printf("%s lines %s bad %d\n",t,c==(long)per*N?"ok":"WRONG",b);}
static _Atomic long sum;static void*r_getc(void*v){int c;while((c=fgetc(F))!=EOF)sum+=c;return 0;}
static void*r_gets(void*v){char l[100];while(fgets(l,100,F)){long id;int i;if(sscanf(l,"%ld:%d:",&id,&i)!=2||l[strlen(l)-1]!='\n')bad++;else sum++;}return 0;}
static void*r_line(void*v){char*l=0;size_t n=0;while(getline(&l,&n,F)>0){if(!strstr(l,"xyz\n"))bad++;else sum++;}free(l);return 0;}
static void*r_scan(void*v){long id;int i;char s[60];while(fscanf(F,"%ld:%d:%50s",&id,&i,s)==3){if(strcmp(s,"abcdefghijklmnopqrstuvwxyz"))bad++;sum++;}return 0;}
static void*own(void*v){char p[40],b[60];sprintf(p,"/tmp/own%ld",(long)v);for(int i=0;i<400;i++){FILE*f=fopen(p,"w+");if(!f){bad++;continue;}fprintf(f,"%d",i);rewind(f);int x=-1;fscanf(f,"%d",&x);if(x!=i)bad++;if(i%7==0)f=freopen(p,"a",f);if(!f||fclose(f))bad++;}return 0;}
static void*pop(void*v){for(int i=0;i<25;i++){char c[60],b[60]="";sprintf(c,"echo %ld-%d",(long)v,i);FILE*f=popen(c,"r");if(!f){bad++;continue;}fgets(b,60,f);char w[60];sprintf(w,"%ld-%d\n",(long)v,i);if(strcmp(b,w))bad++;if(pclose(f))bad++;}return 0;}
static void*tmpn(void*v){for(int i=0;i<200;i++){FILE*f=tmpfile();char b[9];if(!f){bad++;continue;}fputs("hey",f);rewind(f);if(!fgets(b,9,f)||strcmp(b,"hey"))bad++;fclose(f);char*m=0;size_t n;f=open_memstream(&m,&n);fprintf(f,"%0*d",i*40,1);fclose(f);if(n!=(i*40?i*40:1)||strlen(m)!=n)bad++;free(m);}return 0;}
static void*noise(void*v){while(!stop){fprintf(F,"n");ready=1;fflush(F);}return 0;}
static void slurp(const char*p){char b[3000];int f=open(p,0);int n=read(f,b,2999);b[n<0?0:n]=0;close(f);for(char*c=b;*c;c++)if(*c=='\n')*c='/';printf("   [%s]\n",b);}
int main(int c,char**v){N=atoi(v[1]);setvbuf(stdout,0,_IOLBF,0);setlocale(LC_ALL,"C.UTF-8");static char bf[70000];
 struct{const char*n;void*(*f)(void*);int per;}W[]={{"printf",w_printf,3000},{"puts",w_puts,3000},{"fwrite",w_fwrite,3000},{"lock",w_lock,1000},{"mix",w_vmix,2000}};
 int M[][2]={{_IOFBF,0},{_IOFBF,1},{_IOFBF,33},{_IOLBF,64},{_IONBF,0},{_IOFBF,65536}};
 for(int i=0;i<5;i++)for(int m=0;m<6;m++){F=fopen("/tmp/f","w+");if(m)setvbuf(F,bf,M[m][0],M[m][1]);GO(W[i].f);char t[40];sprintf(t,"%s/%d",W[i].n,m);check(t,W[i].per);fclose(F);}
 F=fopen("/tmp/f","a+");for(int i=0;i<2;i++){FILE*G=fopen("/tmp/fa","a+");FILE*o=F;F=G;GO(w_puts);F=o;fclose(G);}fclose(F);F=fopen("/tmp/fa","r");long L=0;for(int ch;(ch=fgetc(F))!=EOF;)L+=ch=='\n';printf("append %s\n",L==6000L*N?"ok":"WRONG");
 void*(*R[])(void*)={r_getc,r_gets,r_line,r_scan};for(int i=0;i<4;i++)for(int m=0;m<4;m++){rewind(F);if(m){fclose(F);F=fopen("/tmp/fa","r");setvbuf(F,bf,M[m][0],M[m][1]);}sum=0;GO(R[i]);printf("read %d/%d sum %ld bad %ld\n",i,m,sum,bad);bad=0;}fclose(F);
 F=fopen("/tmp/f","w+");GO(w_wide);check("wide",1000);fclose(F);
 GO(own);printf("own bad %ld\n",bad);GO(pop);printf("popen bad %ld\n",bad);GO(tmpn);printf("tmp bad %ld\n",bad);bad=0;
 /* fork with data in buffers */
 for(int k=0;k<8;k++){unlink("/tmp/k");F=fopen("/tmp/k","w");fputs("one ",F);if(k&1)fflush(F);pid_t p=fork();if(!p){fputs("child ",F);if(k&2)_exit(0);if(k&4)fflush(F),_exit(0);exit(0);}waitpid(p,0,0);fputs("parent",F);fclose(F);printf("fork %d",k);slurp("/tmp/k");}
 for(int k=0;k<4;k++){int f=open("/tmp/k",O_CREAT|O_TRUNC|O_RDWR,0600);write(f,"line1\nline2\nline3\nline4\n",24);lseek(f,0,0);FILE*r=fdopen(f,"r");char b[20];fgets(b,20,r);if(k&1)fflush(r);pid_t p=fork();if(!p){fgets(b,20,r);if(k&2)exit(0);else _exit(0);}waitpid(p,0,0);long o=lseek(f,0,SEEK_CUR);char*g=fgets(b,20,r);printf("rfork %d off %ld next %s",k,o,g?b:"none\n");fclose(r);}
 /* exec keeps position with fflush/fclose of stdin */
 {int f=open("/tmp/k",O_RDONLY);dup2(f,0);char b[20];fgets(b,20,stdin);fflush(stdin);system("cat | tr '\\n' /; echo");fclose(stdin);printf("after fclose off %ld\n",(long)lseek(f,0,SEEK_CUR));}
 /* fork while threads use F */
 F=fopen("/dev/null","w");{pthread_t t[4];for(int i=0;i<4;i++)pthread_create(t+i,0,noise,0);while(!ready);int hang=0,odd=0;for(int i=0;i<150;i++){pid_t p=fork();if(!p){alarm(3);FILE*f=fopen("/tmp/c","w");fprintf(f,"%d",i);fclose(f);printf("%s","");char b[9];snprintf(b,9,"%d",i);_exit(0);}int s;waitpid(p,&s,0);if(WIFSIGNALED(s))hang++;else if(s)odd++;}stop=1;for(int i=0;i<4;i++)pthread_join(t[i],0);printf("fork under use hang %d odd %d\n",hang,odd);}
 /* child exit() while parent threads hold F: exit flushes all */
 {stop=0;ready=0;pthread_t t[4];for(int i=0;i<4;i++)pthread_create(t+i,0,noise,0);while(!ready);int hang=0;for(int i=0;i<6;i++){pid_t p=fork();if(!p){alarm(1);exit(0);}int s;waitpid(p,&s,0);if(WIFSIGNALED(s))hang++;}stop=1;for(int i=0;i<4;i++)pthread_join(t[i],0);fprintf(stderr,"child exit() hangs %d of 6\n",hang);}
}
