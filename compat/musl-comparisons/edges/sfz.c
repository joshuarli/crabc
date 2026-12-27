#define _GNU_SOURCE
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/stat.h>
static unsigned long s;static unsigned R(unsigned n){s=s*6364136223846793005ul+1442695040888963407ul;return(s>>33)%n;}
static char cb[5000];static long cp,cl;static ssize_t cr(void*c,char*b,size_t n){long k=cl-cp;if(k<0)k=0;if(k>(long)n)k=n;if(k>7&&R(3)==0)k=7;memcpy(b,cb+cp,k);cp+=k;return k;}static ssize_t cw(void*c,const char*b,size_t n){if(cp+n>5000)n=5000-cp;memcpy(cb+cp,b,n);cp+=n;if(cp>cl)cl=cp;return n;}static int cs(void*c,off_t*o,int w){long p=w==0?*o:w==1?cp+*o:cl+*o;if(p<0||p>5000)return-1;cp=p;*o=p;return 0;}static int cc(void*c){return 0;}
static unsigned sum(const char*b,long n){unsigned h=5381;while(n-->0)h=h*33+(unsigned char)*b++;return h;}
int main(int c,char**v){setvbuf(stdout,0,_IOFBF,1<<16);long N=atol(v[1]);volatile long*I=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);for(;;){pid_t p=fork();if(!p)break;int st;waitpid(p,&st,0);if(!st)return 0;printf(" CRASH %ld\n",I[0]);fflush(stdout);I[0]++;}
 char pth[40];sprintf(pth,"/tmp/z%s",v[2]);static char d[9000],bb[9000];
 for(long i=I[0];i<N;i++){I[0]=i;s=atoi(v[2])*1000003ul+i;R(1);R(1);alarm(5);
  int L=R(3)?R(300):R(9000);for(int k=0;k<L;k++)d[k]=R(12)?'a'+R(26):R(3)?'\n':R(2)?0:(char)R(256);int f=open(pth,O_CREAT|O_TRUNC|O_WRONLY,0600);write(f,d,L);close(f);
  static const char*M[]={"r","r+","w","w+","a","a+","rb+","r"};int kd=R(8);const char*m=M[R(8)];FILE*F;static char mem[4000];
  if(kd==0){memcpy(mem,d,sizeof mem);F=fmemopen(mem,1+R(3999),m);}else if(kd==1){memcpy(cb,d,5000);cl=L>5000?5000:L;cp=0;F=fopencookie(0,m,(cookie_io_functions_t){cr,cw,cs,cc});}else F=fopen(pth,m);
  printf("%d %s L%d",kd,m,L);if(!F){puts(" null");continue;}static char vb[9000];int bm=R(5);if(bm==1)setvbuf(F,0,_IONBF,0);if(bm==2)setvbuf(F,vb,_IOLBF,1+R(50));if(bm==3)setvbuf(F,vb,_IOFBF,1+R(40));if(bm==4)setvbuf(F,vb,_IOFBF,R(2)?4096:8191);printf(" b%d",bm);
  int rd=strchr(m,'r')||strchr(m,'+'),wr=!!strchr(m,'w')||strchr(m,'a')||strchr(m,'+');int last=0;int n=1+R(25);while(n--){int op=R(22);long r=0;int n2=R(4)?R(40):R(6000);errno=0;
   int isr=op<8,isw=op>=8&&op<14;if(op==21&&last==2)op=17;if((isr&&last==2)||(isw&&last==1)){int q=R(2)?fseek(F,0,SEEK_CUR):last==2?fflush(F):fseek(F,R(50),SEEK_SET);if(q){printf(" stuck");break;}last=0;}
   switch(op){case 0:case 1:r=fgetc(F);break;case 2:r=getc_unlocked(F);break;case 3:memset(bb,1,n2+1);r=fread(bb,1,n2,F);r=r*1000+sum(bb,r)%1000;break;case 4:memset(bb,1,n2+2);r=fgets(bb,n2+1,F)?sum(bb,n2+1)%100000:-7;break;
   case 5:{char*l=0;size_t z=0;r=getdelim(&l,&z,R(2)?'\n':'e',F);if(r>0)r=r*1000+sum(l,r)%1000;free(l);break;}case 6:{int c1=fgetc(F);r=ungetc(R(3)?c1:'Q',F);if(R(2)){long q=ungetc('W',F);r=r*300+q;}break;}case 7:{int a=-5;bb[0]=0;r=fscanf(F,R(2)?"%20[a-m]%n":"%30s%n",bb,&a);r=r*100000+a*100+strlen(bb);break;}
   case 8:r=fputc(R(9)?'A'+R(26):'\n',F);break;case 9:r=putc_unlocked('u',F);break;case 10:r=fwrite(d,1,n2,F);break;case 11:r=fputs("hello\n",F);r=r>=0;break;case 12:r=fprintf(F,"%d,%s",(int)R(1000),"zz");if(!wr)errno=0;break;case 13:r=fwrite(d,7,n2/7,F);break;
   case 14:r=fseek(F,(long)R(L+20)-10,SEEK_SET);if(!r)last=0;break;case 15:r=fseek(F,(long)R(60)-30,SEEK_CUR);if(!r)last=0;break;case 16:r=fseek(F,-(long)R(60)+5,SEEK_END);if(!r)last=0;break;case 17:r=ftell(F);break;case 18:r=fflush(F);if(last==2&&!r)last=0;break;case 19:rewind(F);last=0;break;case 20:clearerr(F);break;case 21:{fpos_t p;r=fgetpos(F,&p);if(R(2)){fgetc(F);int q=fsetpos(F,&p);r|=q;last=q?1:0;}break;}}
   if(isr)last=1;if(isw)last=2;if(op==21&&!rd){}
   printf(" %d:%ld/%d/%d%d",op,r,r<0||errno?errno:0,!!feof(F),!!ferror(F));if(R(5)==0)printf("@%ld",ftell(F));}
  int cl_=fclose(F);printf(" c%d",cl_);if(kd>1){int g=open(pth,0);long q=read(g,bb,9000);close(g);printf(" sz%ld %u",q,sum(bb,q));}else if(kd==0)printf(" %u",sum(mem,4000));else printf(" %ld %u",cl,sum(cb,cl));putchar('\n');fflush(stdout);}}
