#define _GNU_SOURCE
#include <wchar.h>
#include <wctype.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <monetary.h>
#include <langinfo.h>
#include <time.h>
#include <uchar.h>
#include <sys/wait.h>
#include <sys/mman.h>
static unsigned s;static unsigned R(unsigned n){s=s*1103515245+12345;return(s>>16)%n;}
static void hx(const void*v,size_t n){const unsigned char*p=v;for(size_t i=0;i<n;i++)printf("%02x",p[i]);}
static void hw(const wchar_t*w,size_t n){for(size_t i=0;i<n;i++)printf("%x.",w[i]);}
static wchar_t W(void){static const wchar_t w[]={'a','Z','0',' ','\n',0xe9,0x20ac,0x1f600,0x4e2d,0x301,0xd800,0xdfff,0x10ffff,0x110000,0x7f,0x80,0x7ff,0x800,0xffff,0x10000,-1,0xdf80,0xdfff,0xad,0x200b,0x1100,0x3000,1,'%'};return w[R(sizeof w/sizeof*w)];}
static const char*BS[]={"a","é","€","😀","\xff","\xc3","\xe2\x82","\xf0\x9f\x98","\xed\xa0\x80","\xc0\x80","\xf4\x90\x80\x80"," ","\n","1","-","0x1f","中","\xc2\xa0","\t","nan","1e5","+","."};
static void bytes(char*b,int n){*b=0;while(n--)strcat(b,BS[R(sizeof BS/sizeof*BS)]);}
static const wchar_t*FM[]={L"%ls",L"%s",L"%lc",L"%c",L"%5ls|",L"%-7.3ls|",L"%.2s|",L"%-8s|",L"%d",L"%05x",L"%lld",L"%a",L"%.3f",L"%n",L"%%",L"%*d",L"é%d€",L"%S",L"%C",L"%8.4ls|",L"%hhd",L"%zu",L"%Lf",L"%m",L"%p"};
static void one(int k){wchar_t w[64];char b[400],o[2000];int n=R(12);switch(k){
 case 0:{for(int i=0;i<n;i++)w[i]=W();w[n]=0;FILE*f=tmpfile();static char bf[4096];int m=R(3);if(m==1)setvbuf(f,bf,_IOFBF,1+R(9));if(m==2)setvbuf(f,0,_IONBF,0);errno=0;printf("wput ");for(int i=0;i<n;i++)printf("%x ",(unsigned)fputwc(w[i],f));printf("e=%d ",errno);errno=0;int r=fputws(w,f);printf("ws=%d e=%d err=%d wide=%d pos=%ld ",r>=0,errno,ferror(f),fwide(f,0),ftell(f));rewind(f);n=fread(o,1,2000,f);hx(o,n);fclose(f);break;}
 case 1:{bytes(b,n);FILE*f=tmpfile();static char bf[4096];fwrite(b,1,strlen(b),f);rewind(f);if(R(2))setvbuf(f,bf,_IOFBF,1+R(9));printf("wget ");for(int i=0;i<30;i++){errno=0;wint_t c=fgetwc(f);printf("%x%s ",(unsigned)c,c==WEOF?(ferror(f)?errno==EILSEQ?"!":"?":"$"):"");if(c==WEOF){if(feof(f))break;clearerr(f);if(R(2)){printf("@%ld ",ftell(f));}}else if(!R(6)){printf("u%x ",(unsigned)ungetwc(R(2)?c:W(),f));}}printf("pos=%ld",ftell(f));fclose(f);break;}
 case 2:{bytes(b,n);FILE*f=tmpfile();fwrite(b,1,strlen(b),f);rewind(f);printf("wgets ");for(int i=0;i<4;i++){wmemset(w,7,64);errno=0;wchar_t*p=fgetws(w,1+R(9),f);printf("%d e=%d eof=%d err=%d ",p!=0,errno,feof(f),ferror(f));hw(w,10);}wchar_t*l=0;size_t z=0;fclose(f);break;}
 case 3:{const wchar_t*fm=FM[R(sizeof FM/sizeof*FM)];wchar_t a[12];int an=R(6);for(int i=0;i<an;i++)a[i]=W();a[an]=0;bytes(b,R(5));wmemset(w,7,64);int sz=R(20)+1;errno=0;int c=-9;printf("swp ");printf("%ls %d ",fm,sz);int r;if(!wcsncmp(fm,L"%ls",3)||wcsstr(fm,L"ls")||wcschr(fm,'S'))r=swprintf(w,sz,fm,a);else if(wcschr(fm,'s'))r=swprintf(w,sz,fm,b);else if(wcschr(fm,'C')||wcsstr(fm,L"lc"))r=swprintf(w,sz,fm,W());else if(wcschr(fm,'n'))r=swprintf(w,sz,fm,&c);else if(wcschr(fm,'f')||wcschr(fm,'a')){double d=(double)R(100000)/7;r=wcschr(fm,'L')?swprintf(w,sz,fm,(long double)d):swprintf(w,sz,fm,d);}else if(wcschr(fm,'*'))r=swprintf(w,sz,fm,(int)R(12)-6,(int)R(999));else r=swprintf(w,sz,fm,(long)R(60000)-30000);printf("%d e=%d c=%d ",r,errno,c);hw(w,24);break;}
 case 4:{bytes(b,n);size_t L=mbstowcs(0,b,0);if(L==-1){*b='7';b[1]=0;}mbstowcs(w,b,64);static const wchar_t*SF[]={L"%d",L"%ls",L"%s",L"%2ls",L"%lc",L"%c",L"%3lc",L"%[a-é]",L"%l[^ ]",L"%x%n",L"%lf",L" %ls %ls",L"%*s%d",L"%i%ls",L"é%d",L"%5[0-9x]",L"%ms",L"%mls",L"%m[a-z]"};int q=R(19);char c1[400];wchar_t w1[64],w2[64];memset(c1,1,400);wmemset(w1,1,64);wmemset(w2,1,64);long x=-1,y=-1;errno=0;int r;printf("sws %d ",q);
   if(q==1||q==3||q==4||q==6||q==8||q==11)r=swscanf(w,SF[q],w1,w2);else if(q==2||q==5||q==7||q==15)r=swscanf(w,SF[q],c1);else if(q>=16){char*mp=0;r=swscanf(w,SF[q],&mp);if(r==1&&mp){if(q==17)hw((wchar_t*)mp,wcslen((wchar_t*)mp));else hx(mp,strlen(mp));free(mp);}}else if(q==13)r=swscanf(w,SF[q],&x,w1);else r=swscanf(w,SF[q],&x,&y);printf("%d x=%lx y=%lx ",r,x,y);hw(w1,12);hw(w2,6);hx(c1,24);
   FILE*f=tmpfile();fwrite(b,1,strlen(b),f);rewind(f);wmemset(w1,1,64);r=fwscanf(f,L"%ls",w1);printf(" fw%d %ld ",r,ftell(f));hw(w1,8);fclose(f);break;}
 case 5:{bytes(b,n);printf("mb ");mbstate_t st={0};const char*p=b;for(int i=0;i<20;i++){wchar_t c=9;int lim=R(5);errno=0;size_t r=mbrtowc(&c,p,lim,&st);printf("%zd:%x:%d ",r,c,mbsinit(&st));if(r==(size_t)-1){memset(&st,0,sizeof st);p++;}else if(r==(size_t)-2)p+=lim;else if(!r)break;else p+=r;if(p>b+strlen(b))break;}
   const char*q=b;memset(&st,0,sizeof st);wmemset(w,7,64);size_t r=mbsnrtowcs(w,&q,R(20),R(10),&st);printf("| %zd %ld ",r,q?q-b:-1);hw(w,10);char16_t c16=0;memset(&st,0,sizeof st);r=mbrtoc16(&c16,b,4,&st);printf("c16 %zd %x ",r,c16);r=mbrtoc16(&c16,b,4,&st);printf("%zd %x",r,c16);break;}
 case 6:{for(int i=0;i<n;i++)w[i]=W();w[n]=0;const wchar_t*q=w;mbstate_t st={0};memset(o,1,100);errno=0;size_t r=wcsnrtombs(o,&q,R(12),R(20),&st);printf("wm %zd %ld e=%d ",r,q?q-w:-1,errno);hx(o,24);errno=0;printf(" len %zd e=%d w=%d cw=%d",wcstombs(0,w,0),errno,wcswidth(w,12),wcwidth(w[0]));wchar_t v[64];for(int i=0;i<n;i++)printf(" %x/%x/%x",towupper(w[i]),towlower(w[i]),!!iswprint(w[i])|!!iswalpha(w[i])*2|!!iswspace(w[i])*4|!!iswpunct(w[i])*8);printf(" coll %d x%zu",wcscoll(w,L"a")>0,wcsxfrm(v,w,5));break;}
 case 7:{wchar_t*e;bytes(b,1+R(6));if(mbstowcs(w,b,64)==-1)wcscpy(w,L"-0x1f");errno=0;printf("wto %ld",wcstol(w,&e,R(37)));printf(" %ld e=%d",e-w,errno);errno=0;double d=wcstod(w,&e);printf(" %a %ld e=%d",d,e-w,errno);errno=0;printf(" %llu",wcstoull(w,&e,0));printf(" %ld e=%d",e-w,errno);break;}
 case 8:{struct tm t={R(60),R(60),R(24),1+R(28),R(12),R(200),R(7),R(365)};static const wchar_t*F[]={L"%c",L"%x %X",L"é%A%B",L"%5Y|%_d|%-e",L"%+",L"%G-W%V-%u",L"%Ex%OS",L"%s",L"%p%r",L"%Q",L"%"};const wchar_t*f=F[R(11)];wmemset(w,7,64);size_t r=wcsftime(w,R(40),f,&t);printf("wcf %zu ",r);hw(w,r&&r<60?r+1:0);break;}
 }puts("");}
int main(int c,char**v){setvbuf(stdout,0,_IOFBF,1<<16);setlocale(LC_ALL,c>3?"C":"C.UTF-8");long N=atol(v[1]);volatile long*I=mmap(0,4096,3,MAP_SHARED|MAP_ANONYMOUS,-1,0);for(;;){pid_t p=fork();if(!p)break;int st;waitpid(p,&st,0);if(!st)return 0;printf(" CRASH %ld\n",I[0]);fflush(stdout);I[0]++;}
 for(long i=I[0];i<N;i++){I[0]=i;s=atoi(v[2])*1000003u+i;alarm(5);one(R(9));fflush(stdout);}}
