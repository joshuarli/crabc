#define _GNU_SOURCE
#include <string.h>
#include <strings.h>
#include <wchar.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <sys/mman.h>
#include <signal.h>
#include <unistd.h>
/* every string and memory function with its data ending exactly at, or starting exactly after, a page that can't be read */
static unsigned long long x=88172645463325252ull;static unsigned R(unsigned n){x^=x<<13;x^=x>>7;x^=x<<17;return (x>>20)%n;}
static char*A,*B,*C;enum{Z=1<<16};static char*mk(void){char*p=mmap(0,Z+8192,0,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);mprotect(p+4096,Z,3);return p+4096;}
static uint64_t H=1469598103934665603ull;static void h(const void*p,size_t n){const unsigned char*q=p;while(n--)H=(H^*q++)*1099511628211ull;}static void hi(long v){h(&v,8);}
static int k;static const char*nm[]={"strlen","strnlen","memchr","memrchr","strchr","strrchr","strchrnul","strcmp","strncmp","memcmp","strcasecmp","strncasecmp","strstr","strcasestr","memmem","strspn","strcspn","strpbrk","strcpy","stpcpy","strncpy","stpncpy","strlcpy","strlcat","strcat","strncat","memcpy","memmove","mempcpy","memset","bzero","memccpy","strdup","strndup","strtok_r","strsep","strverscmp","wcslen","wcschr","wcscmp","wcsstr","wmemchr","wcscpy","wcsncpy","swab","index2","index","bcmp","strcoll","strxfrm","atoi","strtol","strtod","sscanf","memset0","overlap"};
static void fault(int s,siginfo_t*i,void*c){dprintf(1,"FAULT %s a %ld b %ld c %ld\n",nm[k],(long)((char*)i->si_addr-A),(long)((char*)i->si_addr-B),(long)((char*)i->si_addr-C));_exit(1);}
static size_t len(void){unsigned r=R(10);return r<5?R(40):r<8?R(300):r<9?R(5000):R(20000);}
static char*place(char*P,size_t n){return R(2)?P+Z-n:R(3)?P:P+R(Z-n);} 
static void fill(char*p,size_t n,int al){for(size_t i=0;i<n;i++)p[i]=al>50?1+R(255):'a'+R(al);}
#define S(P,n) ({size_t _n=(n);char*_p=place(P,_n+1);fill(_p,_n,al);_p[_n]=0;_p;})
int main(int ac,char**av){long N=atol(av[1]);x+=atol(av[2]);A=mk();B=mk();C=mk();struct sigaction sa={.sa_sigaction=fault,.sa_flags=SA_SIGINFO};sigaction(SIGSEGV,&sa,0);sigaction(SIGBUS,&sa,0);
 int K=sizeof nm/sizeof*nm;for(k=0;k<K;k++){H=1469598103934665603ull;for(long it=0;it<N;it++){int al=(int[]){1,2,3,20,255}[R(5)];size_t n=len(),m=len();char*a,*b,*c,*p;int ch=al>50?R(256):'a'+R(al+1);
 switch(k){case 0:a=S(A,n);hi(strlen(a));break;case 1:a=place(A,n);fill(a,n,al);hi(strnlen(a,n));a=S(A,n);hi(strnlen(a,m));break;case 2:a=place(A,n);fill(a,n,al);p=memchr(a,ch,n);hi(p?p-a:-1);if(n){a[n/2]=7;p=memchr(a,7,SIZE_MAX/2);hi(p-a);}break;case 3:a=place(A,n);fill(a,n,al);p=memrchr(a,ch,n);hi(p?p-a:-1);break;
 case 4:a=S(A,n);p=strchr(a,ch);hi(p?p-a:-1);p=strchr(a,0);hi(p-a);break;case 5:a=S(A,n);p=strrchr(a,ch);hi(p?p-a:-1);break;case 6:a=S(A,n);hi(strchrnul(a,ch)-a);break;
 case 7:case 8:case 9:case 10:case 11:case 47:case 48:{a=S(A,n);if(R(2))m=n;b=place(B,m+1);memcpy(b,a,n<m?n:m);if(m>n)fill(b+n,m-n,al);b[m]=0;if(m&&R(2)){b[R(m)]^=R(3)?32:1;}size_t q=n<m?n:m;int r=0;if(k==7)r=strcmp(a,b);if(k==8){r=strncmp(a,b,R(2)?q:m+5);}if(k==9)r=memcmp(a,b,q);if(k==10)r=strcasecmp(a,b);if(k==11)r=strncasecmp(a,b,R(2)?q:m+5);if(k==47)r=!!bcmp(a,b,q);if(k==48)r=strcoll(a,b);hi((r>0)-(r<0));if(k==8&&q){memmove(a-0,a,q);char*e=A+Z-q,*f=B+Z-q;memmove(e,a,q);memmove(f,b,q);r=strncmp(e,f,q);hi((r>0)-(r<0));}break;}
 case 12:case 13:{a=S(A,n);m=R(3)?R(6):R(60);b=S(B,m);p=k==12?strstr(a,b):strcasestr(a,b);hi(p?p-a:-1);if(n>m&&m){memcpy(a+R(n-m+1),b,m);p=k==12?strstr(a,b):strcasestr(a,b);hi(p?p-a:-1);}break;}
 case 14:a=place(A,n);fill(a,n,al);m=R(3)?R(6):R(60);b=place(B,m);fill(b,m,al);p=memmem(a,n,b,m);hi(p?p-a:-1);break;
 case 15:case 16:case 17:a=S(A,n);b=S(B,R(8));if(k==15)hi(strspn(a,b));if(k==16)hi(strcspn(a,b));if(k==17){p=strpbrk(a,b);hi(p?p-a:-1);}break;
 case 18:case 19:a=S(A,n);b=place(B,n+1);p=k==18?strcpy(b,a):stpcpy(b,a);hi(p-b);h(b,n+1);break;case 20:case 21:a=S(A,n);b=place(B,m);p=k==20?strncpy(b,a,m):stpncpy(b,a,m);hi(p-b);h(b,m);if(n){a[n]=1;a=A+Z-n;fill(a,n,al);b=place(B,n);p=k==20?strncpy(b,a,n):stpncpy(b,a,n);hi(p-b);}break;
 case 22:a=S(A,n);b=place(B,m);hi(strlcpy(b,a,m));if(m)h(b,strlen(b));break;case 23:a=S(A,n);b=place(B,m+1);fill(b,m,al);if(m)b[R(m)]=0;else b[0]=0;hi(strlcat(b,a,m));break;
 case 24:case 25:a=S(A,n);b=place(B,n+m+1);fill(b,m,al);b[m]=0;p=k==24?strcat(b,a):strncat(b,a,n);h(b,n+m+1);break;
 case 26:case 28:a=place(A,n);fill(a,n,255);b=place(B,n);p=k==26?memcpy(b,a,n):mempcpy(b,a,n);hi(p-b);h(b,n);break;case 27:case 55:{a=A+Z-(n+m)*(R(2));if(a!=A+Z-(n+m))a=A;fill(a,n+m>9000?9000:n+m,255);p=k==27?a+R(m+1):a+R(m<40?m+1:40);if(R(2))memmove(p,a,n);else memmove(a,p,n);h(a,n+m);break;}
 case 29:case 54:a=place(A,n);p=memset(a,k==54?0:ch,n);hi(p-a);h(a,n);break;case 30:a=place(A,n);fill(a,n,9);bzero(a,n);h(a,n);break;case 31:a=place(A,n);fill(a,n,al);b=place(B,n);p=memccpy(b,a,ch,n);hi(p?p-b:-1);h(b,p?p-b:n);break;
 case 32:a=S(A,n);p=strdup(a);h(p,n+1);free(p);break;case 33:a=place(A,n);fill(a,n,al);p=strndup(a,n);h(p,strlen(p)+1);free(p);break;
 case 34:{a=S(A,n);b=S(B,R(4));char*sv;for(p=strtok_r(a,b,&sv);p;p=strtok_r(0,b,&sv))hi(p-a);break;}case 35:{a=S(A,n);b=S(B,R(4));p=a;char*q;while((q=strsep(&p,b)))hi(q-a);break;}
 case 36:{a=place(A,n%30+1);b=place(B,n%30+1);for(size_t i=0;i<n%30;i++){a[i]=".0019ab"[R(7)];b[i]=R(6)?a[i]:".0019ab"[R(7)];}a[n%30]=b[n%30]=0;int r=strverscmp(a,b);hi((r>0)-(r<0));break;}
 case 37:case 38:case 39:case 40:case 41:case 42:case 43:{n%=4000;m%=4000;wchar_t*w=(wchar_t*)(R(2)?A+Z:A+4*(n+1))-(n+1),*v=(wchar_t*)(B+Z)-(m+1);for(size_t i=0;i<n;i++)w[i]='a'+R(al);w[n]=0;for(size_t i=0;i<m;i++)v[i]=i<n&&R(50)?w[i]:'a'+R(al);v[m]=0;wchar_t*q;
  if(k==37)hi(wcslen(w));if(k==38){q=wcschr(w,ch);hi(q?q-w:-1);}if(k==39){int r=wcscmp(w,v);hi((r>0)-(r<0));}if(k==40){v+=m-(m?R(m>6?6:m):0);q=wcsstr(w,v);hi(q?q-w:-1);}if(k==41){q=wmemchr(w,ch,n);hi(q?q-w:-1);}if(k==42){v=(wchar_t*)(B+Z)-(n+1);wcscpy(v,w);h(v,4*n+4);}if(k==43){v=(wchar_t*)(B+Z)-m;wcsncpy(v,w,m);h(v,4*m);}break;}
 case 44:n&=~1;a=place(A,n);fill(a,n,255);b=place(B,n);swab(a,b,n);h(b,n);break;case 45:a=place(A,n+1);fill(a,n,al);a[n]=2;p=memchr(a,2,n+1);hi(p-a);break;case 46:a=S(A,n);p=index(a,ch);hi(p?p-a:-1);p=rindex(a,ch);hi(p?p-a:-1);break;case 49:a=S(A,n);b=place(B,n+1);hi(strxfrm(b,a,n+1));h(b,n+1);break;
 default:{char t[80];int l=snprintf(t,80,"%*s%.*g",R(5),"",R(20),(double)(int64_t)x/(1+R(1<<30)));if(R(3)==0)l=R(l+1);t[l]=0;a=place(A,l+1);memcpy(a,t,l+1);if(k==50&&strlen(a)<10)hi(atoi(a));if(k==51){hi(strtol(a,&p,R(37)==1?0:10));hi(p-a);}if(k==52){double d=strtod(a,&p);h(&d,8);hi(p-a);}if(k==53){double d=0;int z=0;hi(sscanf(a,"%lf%n",&d,&z));h(&d,8);hi(z);}}}}
 printf("%s %016lx\n",nm[k],H);fflush(stdout);}}
