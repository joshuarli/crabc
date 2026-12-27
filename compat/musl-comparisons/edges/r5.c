#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <search.h>
#include <errno.h>
#include <monetary.h>
#include <stdint.h>
#include <wchar.h>
#include <limits.h>
#include <unistd.h>
#include <float.h>
#include <math.h>
#include <inttypes.h>
#include <time.h>
static uint64_t S=88172645463325252ull,H;static unsigned long N;static int V;
static uint32_t R(void){S^=S<<13;S^=S>>7;S^=S<<17;return S>>16;}
static void h(const void*p,size_t n){const unsigned char*c=p;while(n--){H^=*c++;H*=1099511628211ull;}N++;if(V)printf("%lu %016llx\n",N,(unsigned long long)H);}
static void hi(long long v){h(&v,sizeof v);}
static void hs(const char*s){if(s)h(s,strlen(s));else hi(-77);}
static long cmps;
static int cw;static int cmp(const void*a,const void*b){cmps++;return memcmp(a,b,cw);}
static int cmpr(const void*a,const void*b,void*c){(*(long*)c)++;return -memcmp(a,b,1);}
static int ci(const void*a,const void*b){long x=(long)a,y=(long)b;return x<y?-1:x>y;}
static void wk(const void*n,VISIT v,int d){hi((long)*(void**)n);hi(v);hi(d);}
static void fr(void*p){hi((long)p);}
static double rd(void){union{uint64_t u;double d;}x;switch(R()%5){case 0:x.u=(uint64_t)R()<<32|R();break;case 1:x.d=(int)R()/1000.0;break;case 2:x.d=R()%1000/8.0;break;case 3:x.d=ldexp(R(),(int)(R()%200)-100);break;default:x.d=(int)(R()%2000)-1000;}return x.d;}
static void g0(void){for(int i=0;i<20000;i++){static unsigned char b[9000];cw=1+R()%(R()%4?16:60);int n=R()%(R()%8?40:140);for(int k=0;k<n*cw;k++)b[k]=R()%(i%3?256:3);cmps=0;qsort(b,n,cw,cmp);h(b,n*cw);hi(cmps);if(n){unsigned char key[64];for(int k=0;k<cw;k++)key[k]=R()%3;void*p=bsearch(key,b,n,cw,cmp);hi(p?(unsigned char*)p-b:-1);}long c=0;qsort_r(b,n,cw,cmpr,&c);h(b,n*cw);hi(c);}}
static void g1(void){for(int i=0;i<4000;i++){void*t=0;for(int k=0;k<R()%80;k++){void*key=(void*)(long)(1+R()%60);void*r;switch(R()%4){case 0:case 1:r=tsearch(key,&t,ci);hi(r?(long)*(void**)r:-1);break;case 2:r=tdelete(key,&t,ci);hi(r?1:0);break;default:r=tfind(key,&t,ci);hi(r?(long)*(void**)r:-1);}}twalk(t,wk);tdestroy(t,fr);}}
static void g2(void){}
static void g3(void){for(int i=0;i<20000;i++){if(R()%50==0)srand48(R());double d=drand48();h(&d,8);hi(lrand48());unsigned short x[3]={R(),R(),R()};d=erand48(x);h(&d,8);hi(nrand48(x));hi(jrand48(x));h(x,6);if(R()%90==0)h(seed48(x),6);srand(R());hi(rand());unsigned s=R();hi(rand_r(&s));hi(s);}}
static void g4(void){}
static void g5(void){const char*f[]={"%n","%i","%.2n","%#8n","%^n","%(n","%+n","%!n","%=*#6.3n","%-12n","%12.0i","%%","%#3.1i x"};for(int i=0;i<30000;i++){char o[200];memset(o,1,200);errno=0;double d=(int)R()/100.0;long n=0;hi(n);hi(errno);char *const tk[]={"ro","rw","size","",0};char s[40]="";for(int k=0;k<R()%5;k++)strcat(s,((const char*[]){"ro","rw,","size=3","=,",",","rwx"})[R()%6]);char*p=s,*v;while(*p){hi(getsubopt(&p,tk,&v));hs(v);}}}
static void g6(void){for(int i=0;i<30000;i++){if(V)printf("i=%d\n",i);char buf[64];for(int k=0;k<64;k++)buf[k]=R()%5?'a'+R()%26:0;const char*m=((const char*[]){"r","w","a","r+","w+","a+","rb","wb+"})[R()%8];size_t z=R()%64;errno=0;FILE*f=fmemopen(buf,z,m);if(V)printf("open z=%zu %s\n",z,m);hi(f?1:0);hi(errno);if(!f)continue;if(R()%3==0)setvbuf(f,0,_IONBF,0);for(int k=0;k<R()%14;k++){char t[40];errno=0;switch(R()%9){case 0:hi(fputc('0'+R()%10,f));break;case 1:hi(fgetc(f));break;case 2:hi(fseek(f,(int)(R()%80)-10,R()%3));break;case 3:hi(ftell(f));break;case 4:hi(fflush(f));break;case 5:{int q=fread(t,1,R()%40,f);hi(q);h(t,q);}break;case 6:hi(fwrite("XYZXYZXYZXYZ",1,R()%12,f));break;case 7:hi(fprintf(f,"%d",R()%1000));break;default:hi(ferror(f)*2+!!feof(f));if(R()%2)clearerr(f);}hi(errno);h(buf,64);}hi(fclose(f));h(buf,64);}}
static void g7(void){for(int i=0;i<20000;i++){char*p=0;size_t z=99;wchar_t*wp=0;int w=R()%2;FILE*f=w?open_wmemstream(&wp,&z):open_memstream(&p,&z);for(int k=0;k<R()%16;k++){switch(R()%5){case 0:if(w)hi(fputwc(L'a'+R()%900,f));else hi(fputc('a',f));break;case 1:hi(fseek(f,(int)(R()%3000)-20,R()%3));break;case 2:hi(ftell(f));break;case 3:hi(w?fwprintf(f,L"%*d",R()%1500,5):fprintf(f,"%*d",R()%1500,5));break;default:hi(fflush(f));hi(z);if(w)h(wp,z*4+4);else h(p,z+1);}}hi(fclose(f));hi(z);if(w)h(wp,z*4+4);else h(p,z+1);free(p);free(wp);}}
static void g8(void){for(int i=0;i<100000;i++){char b[33],o[33];for(int k=0;k<33;k++)b[k]=R();memset(o,0,33);swab(b,o,(int)(R()%34)-1);h(o,33);hi(ffs(R()&R()&R()));hi(ffsl((long)R()<<(R()%33)));hi(ffsll(R()));div_t d=div((int)R(),R()%99+1);hi(d.quot);hi(d.rem);imaxdiv_t e=imaxdiv((int64_t)R()<<20,(int64_t)R()+1);hi(e.quot);hi(e.rem);char n[30];snprintf(n,30,"%c%c%u%c","+-"[R()%2],"0 x-+"[R()%5],R(),R()%256);char*q;errno=0;hi(strtoimax(n,&q,R()%37));hi(q-n);hi(errno);hi(atoll(n));wchar_t wn[30];swprintf(wn,30,L"%d.%de%d",(int)R()%99,R()%999,(int)(R()%700)-350);wchar_t*wq;errno=0;double x=wcstod(wn,&wq);h(&x,8);hi(wq-wn);hi(errno);float y=wcstof(wn,0);h(&y,4);long double L=wcstold(wn,0);h(&L,10);}}
static void g9(void){for(int i=0;i<300000;i++){double x=rd(),y=rd(),r;int e;
#define F(f) r=f(x);if(r!=r)r=0;h(&r,8);
F(logb)F(rint)F(nearbyint)F(round)F(trunc)F(floor)F(ceil)F(sqrt)F(significand)r=frexp(x,&e);if(r!=r)r=0;h(&r,8);if(isfinite(x))hi(e);r=scalbn(x,(int)(R()%300)-150);if(r!=r)r=0;h(&r,8);r=nextafter(x,y);if(r!=r)r=0;h(&r,8);r=fmod(x,y);if(r!=r)r=0;h(&r,8);int q=0;r=remquo(x,y,&q);if(r!=r)r=0,q=0;h(&r,8);hi(q&7);r=fdim(x,y);if(r!=r)r=0;h(&r,8);r=fmax(x,y);if(r!=r)r=0;h(&r,8);r=drem(x,y);if(r!=r)r=0;h(&r,8);r=hypot(x,y);if(r!=r)r=0;h(&r,8);hi(ilogb(x));hi(lrint(R()/3.0));r=fma(x,y,rd());if(r!=r)r=0;h(&r,8);long double lx=x,ly=y,lr=fmodl(lx,ly);if(lr!=lr)lr=0;h(&lr,10);lr=nextafterl(lx,ly);if(lr!=lr)lr=0;h(&lr,10);}}
static void g10(void){for(int i=0;i<200000;i++){double x=rd(),y=rd(),r;int sg;
if(R()%2){x=(int)(R()%4000)/100.0-20;y=(int)(R()%800)/100.0-4;}
F(sin)F(cos)F(tan)F(asin)F(acos)F(atan)F(sinh)F(cosh)F(tanh)F(asinh)F(acosh)F(atanh)F(exp)F(exp2)F(exp10)F(expm1)F(log)F(log2)F(log10)F(log1p)F(cbrt)F(erf)F(erfc)F(j0)F(j1)F(y0)F(y1)F(tgamma)r=lgamma_r(x,&sg);if(r!=r)r=0;h(&r,8);r=pow(x,y);if(r!=r)r=0;h(&r,8);r=atan2(x,y);if(r!=r)r=0;h(&r,8);r=jn(R()%9,x);if(r!=r)r=0;h(&r,8);}}
static void g11(void){for(int i=0;i<200000;i++){float x=(float)rd(),y=(float)rd(),r;if(R()%2){x=(int)(R()%4000)/100.0f-20;y=(int)(R()%800)/100.0f-4;}
#define G(f) r=f(x);if(r!=r)r=0;h(&r,4);
G(sinf)G(cosf)G(tanf)G(asinf)G(acosf)G(atanf)G(sinhf)G(coshf)G(tanhf)G(asinhf)G(acoshf)G(atanhf)G(expf)G(exp2f)G(expm1f)G(logf)G(log2f)G(log10f)G(log1pf)G(cbrtf)G(erff)G(erfcf)G(tgammaf)G(lgammaf)G(sqrtf)G(roundf)G(rintf)r=powf(x,y);if(r!=r)r=0;h(&r,4);r=atan2f(x,y);if(r!=r)r=0;h(&r,4);r=fmodf(x,y);if(r!=r)r=0;h(&r,4);r=fmaf(x,y,(float)rd());if(r!=r)r=0;h(&r,4);r=hypotf(x,y);if(r!=r)r=0;h(&r,4);
long double lx=x,lr;
#define L(f) lr=f(lx);if(lr!=lr)lr=0;h(&lr,10);
L(sinl)L(cosl)L(tanl)L(atanl)L(expl)L(logl)L(log2l)L(log10l)L(expm1l)L(log1pl)L(cbrtl)L(erfl)L(sqrtl)L(asinl)L(tanhl)L(tgammal)L(lgammal)}}
int main(int c,char**v){void(*g[])(void)={g0,g1,g2,g3,g4,g5,g6,g7,g8,g9,g10,g11};if(c>1){V=c>2;g[atoi(v[1])]();return 0;}for(int i=0;i<12;i++){H=14695981039346656037ull;N=0;S=88172645463325252ull;srand48(1);g[i]();printf("g%d %lu %016llx\n",i,N,(unsigned long long)H);fflush(stdout);}}
