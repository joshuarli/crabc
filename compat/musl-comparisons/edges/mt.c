#define _GNU_SOURCE
#include <stdio.h>
#include <math.h>
#include <stdint.h>
#include <string.h>
static uint64_t S=88172645463325252ull;static uint32_t R(void){S^=S<<13;S^=S>>7;S^=S<<17;return S>>16;}
static double rd(void){union{uint64_t u;double d;}x;switch(R()%5){case 0:x.u=(uint64_t)R()<<32|R();break;case 1:x.d=(int)R()/1000.0;break;case 2:x.d=R()%1000/8.0;break;case 3:x.d=ldexp(R(),(int)(R()%200)-100);break;default:x.d=(int)(R()%2000)-1000;}return x.d;}
#define D(X) X(sin)X(cos)X(tan)X(asin)X(acos)X(atan)X(sinh)X(cosh)X(tanh)X(asinh)X(acosh)X(atanh)X(exp)X(exp2)X(exp10)X(expm1)X(log)X(log2)X(log10)X(log1p)X(cbrt)X(erf)X(erfc)X(j0)X(j1)X(y0)X(y1)X(tgamma)X(lgamma)
#define E(X) X(sinf)X(cosf)X(tanf)X(asinf)X(acosf)X(atanf)X(sinhf)X(coshf)X(tanhf)X(asinhf)X(acoshf)X(atanhf)X(expf)X(exp2f)X(exp10f)X(expm1f)X(logf)X(log2f)X(log10f)X(log1pf)X(cbrtf)X(erff)X(erfcf)X(j0f)X(j1f)X(tgammaf)X(lgammaf)
#define L(X) X(sinl)X(cosl)X(tanl)X(asinl)X(acosl)X(atanl)X(sinhl)X(coshl)X(tanhl)X(asinhl)X(acoshl)X(atanhl)X(expl)X(exp2l)X(exp10l)X(expm1l)X(logl)X(log2l)X(log10l)X(log1pl)X(cbrtl)X(erfl)X(erfcl)X(tgammal)X(lgammal)
#define N(f) #f,
#define F(f) f,
static const char*dn[]={D(N)},*en[]={E(N)},*ln[]={L(N)};static double(*df[])(double)={D(F)};static float(*ef[])(float)={E(F)};static long double(*lf[])(long double)={L(F)};
int main(int c,char**v){int n=20000;static double x[20000];for(int i=0;i<n;i++)x[i]=R()%2?(int)(R()%4000)/100.0-20:rd();
#define G(nm,fn,T,sz) for(int k=0;k<sizeof fn/sizeof*fn;k++)for(int i=0;i<n;i++){T r=fn[k]((T)x[i]);if(r!=r)r=0;unsigned char b[16]={0};memcpy(b,&r,sz);fwrite(b,1,16,stdout);}
G(dn,df,double,8)G(en,ef,float,4)G(ln,lf,long double,10)
for(int i=0;i<n;i++)fwrite(&x[i],1,8,stdout);return 0;}
