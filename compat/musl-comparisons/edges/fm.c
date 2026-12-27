#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
static uint64_t S;static uint32_t R(void){S^=S<<13;S^=S>>7;S^=S<<17;return S>>16;}
static void hx(char*b,int z){for(int i=0;i<z;i++)putchar(b[i]?b[i]:'.');}
int main(void){for(int i=0;i<30000;i++){S=88172645463325252ull+i*7919;R();R();R();char buf[64];memset(buf,0,64);int L=R()%20;for(int k=0;k<L;k++)buf[k]='a'+R()%26;const char*m=((const char*[]){"r","w","a","r+","w+","a+"})[R()%6];size_t z=56+R()%8;errno=0;FILE*f=fmemopen(buf,z,m);printf("%d: z=%zu %s %d e%d",i,z,m,!!f,errno);if(!f){puts("");continue;}if(R()%3==0){setvbuf(f,0,_IONBF,0);printf(" NB");}int K=R()%6;for(int k=0;k<K;k++){char t[40];errno=0;int q,a,b;switch(R()%9){case 0:printf(" putc=%d",fputc('0'+R()%10,f));break;case 1:printf(" getc=%d",fgetc(f));break;case 2:a=(int)(R()%40)-10;b=R()%3;q=fseek(f,a,b);printf(" seek(%d,%d)=%d",a,b,q);break;case 3:printf(" tell=%ld",ftell(f));break;case 4:printf(" flush=%d",fflush(f));break;case 5:a=R()%40;q=fread(t,1,a,f);printf(" read(%d)=%d:",a,q);hx(t,q);break;case 6:a=R()%12;printf(" write(%d)=%d",a,(int)fwrite("XYZXYZXYZXYZ",1,a,f));break;case 7:printf(" printf=%d",fprintf(f,"%d",R()%1000));break;default:printf(" err%d eof%d",!!ferror(f),!!feof(f));if(R()%2){clearerr(f);printf("clr");}}if(errno)printf("[e%d]",errno);printf("{");hx(buf,z);printf("}");}printf(" close=%d {",fclose(f));hx(buf,26);puts("}");}}
