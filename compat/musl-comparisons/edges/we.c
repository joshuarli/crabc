#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <errno.h>
int main(void){for(int m=1;m<100;m+=7)for(int e=-360;e<=320;e++){char s[40];wchar_t w[40];sprintf(s,"%d.%de%d",m,m*7,e);swprintf(w,40,L"%d.%de%d",m,m*7,e);
errno=0;double a=strtod(s,0);int ea=errno;errno=0;double b=wcstod(w,0);int eb=errno;double c=0;errno=0;sscanf(s,"%lf",&c);int ec=errno;errno=0;float f=strtof(s,0);int ef=errno;errno=0;float g=wcstof(w,0);int eg=errno;printf("%s %a %d | %a %d | %a %d | %a %d %a %d\n",s,a,ea,b,eb,c,ec,f,ef,g,eg);}}
