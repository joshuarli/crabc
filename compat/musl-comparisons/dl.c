#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int c,char**v){void*h=dlopen(v[1],RTLD_NOW);if(!h){fprintf(stderr,"%s\n",dlerror());_exit(1);}_exit(0);}
