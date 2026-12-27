#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/wait.h>
#include <time.h>
#include <signal.h>
/* many threads load, look up, throw and unload; ctors that load; ctor races */
static char*L[600];static int nL;static _Atomic long bad,ops;static volatile int stop;
static void*T(void*v){unsigned s=(long)v*77+1;while(!stop){int i=rand_r(&s)%nL;void*h=dlopen(L[i],(rand_r(&s)&1?RTLD_NOW:RTLD_LAZY)|(rand_r(&s)%8?RTLD_LOCAL:RTLD_GLOBAL));ops++;if(!h){char*e=dlerror();if(!e||!strstr(e,"none.so")||i!=60)bad++;continue;}if(dlerror())bad++;struct link_map*m;if(dlinfo(h,RTLD_DI_LINKMAP,&m)||!m->l_name)bad++;{char q[20];sprintf(q,"f%d",i);int(*fn)(void)=dlsym(h,q);if(!fn)bad++;else if(fn()!=2*i)bad++;}if(dlsym(h,"nosuch_sym_x"))bad++;char*e=dlerror();if(!e||!strstr(e,"nosuch_sym_x"))bad++;Dl_info d;if(m->l_ld&&!dladdr(m->l_ld,&d))bad++;if(!dlsym(RTLD_DEFAULT,"malloc"))bad++;if(rand_r(&s)&1)dlclose(h);}return 0;}
static int cb(struct dl_phdr_info*i,size_t n,void*v){(*(int*)v)++;if(!i->dlpi_name)bad++;return 0;}
static void*I(void*v){int last=0;while(!stop){int n=0;dl_iterate_phdr(cb,&n);if(n<last)bad++;last=n;}return 0;}
static void*C(void*v){while(!stop){pthread_t t;if(!pthread_create(&t,0,(void*(*)(void*))time,0))pthread_join(t,0);}return 0;}
static void*F(void*v){while(!stop){pid_t p=fork();if(!p){alarm(8);void*h=dlopen(L[getpid()%nL],RTLD_NOW);dlsym(RTLD_DEFAULT,"free");dlerror();_exit(0);}int s;waitpid(p,&s,0);if(s)bad++,fprintf(stderr,"fork child %x\n",s);}return 0;}
int main(int c,char**v){int N=atoi(v[1]);double S=atof(v[2]);for(int i=0;i<60;i++)asprintf(&L[nL++],"/work/tlib/l%d.so",i);asprintf(&L[nL++],"/work/tlib/none.so");
 pthread_t t[80];int k=0;for(int i=0;i<N;i++)pthread_create(t+k++,0,T,(void*)(long)i);pthread_create(t+k++,0,I,0);pthread_create(t+k++,0,C,0);if(c>3)pthread_create(t+k++,0,F,0);usleep(S*1e6);stop=1;for(int i=0;i<k;i++)pthread_join(t[i],0);int n=0;dl_iterate_phdr(cb,&n);printf("libs %d ops %s bad %ld loaded %d\n",nL,ops>50?"many":"few",bad,n);fprintf(stderr,"ops %ld\n",ops);fflush(0);_exit(0);}
