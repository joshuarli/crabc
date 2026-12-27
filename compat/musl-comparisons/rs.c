#define _GNU_SOURCE
#include <dlfcn.h>
#include <malloc.h>
#include <stddef.h>
#ifndef SH
#define SH 3
#endif
extern void*mi_realloc(void*,size_t);
void*realloc(void*p,size_t n){ static void*(*r)(void*,size_t); if(!r) r=dlsym(RTLD_NEXT,"realloc");
 if(n>=(512u<<10) && p){ size_t u=malloc_usable_size(p); if(n>u && u>=(512u<<10) && n<((size_t)1<<46)){ void*q=r(p,n+(n>>SH)); if(q) return q; } }
 return r(p,n); }
