#define _GNU_SOURCE
#include <dlfcn.h>
#include <malloc.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif
void*realloc(void*p,size_t n){ static void*(*r)(void*,size_t); if(!r) r=dlsym(RTLD_NEXT,"realloc");
 if(n>=(1u<<20) && p){ size_t u=malloc_usable_size(p); if(n>u && u>=(1u<<20) && n<((size_t)1<<46)){ char*q=malloc(n+(n>>SH)); if(!q) q=malloc(n); if(!q) return 0;
  size_t o=(size_t)p&4095, l=0; if(o==((size_t)q&4095)){ size_t h=o?4096-o:0; l=(u-h)&~4095ul; if(mremap((char*)p+h,l,l,MREMAP_MAYMOVE|MREMAP_FIXED|MREMAP_DONTUNMAP,q+h)==MAP_FAILED) l=0; else { memcpy(q,p,h); memcpy(q+h+l,(char*)p+h+l,u-h-l);} }
  if(!l) memcpy(q,p,u); free(p); return q; } }
 return r(p,n); }
