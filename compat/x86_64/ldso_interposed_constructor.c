/* A library whose constructor and destructor are global functions, as
 * libdevmapper's are. lvm defines both names too, so the library's own arrays
 * name the program's functions. Built once as the library and twice as the
 * program: with the names, and without them to open the library late. */
#include <dlfcn.h>
#include <stdio.h>

#if defined(LIBRARY)
#define WHO "library"
#else
#define WHO "program"
#endif

#if defined(LIBRARY) || defined(INTERPOSE)
__attribute__((constructor)) void interposed_init(void) { puts(WHO " init"); }
__attribute__((destructor)) void interposed_exit(void) { puts(WHO " exit"); }
#endif

#if defined(LIBRARY)
int library_value(void) { return 7; }
#else
int main(void)
{
    void *handle = dlopen("/fixtures/libinterposed.so", RTLD_NOW);
    int (*value)(void) = handle ? (int (*)(void))dlsym(handle, "library_value") : 0;

    if (!value) {
        puts(dlerror());
        return 1;
    }
    printf("main %d\n", value());
    return 0;
}
#endif
