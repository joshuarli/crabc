#include <stdlib.h>
#include <unistd.h>

static int stage;

static void allocate(char marker)
{
    volatile unsigned char *p = malloc(129);
    if (!p) _exit(80);
    p[0] = 17;
    p[128] = 29;
    if (p[0] != 17 || p[128] != 29) _exit(81);
    free((void *)p);
    if (write(1, &marker, 1) != 1) _exit(82);
}

__attribute__((constructor)) static void constructor(void)
{
    if (stage != 0) _exit(83);
    allocate('C');
    stage = 1;
}

int main(void)
{
    if (stage != 1) return 84;
    allocate('M');
    return 0;
}
