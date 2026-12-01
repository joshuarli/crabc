#include <stdlib.h>
#include <string.h>

static unsigned char *data;

__attribute__((constructor)) static void initialize(void)
{
    data = malloc(67);
    if (data) memset(data, 0x3a, 67);
}

unsigned char *constructor_allocation(void)
{
    return data;
}
