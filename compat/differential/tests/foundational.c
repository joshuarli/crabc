/*
 * The first differential workload intentionally stays within the foundational
 * libc surface: string/memory functions, stdio, one deterministic errno
 * transition, and long-double results at the ends of the range. It emits no
 * process IDs, addresses, timestamps, or paths, so the runner can compare the
 * raw streams without semantic normalization.
 */
#include <errno.h>
#include <fenv.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#pragma STDC FENV_ACCESS ON

static int long_double_range(void) {
    volatile long double tiny = -16400.0L;
    volatile long double base = -31.999L;
    volatile long double odd = 20943.0L;
    long double result;

    feclearexcept(FE_ALL_EXCEPT);
    result = expl(tiny);
    if (result != 0 || signbit(result) || !fetestexcept(FE_UNDERFLOW))
        return 14;
    result = powl(base, odd);
    if (!isinf(result) || !signbit(result))
        return 15;
    result = powl(base, -odd);
    if (result != 0 || !signbit(result))
        return 16;
    result = powl(base, odd + 1);
    if (!isinf(result) || signbit(result))
        return 17;
    return 0;
}

int main(void) {
    char text[16];
    char *end;
    long value;
    int parse_errno;
    int range_status;

    memcpy(text, "crabc", 6);
    if (strlen(text) != 5 || strcmp(text, "crabc") != 0) {
        return 10;
    }
    if (memcmp(text, "crabc", 5) != 0) {
        return 11;
    }

    errno = 0;
    value = strtol("999999999999999999999999", &end, 10);
    parse_errno = errno;
    if (value != LONG_MAX || *end != '\0' || parse_errno != ERANGE) {
        return 12;
    }

    range_status = long_double_range();
    if (range_status != 0) {
        return range_status;
    }

    printf("foundational: errno=%d len=%d value-ok\n", parse_errno,
           (int)strlen(text));
    if (write(STDERR_FILENO, "foundational: stderr\n",
              sizeof("foundational: stderr\n") - 1) < 0) {
        return 13;
    }
    return 0;
}
