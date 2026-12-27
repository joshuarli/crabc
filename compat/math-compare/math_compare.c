/* Print what each math function answers to random and special arguments in
 * round-to-nearest. run.sh builds this once with Crabc and once with the pinned
 * musl, and both must print the same. All NaNs print alike, and exception flags
 * are left out: C leaves most of them open. */
#define _GNU_SOURCE
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { ROUNDS = 1500 };

static uint64_t state = 1;

static uint64_t next(void)
{
    uint64_t z = (state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static unsigned below(unsigned limit) { return (unsigned)(next() >> 33) % limit; }

/* A number of either sign: any exponent, an exponent near zero, a power of
 * two, a multiple of one half, or a special value. */
static long double argument(int lowest, int highest)
{
    static const long double special[] = { 0, 1, INFINITY, NAN, 0.5L, 2, 3, DBL_MAX, DBL_MIN,
        FLT_MAX, FLT_MIN, 0x1p-1074L, 0x1p-149L, 0x1.921fb54442d18p0L, 0x1p52L, 0x1p23L };
    long double value = 1 + (long double)(next() >> 1) * 0x1p-63L;
    switch (below(6)) {
    case 0: value = ldexpl(value, lowest + (int)below((unsigned)(highest - lowest))); break;
    case 1: case 2: value = ldexpl(value, (int)below(40) - 20); break;
    case 3: value = ldexpl(1, (int)below(60) - 30); break;
    case 4: value = below(400) * 0.5L; break;
    default: value = special[below(sizeof special / sizeof *special)];
    }
    return below(2) ? -value : value;
}

static void show(const void *bytes, size_t size, int nan)
{
    const unsigned char *byte = bytes;
    if (nan) { fputs(" nan", stdout); return; }
    putchar(' ');
    while (size--) printf("%02x", byte[size]);
}

/* An x87 long double has 10 bytes, and its padding holds anything. */
#define BYTES(value) (LDBL_MANT_DIG == 64 && sizeof(value) == sizeof(long double) ? 10 : sizeof(value))
#define SHOW(value) show(&(value), BYTES(value), isnan(value))

#define ONE(type, name) do { type x = (type)argument(LOW(type), HIGH(type)), y = name(x); \
    fputs(#name, stdout); SHOW(x); SHOW(y); putchar('\n'); } while (0);
#define TWO(type, name) do { type x = (type)argument(LOW(type), HIGH(type)), \
    z = (type)argument(LOW(type), HIGH(type)), y = name(x, z); \
    fputs(#name, stdout); SHOW(x); SHOW(z); SHOW(y); putchar('\n'); } while (0);
#define LOW(type) (sizeof(type) == 4 ? -150 : sizeof(type) == 8 ? -1080 : -16450)
#define HIGH(type) (sizeof(type) == 4 ? 128 : sizeof(type) == 8 ? 1024 : 16384)

#define ALL_ONE(F) F(acos) F(acosh) F(asin) F(asinh) F(atan) F(atanh) F(cbrt) F(ceil) F(cos) \
    F(cosh) F(erf) F(erfc) F(exp) F(exp10) F(exp2) F(expm1) F(fabs) F(floor) F(lgamma) F(log) \
    F(log10) F(log1p) F(log2) F(logb) F(nearbyint) F(rint) F(round) F(sin) F(sinh) F(sqrt) \
    F(tan) F(tanh) F(tgamma) F(trunc)
#define ALL_TWO(F) F(atan2) F(copysign) F(fdim) F(fmax) F(fmin) F(fmod) F(hypot) F(nextafter) \
    F(pow) F(remainder)

#define ONES(name) ONE(double, name) ONE(float, name##f) ONE(long double, name##l)
#define TWOS(name) TWO(double, name) TWO(float, name##f) TWO(long double, name##l)

int main(void)
{
    for (int count = 0; count != ROUNDS; ++count) {
        ALL_ONE(ONES)
        ALL_TWO(TWOS)
        ONE(double, j0) ONE(double, j1) ONE(double, y0) ONE(double, y1)
        ONE(float, j0f) ONE(float, j1f) ONE(float, y0f) ONE(float, y1f)
    }
    return ferror(stdout) || fflush(stdout);
}
