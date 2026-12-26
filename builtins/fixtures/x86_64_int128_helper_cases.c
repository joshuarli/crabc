/*
 * Value cases for the 128-bit integer helpers, one table per helper.
 *
 * x86_64_compiler_helper_aggregate_probe.c includes this file, so both of its
 * arms run every case: the candidate through the owned helpers and the
 * reference through ordinary C or the pinned compiler's own archive. Expected
 * results are written out here or follow from the operation's definition.
 * They never come from the helper under test.
 */
#define WORDS(high, low) (((u128)(high) << 64) | (u128)(low))
#define BIT(index) ((u128)1 << (index))
#define MAXIMUM ((i128)(BIT(127) - 1))
#define MINIMUM (-MAXIMUM - 1)
#define HIGH ((i128)1 << 100)
#define HIGH_DIVISOR (((i128)1 << 96) + 7)
#define COUNT(table) (sizeof(table) / sizeof((table)[0]))

struct shift_case { u128 value; int shift; u128 expected; };
struct count_case { u128 value; int leading; int trailing; int first_set; };
struct overflow_case { i128 left; i128 right; i128 expected; int overflow; };
struct division_case { i128 left; i128 right; i128 quotient; i128 remainder; };

/* A count outside 0 to 127 is not C. These entries pin the helpers' own rule:
 * a logical shift gives zero and an arithmetic shift gives the sign. */
#define LEFT_INPUT (BIT(63) + 1)
static const struct shift_case left_shifts[] = {
    {LEFT_INPUT, 0, LEFT_INPUT}, {LEFT_INPUT, 1, BIT(64) + 2}, {LEFT_INPUT, 63, BIT(126) + BIT(63)},
    {LEFT_INPUT, 64, BIT(127) + BIT(64)}, {LEFT_INPUT, 65, BIT(65)}, {LEFT_INPUT, 127, BIT(127)},
    {LEFT_INPUT, 128, 0}, {LEFT_INPUT, 129, 0}, {LEFT_INPUT, -1, 0},
};

#define RIGHT_INPUT (BIT(127) + BIT(64) + 1)
static const struct shift_case logical_right_shifts[] = {
    {RIGHT_INPUT, 0, RIGHT_INPUT}, {RIGHT_INPUT, 1, BIT(126) + BIT(63)}, {RIGHT_INPUT, 63, BIT(64) + 2},
    {RIGHT_INPUT, 64, BIT(63) + 1}, {RIGHT_INPUT, 65, BIT(62)}, {RIGHT_INPUT, 127, 1},
    {RIGHT_INPUT, 128, 0}, {RIGHT_INPUT, 129, 0}, {RIGHT_INPUT, -1, 0},
};

#define NEGATIVE_INPUT WORDS(0x8000000000000001UL, 1)
#define POSITIVE_INPUT WORDS(0, 0x8000000000000001UL)
#define ALL_ONES (~(u128)0)
static const struct shift_case arithmetic_right_shifts[] = {
    {NEGATIVE_INPUT, 0, NEGATIVE_INPUT}, {NEGATIVE_INPUT, 1, WORDS(0xc000000000000000UL, 0x8000000000000000UL)},
    {NEGATIVE_INPUT, 63, WORDS(~0UL, 2)}, {NEGATIVE_INPUT, 64, WORDS(~0UL, 0x8000000000000001UL)},
    {NEGATIVE_INPUT, 65, WORDS(~0UL, 0xc000000000000000UL)}, {NEGATIVE_INPUT, 127, ALL_ONES},
    {NEGATIVE_INPUT, 128, ALL_ONES}, {NEGATIVE_INPUT, 129, ALL_ONES}, {NEGATIVE_INPUT, -1, ALL_ONES},
    {POSITIVE_INPUT, 128, 0}, {POSITIVE_INPUT, 129, 0}, {POSITIVE_INPUT, -1, 0},
};

static const struct count_case bit_counts[] = {
    {0, 128, 128, 0}, {1, 127, 0, 1}, {WORDS(~0UL, 2), 0, 1, 2}, {WORDS(1, ~0UL), 63, 0, 1},
    {WORDS(1, BIT(63)), 63, 63, 64}, {WORDS(1, 0), 63, 64, 65}, {WORDS(2, 0), 62, 65, 66},
    {BIT(127), 0, 127, 128}, {BIT(126), 1, 126, 127}, {BIT(63), 64, 63, 64}, {BIT(62), 65, 62, 63},
};

static const struct overflow_case additions[] = {
    {HIGH, -19, HIGH - 19, 0}, {MAXIMUM, 1, MINIMUM, 1}, {MINIMUM, -1, MAXIMUM, 1},
    {MAXIMUM, MINIMUM, -1, 0}, {-HIGH, -5, -HIGH - 5, 0},
};
static const struct overflow_case subtractions[] = {
    {HIGH, 19, HIGH - 19, 0}, {MAXIMUM, -1, MINIMUM, 1}, {MINIMUM, 1, MAXIMUM, 1},
    {MINIMUM, MAXIMUM, 1, 1}, {MINIMUM, MINIMUM, 0, 0}, {-HIGH, -7, -HIGH + 7, 0},
};
static const struct overflow_case multiplications[] = {
    {HIGH, 9, HIGH * 9, 0}, {-HIGH, 7, -HIGH * 7, 0}, {MAXIMUM, 2, -2, 1},
    {MINIMUM, -1, MINIMUM, 1}, {MINIMUM, 1, MINIMUM, 0}, {-HIGH, -7, HIGH * 7, 0},
};

static const struct division_case signed_divisions[] = {
    {HIGH + 5, 16, (i128)1 << 96, 5}, {-HIGH - 5, 16, -((i128)1 << 96), -5},
    {HIGH + 5, -16, -((i128)1 << 96), 5}, {-HIGH - 5, -16, (i128)1 << 96, -5},
    {7, -3, -2, 1}, {-7, 3, -2, -1}, {-7, -3, 2, -1},
    {((i128)1 << 126) + ((i128)1 << 65) + 1, ((i128)1 << 64) + 1, ((i128)1 << 62) + 1, (i128)3 << 62},
    {MINIMUM, 1, MINIMUM, 0}, {MINIMUM, 2, -((i128)1 << 126), 0},
    {MINIMUM, 3, -(i128)WORDS(0x2aaaaaaaaaaaaaaaUL, 0xaaaaaaaaaaaaaaaaUL), -2},
    {MINIMUM + 1, -1, MAXIMUM, 0}, {MAXIMUM, -1, -MAXIMUM, 0},
    {HIGH_DIVISOR * 5 + 3, HIGH_DIVISOR, 5, 3}, {-(HIGH_DIVISOR * 5 + 3), -HIGH_DIVISOR, 5, -3},
    {HIGH_DIVISOR * 5 + 3, -HIGH_DIVISOR, -5, 3},
    {MINIMUM, HIGH_DIVISOR, -0x7fffffff, -(i128)WORDS(0xffffffffUL, 0xfffffffc80000007UL)},
    {MINIMUM, -HIGH_DIVISOR, 0x7fffffff, -(i128)WORDS(0xffffffffUL, 0xfffffffc80000007UL)},
    {MINIMUM, MINIMUM, 1, 0}, {MAXIMUM, MINIMUM, 0, MAXIMUM},
    {MINIMUM, ((i128)1 << 64) + 3, -0x7ffffffffffffffeL, -(i128)0x8000000000000006UL},
};

static int overflow_cases(const struct overflow_case *cases, unsigned long count,
                          i128 (*operation)(i128, i128, int *)) {
    for (unsigned long i = 0; i < count; ++i) {
        int overflow = -77;
        if (operation(cases[i].left, cases[i].right, &overflow) != cases[i].expected) return 1;
        if (overflow != cases[i].overflow) return 1;
    }
    return 0;
}

static int shift_cases(void) {
    for (unsigned long i = 0; i < COUNT(left_shifts); ++i)
        if (CALL_SHIFT(ashlti3)(left_shifts[i].value, left_shifts[i].shift) != left_shifts[i].expected) return 1;
    for (unsigned long i = 0; i < COUNT(logical_right_shifts); ++i)
        if (CALL_SHIFT(lshrti3)(logical_right_shifts[i].value, logical_right_shifts[i].shift)
            != logical_right_shifts[i].expected) return 2;
    for (unsigned long i = 0; i < COUNT(arithmetic_right_shifts); ++i)
        if (CALL_SHIFT(ashrti3)((i128)arithmetic_right_shifts[i].value, arithmetic_right_shifts[i].shift)
            != arithmetic_right_shifts[i].expected) return 3;
    return 0;
}

static int bit_count_cases(void) {
    for (unsigned long i = 0; i < COUNT(bit_counts); ++i) {
        if (CALL_COUNT(clzti2)(bit_counts[i].value) != bit_counts[i].leading) return 1;
        if (CALL_COUNT(ctzti2)(bit_counts[i].value) != bit_counts[i].trailing) return 2;
        if (CALL_COUNT(ffsti2)(bit_counts[i].value) != bit_counts[i].first_set) return 3;
    }
    return 0;
}

extern i128 __divti3(i128, i128);
extern i128 __modti3(i128, i128);

static int signed_division_cases(void) {
    for (unsigned long i = 0; i < COUNT(signed_divisions); ++i) {
        const struct division_case *row = &signed_divisions[i];
        /* The compiler has to lower these operators to its own helper calls. */
        volatile i128 left = row->left;
        volatile i128 right = row->right;
        i128 remainder = 17;
        if (left / right != row->quotient || left % right != row->remainder) return 1;
        if (CALL_BINARY(divmodti4)(row->left, row->right, &remainder) != row->quotient) return 2;
        if (remainder != row->remainder) return 2;
    }
    /* This quotient has no C value, so both arms call the helpers by name. */
    if (__divti3(MINIMUM, -1) != MINIMUM || __modti3(MINIMUM, -1) != 0) return 3;
    return 0;
}

/* One quotient and remainder satisfy these conditions, so no second
 * implementation is needed to know the right answer. */
static int unsigned_division_case(u128 numerator, u128 denominator) {
    u128 slot = ALL_ONES;
    u128 product;
    u128 quotient = CALL_BINARY(udivti3)(numerator, denominator);
    u128 remainder = CALL_BINARY(umodti3)(numerator, denominator);
    if (CALL_BINARY(udivmodti4)(numerator, denominator, &slot) != quotient || slot != remainder) return 1;
    if (CALL_BINARY(udivmodti4)(numerator, denominator, (u128 *)0) != quotient) return 1;
    if (__builtin_mul_overflow(quotient, denominator, &product)) return 1;
    return remainder >= denominator || product > numerator || numerator - product != remainder;
}

static unsigned long next_word(unsigned long *state) {
    *state ^= *state << 7;
    *state ^= *state >> 9;
    *state ^= *state << 8;
    return *state;
}

static int unsigned_division_cases(void) {
    static const u128 numerators[] = {
        0, 1, 2, ALL_ONES, ALL_ONES - 1, BIT(127), BIT(127) - 1, BIT(127) + 1,
        BIT(64) - 1, BIT(64), BIT(64) + 1, BIT(100) + 5,
        WORDS(0x8000000000000000UL, ~0UL), WORDS(0x5555555555555555UL, 0xaaaaaaaaaaaaaaaaUL),
    };
    static const u128 denominators[] = {
        1, 2, 3, 7, BIT(64) - 1, BIT(64), BIT(64) + 1, BIT(127) - 1, BIT(127), BIT(127) + 1, ALL_ONES,
        WORDS(0x8000000000000001UL, ~0UL), WORDS(0x5555555555555555UL, 0xaaaaaaaaaaaaaaa9UL),
    };
    unsigned long state = 0xa064000000000002UL;

    for (unsigned long i = 0; i < COUNT(numerators); ++i)
        for (unsigned long j = 0; j < COUNT(denominators); ++j)
            if (unsigned_division_case(numerators[i], denominators[j])) return 1;
    for (int i = 0; i < 128; ++i) {
        const u128 divisor = BIT(i);
        if (unsigned_division_case(ALL_ONES, divisor) || unsigned_division_case(divisor - 1, divisor)
            || unsigned_division_case(divisor, divisor) || unsigned_division_case(divisor + 1, divisor)) return 2;
    }
    for (int i = 0; i < 256; ++i) {
        const unsigned long numerator_high = next_word(&state);
        const unsigned long numerator_low = next_word(&state);
        const unsigned long denominator_high = next_word(&state);
        const unsigned long denominator_low = next_word(&state);
        if (unsigned_division_case(WORDS(numerator_high, numerator_low),
                                   WORDS(denominator_high, denominator_low) | 1)) return 3;
    }
    return 0;
}

/* Each failing group keeps its own exit status. */
static int crabc_x86_64_int128_helper_cases(void) {
    int status;
    if ((status = shift_cases()) != 0) return 100 + status;
    if ((status = bit_count_cases()) != 0) return 103 + status;
    if (overflow_cases(additions, COUNT(additions), CALL_ADDOTI4)) return 107;
    if (overflow_cases(subtractions, COUNT(subtractions), CALL_SUBOTI4)) return 108;
    if (overflow_cases(multiplications, COUNT(multiplications), CALL_MULOTI4)) return 109;
    if ((status = signed_division_cases()) != 0) return 109 + status;
    if ((status = unsigned_division_cases()) != 0) return 112 + status;
    return 0;
}

#undef WORDS
#undef BIT
#undef MAXIMUM
#undef MINIMUM
#undef HIGH
#undef HIGH_DIVISOR
#undef COUNT
#undef LEFT_INPUT
#undef RIGHT_INPUT
#undef NEGATIVE_INPUT
#undef POSITIVE_INPUT
#undef ALL_ONES
