/* The compiler's atomic operations on every width, alone and from four
   threads. GCC may turn each one into a call of a helper such as
   __aarch64_ldadd4_sync, so a program that links has them all. */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

enum { THREADS = 4, ROUNDS = 20000 };

#define SHOW(name, value) printf("%s %llx\n", name, (unsigned long long)(value))

#define ORDERED(type, order) do { \
    type value = 0x35, old = 0x35; \
    SHOW("cas " #type " " #order, __atomic_compare_exchange_n(&value, &old, 0x7a, 0, order, __ATOMIC_RELAXED)); \
    SHOW("cas again", __atomic_compare_exchange_n(&value, &old, 1, 0, order, __ATOMIC_RELAXED)); \
    SHOW("old", old); \
    SHOW("add", __atomic_fetch_add(&value, 0x13, order)); \
    SHOW("sub", __atomic_fetch_sub(&value, 0x21, order)); \
    SHOW("and", __atomic_fetch_and(&value, 0x5f, order)); \
    SHOW("or", __atomic_fetch_or(&value, 0x81, order)); \
    SHOW("xor", __atomic_fetch_xor(&value, 0x3c, order)); \
    SHOW("swap", __atomic_exchange_n(&value, 9, order)); \
    SHOW("left", value); \
} while (0)

#define WIDTH(type) \
static type total_##type; \
static void *count_##type(void *unused) \
{ \
    for (int i = 0; i < ROUNDS; i++) { \
        __sync_fetch_and_add(&total_##type, 1); \
        type seen = __atomic_load_n(&total_##type, __ATOMIC_RELAXED); \
        while (!__sync_bool_compare_and_swap(&total_##type, seen, (type)(seen + 2))) \
            seen = __atomic_load_n(&total_##type, __ATOMIC_RELAXED); \
    } \
    return unused; \
} \
static void width_##type(void) \
{ \
    type value = 0x35; \
    pthread_t threads[THREADS]; \
    SHOW("sync cas " #type, __sync_val_compare_and_swap(&value, 0x35, 0x7a)); \
    SHOW("sync cas again", __sync_bool_compare_and_swap(&value, 0x35, 1)); \
    SHOW("sync add", __sync_fetch_and_add(&value, 0x13)); \
    SHOW("sync sub", __sync_sub_and_fetch(&value, 0x21)); \
    SHOW("sync and", __sync_fetch_and_and(&value, 0x5f)); \
    SHOW("sync or", __sync_or_and_fetch(&value, 0x81)); \
    SHOW("sync xor", __sync_fetch_and_xor(&value, 0x3c)); \
    SHOW("sync set", __sync_lock_test_and_set(&value, 9)); \
    __sync_lock_release(&value); \
    SHOW("sync left", value); \
    ORDERED(type, __ATOMIC_RELAXED); \
    ORDERED(type, __ATOMIC_ACQUIRE); \
    ORDERED(type, __ATOMIC_RELEASE); \
    ORDERED(type, __ATOMIC_ACQ_REL); \
    ORDERED(type, __ATOMIC_SEQ_CST); \
    for (int i = 0; i < THREADS; i++) \
        if (pthread_create(&threads[i], 0, count_##type, 0)) puts("no thread"); \
    for (int i = 0; i < THREADS; i++) pthread_join(threads[i], 0); \
    SHOW("counted", total_##type); \
}

WIDTH(uint8_t)
WIDTH(uint16_t)
WIDTH(uint32_t)
WIDTH(uint64_t)

int main(void)
{
    __sync_synchronize();
    width_uint8_t();
    width_uint16_t();
    width_uint32_t();
    width_uint64_t();
    return 0;
}
