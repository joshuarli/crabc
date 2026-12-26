/* Native Linux/x86-64 static SysV-semaphore control C ABI fixture.
 *
 * One project-header C body first runs through pinned musl 1.2.6 and then
 * through the selected freestanding crabc archive.  It specifies variadic
 * `semctl` alone: scalar and pointer unions for SETVAL/GETVAL/SETALL/GETALL/
 * IPC_STAT, the no-vararg GETPID/GETNCNT/GETZCNT/IPC_RMID forms, and the
 * unknown-command default.  The fixture creates its one-semaphore set with the
 * raw Linux semget syscall, because the SysV semaphore creation and operation
 * calls are not part of the selected surface.  It deliberately proves raw
 * Linux errno translation and that successes leave an unrelated errno value
 * intact.  It is not a complete SysV IPC family, semaphore operations,
 * multi-process synchronization, SEM_UNDO, IPC_SET, namespace permissions,
 * cancellation, CRT, loader, sysroot, or public x86 support.
 */

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__) || \
    !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this fixture requires native Linux/x86-64 little-endian LP64"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <errno.h>
#include <stdint.h>
#include <sys/ipc.h>
#include <sys/prctl.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <sys/types.h>

/* POSIX intentionally does not own this SysV extension.  Musl and the
 * project header advertise that fact with _SEM_SEMUN_UNDEFINED, leaving the
 * application to provide the ABI union needed for semctl's varargs call. */
union semun {
    int val;
    struct semid_ds *buf;
    unsigned short *array;
    struct seminfo *__buf;
};

#define CRABC_TYPE_IS(actual, expected) __builtin_types_compatible_p(actual, expected)

_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8,
    "x86 LP64 scalar widths");
_Static_assert(IPC_PRIVATE == 0 && IPC_RMID == 0 && IPC_NOWAIT == 04000,
    "Linux SysV IPC command and flag values");
_Static_assert(GETVAL == 12 && GETALL == 13 && SETVAL == 16 && SETALL == 17 &&
    SEM_UNDO == 0x1000,
    "Linux SysV semaphore command and flag values");
_Static_assert(SYS_semget == 64 && SYS_semctl == 66,
    "Linux x86-64 SysV semaphore syscall numbers");
_Static_assert(CRABC_TYPE_IS(__typeof__(&semctl), int (*)(int, int, int, ...)),
    "semctl declaration");

/* The test-only seccomp program below reads `struct seccomp_data` directly.
 * Keep its small BPF ABI private to this fixture: public seccomp headers and
 * a general prctl wrapper are not selected static-C surface.  On x86-64 the
 * kernel lays out the syscall number at byte 0 and args[3] at bytes 40..47.
 * Split the 64-bit fourth syscall argument into two BPF word loads so this
 * regression proves the complete Linux r10 word is zero, not merely its low
 * half. */
struct crabc_bpf_instruction {
    uint16_t code;
    uint8_t jump_true;
    uint8_t jump_false;
    uint32_t immediate;
};

struct crabc_bpf_program {
    uint16_t length;
    struct crabc_bpf_instruction *instructions;
};

enum {
    CRABC_BPF_LD = 0x00,
    CRABC_BPF_W = 0x00,
    CRABC_BPF_ABS = 0x20,
    CRABC_BPF_JMP = 0x05,
    CRABC_BPF_JEQ = 0x10,
    CRABC_BPF_K = 0x00,
    CRABC_BPF_RET = 0x06,
    CRABC_SECCOMP_SET_MODE_FILTER = 1,
    CRABC_SECCOMP_RET_ALLOW = 0x7fff0000U,
    CRABC_SECCOMP_RET_ERRNO = 0x00050000U,
    CRABC_SECCOMP_ARGUMENT_THREE_LOW = 40,
    CRABC_SECCOMP_ARGUMENT_THREE_HIGH = 44,
    CRABC_SECCOMP_BAD_ARGUMENT_ERRNO = EBADE,
    CRABC_UNKNOWN_SEMCTL_COMMAND = 0x5a,
};

#define CRABC_BPF_STATEMENT(instruction_code, value) \
    { (uint16_t)(instruction_code), 0, 0, (uint32_t)(value) }
#define CRABC_BPF_JUMP(instruction_code, value, yes, no) \
    { (uint16_t)(instruction_code), (uint8_t)(yes), (uint8_t)(no), \
      (uint32_t)(value) }

_Static_assert(sizeof(struct crabc_bpf_instruction) == 8,
    "Linux classic BPF instruction ABI");
_Static_assert(__builtin_offsetof(struct crabc_bpf_program, instructions) == 8,
    "Linux sock_fprog pointer ABI");

/* The fixed-arity assembly shim enters semctl with only the three C fixed
 * arguments, after overwriting the otherwise-unspecified rcx vararg slot
 * with a nonzero sentinel.  It is linked into the musl reference as well as
 * the freestanding static candidate. */
extern int crabc_x86_64_semctl_poisoned_default_call(
    int semaphore_id, int semaphore_number, int command);

static int semaphore_id = -1;

static long crabc_x86_64_raw_syscall3(long number, long argument_one,
    long argument_two, long argument_three)
{
    long result;

    __asm__ volatile (
        "syscall"
        : "=a"(result)
        : "a"(number), "D"(argument_one), "S"(argument_two),
          "d"(argument_three)
        : "rcx", "r11", "memory");
    return result;
}

static long crabc_x86_64_raw_syscall5(long number, long argument_one,
    long argument_two, long argument_three, long argument_four,
    long argument_five)
{
    long result;
    register long linux_argument_four __asm__("r10") = argument_four;
    register long linux_argument_five __asm__("r8") = argument_five;

    __asm__ volatile (
        "syscall"
        : "=a"(result)
        : "a"(number), "D"(argument_one), "S"(argument_two),
          "d"(argument_three), "r"(linux_argument_four),
          "r"(linux_argument_five)
        : "rcx", "r11", "memory");
    return result;
}

static int install_semctl_argument_three_zero_filter(void)
{
    /* Permit all ordinary execution.  For semctl alone, reject a nonzero
     * fourth Linux argument with EBADE rather than allowing the kernel's
     * normal EINVAL for this fixture's intentionally unknown command.  Thus
     * an EINVAL below proves the BPF saw r10=0 after a poisoned C rcx. */
    struct crabc_bpf_instruction filter[] = {
        CRABC_BPF_STATEMENT(CRABC_BPF_LD | CRABC_BPF_W | CRABC_BPF_ABS, 0),
        CRABC_BPF_JUMP(CRABC_BPF_JMP | CRABC_BPF_JEQ | CRABC_BPF_K,
            SYS_semctl, 0, 6),
        CRABC_BPF_STATEMENT(CRABC_BPF_LD | CRABC_BPF_W | CRABC_BPF_ABS,
            CRABC_SECCOMP_ARGUMENT_THREE_LOW),
        CRABC_BPF_JUMP(CRABC_BPF_JMP | CRABC_BPF_JEQ | CRABC_BPF_K, 0, 0, 3),
        CRABC_BPF_STATEMENT(CRABC_BPF_LD | CRABC_BPF_W | CRABC_BPF_ABS,
            CRABC_SECCOMP_ARGUMENT_THREE_HIGH),
        CRABC_BPF_JUMP(CRABC_BPF_JMP | CRABC_BPF_JEQ | CRABC_BPF_K, 0, 0, 1),
        CRABC_BPF_STATEMENT(CRABC_BPF_RET | CRABC_BPF_K,
            CRABC_SECCOMP_RET_ALLOW),
        CRABC_BPF_STATEMENT(CRABC_BPF_RET | CRABC_BPF_K,
            CRABC_SECCOMP_RET_ERRNO | CRABC_SECCOMP_BAD_ARGUMENT_ERRNO),
        CRABC_BPF_STATEMENT(CRABC_BPF_RET | CRABC_BPF_K,
            CRABC_SECCOMP_RET_ALLOW),
    };
    struct crabc_bpf_program program = {
        .length = (uint16_t)(sizeof(filter) / sizeof(filter[0])),
        .instructions = filter,
    };

    if (crabc_x86_64_raw_syscall5(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0,
            0) != 0)
        return -1;
    if (crabc_x86_64_raw_syscall3(SYS_seccomp,
            CRABC_SECCOMP_SET_MODE_FILTER, 0, (long)(uintptr_t)&program) != 0)
        return -1;
    return 0;
}

static void remove_semaphore_if_live(void)
{
    if (semaphore_id >= 0) {
        (void)semctl(semaphore_id, 0, IPC_RMID);
        semaphore_id = -1;
    }
}

static int fail_after_cleanup(int status)
{
    remove_semaphore_if_live();
    return status;
}

int crabc_x86_64_sysv_semaphore_probe(void)
{
    struct semid_ds status = { 0 };
    union semun argument;
    unsigned short values[1] = { 0 };
    long created;
    int removed_id;

    /* Create the set directly through Linux; the library under test owns only
     * the control call. */
    created = crabc_x86_64_raw_syscall3(SYS_semget, IPC_PRIVATE, 1, 0600);
    if (created < 0)
        return 12;
    semaphore_id = (int)created;

    /* No process has set the semaphore yet. */
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETPID) != 0 || errno != E2BIG)
        return fail_after_cleanup(11);
    argument.val = 0;
    errno = E2BIG;
    if (semctl(semaphore_id, 0, SETVAL, argument) != 0 || errno != E2BIG)
        return fail_after_cleanup(13);
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETVAL) != 0 || errno != E2BIG)
        return fail_after_cleanup(14);

    argument.buf = &status;
    errno = E2BIG;
    if (semctl(semaphore_id, 0, IPC_STAT, argument) != 0 ||
        status.sem_nsems != 1 || errno != E2BIG)
        return fail_after_cleanup(15);

    argument.val = 7;
    errno = E2BIG;
    if (semctl(semaphore_id, 0, SETVAL, argument) != 0 || errno != E2BIG)
        return fail_after_cleanup(16);
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETVAL) != 7 || errno != E2BIG)
        return fail_after_cleanup(17);

    /* Linux records the process that ran SETVAL. Nothing waits for the
     * semaphore, so the other two no-vararg queries return zero. */
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETPID) !=
            crabc_x86_64_raw_syscall3(SYS_getpid, 0, 0, 0) || errno != E2BIG)
        return fail_after_cleanup(18);
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETNCNT) != 0 || errno != E2BIG)
        return fail_after_cleanup(19);
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETZCNT) != 0 || errno != E2BIG)
        return fail_after_cleanup(20);

    values[0] = 1;
    argument.array = values;
    errno = E2BIG;
    if (semctl(semaphore_id, 0, SETALL, argument) != 0 || errno != E2BIG)
        return fail_after_cleanup(21);
    values[0] = 0xa5a5;
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETALL, argument) != 0 || values[0] != 1 ||
        errno != E2BIG)
        return fail_after_cleanup(22);
    errno = E2BIG;
    if (semctl(semaphore_id, 0, GETVAL) != 1 || errno != E2BIG)
        return fail_after_cleanup(23);

    /* A semaphore index beyond the set is rejected by the kernel and its raw
     * errno reaches the caller. */
    errno = 0;
    if (semctl(semaphore_id, 1, GETVAL) != -1 || errno != EINVAL)
        return fail_after_cleanup(24);

    /* Explicitly remove the set and then exercise the stale ID.  Clear the
     * cleanup state first so every failure path remains idempotent. */
    removed_id = semaphore_id;
    errno = E2BIG;
    if (semctl(removed_id, 0, IPC_RMID) != 0 || errno != E2BIG)
        return fail_after_cleanup(26);
    semaphore_id = -1;
    errno = 0;
    if (semctl(removed_id, 0, GETVAL) != -1 || errno != EINVAL)
        return 27;

    /* This final call has no fourth C argument.  The assembly shim poisons
     * its otherwise-unspecified rcx slot, then the test-only BPF filter
     * allows the unknown command only when the actual fourth Linux syscall
     * word (r10) is fully zero.  A broken default path yields EBADE from the
     * filter; the allowed kernel path yields its normal EINVAL. */
    if (install_semctl_argument_three_zero_filter() != 0)
        return 28;
    errno = 0;
    if (crabc_x86_64_semctl_poisoned_default_call(removed_id, 0,
            CRABC_UNKNOWN_SEMCTL_COMMAND) != -1 || errno != EINVAL)
        return 29;
    return 0;
}

#ifndef CRABC_SYSV_SEMAPHORE_FREESTANDING
int main(void)
{
    return crabc_x86_64_sysv_semaphore_probe();
}
#endif
