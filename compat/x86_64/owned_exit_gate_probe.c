#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static _Atomic int entered, contender;
static char buffer[64];

static void handler(void)
{
    atomic_store(&entered, 1);
    while (!atomic_load(&contender)) sched_yield();
    for (int i = 0; i < 1000; ++i) sched_yield();
    if (write(1, "H", 1) != 1) _Exit(127);
}

static void *worker(void *unused)
{
    (void)unused;
    exit(42);
}

static void recursive(void) { exit(43); }

static int deny_gettid(void)
{
    enum {
        LOAD_SYSCALL = 0x20,
        EQUAL_IMMEDIATE = 0x15,
        RETURN_IMMEDIATE = 0x06,
        FILTER_MODE = 2,
        FILTER_ALLOW = 0x7fff0000U,
        FILTER_ERRNO = 0x00050000U,
    };
    struct filter_instruction {
        uint16_t code;
        uint8_t jump_true;
        uint8_t jump_false;
        uint32_t value;
    } instructions[] = {
        { LOAD_SYSCALL, 0, 0, 0 },
        { EQUAL_IMMEDIATE, 0, 1, SYS_gettid },
        { RETURN_IMMEDIATE, 0, 0, FILTER_ERRNO | EPERM },
        { RETURN_IMMEDIATE, 0, 0, FILTER_ALLOW },
    };
    struct {
        uint16_t length;
        struct filter_instruction *instructions;
    } program = { sizeof instructions / sizeof instructions[0], instructions };
    return prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) == 0 &&
        prctl(PR_SET_SECCOMP, (unsigned long)FILTER_MODE,
            (unsigned long)(uintptr_t)&program, 0UL, 0UL) == 0 &&
        syscall(SYS_gettid, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL) == -1 && errno == EPERM;
}

static void child(void)
{
    pthread_t thread;
    if (setvbuf(stdout, buffer, _IOFBF, sizeof buffer) || fputs("S", stdout) < 0 ||
        atexit(handler) || pthread_create(&thread, NULL, worker, NULL)) _Exit(127);
    while (!atomic_load(&entered)) sched_yield();
    atomic_store(&contender, 1);
    exit(42);
}

int main(void)
{
    for (int i = 0; i < 200; ++i) {
        int pipefd[2], status;
        char output[8];
        if (pipe(pipefd)) return 1;
        pid_t pid = fork();
        if (pid < 0) return 1;
        if (!pid) {
            close(pipefd[0]);
            if (dup2(pipefd[1], 1) < 0) _Exit(127);
            close(pipefd[1]);
            child();
        }
        close(pipefd[1]);
        ssize_t count = 0, n;
        while (count < (ssize_t)sizeof output && (n = read(pipefd[0], output + count, sizeof output - count)) > 0) count += n;
        close(pipefd[0]);
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 42 ||
            count != 2 || memcmp(output, "HS", 2)) {
            fprintf(stderr, "contention iteration %d: status=%d output bytes=%zd\n", i, status, count);
            return 1;
        }
    }
    int status;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        if (atexit(recursive)) _Exit(127);
        exit(42);
    }
    if (waitpid(pid, &status, 0) != pid || !WIFSIGNALED(status)) {
        fprintf(stderr, "recursive exit: status=%d, expected signal\n", status);
        return 1;
    }
    pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        if (!deny_gettid()) _Exit(127);
        exit(44);
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 44) {
        fprintf(stderr, "ordinary exit with gettid denied: status=%d\n", status);
        return 1;
    }
    puts("exit gate: contention, recursive signal, and syscall-free initial task identity PASS");
    return 0;
}
