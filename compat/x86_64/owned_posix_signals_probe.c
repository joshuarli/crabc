#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "owned_cancellation_proc_witness.h"

/* Residual process.signal evidence. The frozen helper/reporting spellings
 * remain owned by owned_signal_helpers_probe.c; the `waits` scenario owns the
 * three wait APIs' results, while their cancellation behavior stays in
 * owned_signal_wait_cancellation_probe.c. */
#define CHECK(x) do { if (!(x)) { dprintf(2,"signal-full:%d errno=%d\n",__LINE__,errno); _exit(1); } } while (0)
#define OBS(x) do { errno=90; long result=(x); int error=errno; printf("%s: result=%ld errno=%d\n",#x,result,error); } while (0)
static unsigned long word(const sigset_t *set) { unsigned long value; memcpy(&value,set,sizeof value); return value; }
static void tail(const sigset_t *set, unsigned char byte) {
    const unsigned char *bytes=(const unsigned char *)set;
    for (size_t i=sizeof(unsigned long); i<sizeof *set; i++) CHECK(bytes[i]==byte);
}
static void action_tail(const struct sigaction *action, unsigned char byte) {
    const unsigned char *bytes=(const unsigned char *)action;
    CHECK(sizeof *action==152);
    for (size_t i=16;i<136;i++) CHECK(bytes[i]==byte);
    for (size_t i=140;i<sizeof *action;i++) CHECK(bytes[i]==byte);
}
static void empty(sigset_t *set) { memset(set,0,sizeof *set); CHECK(!sigemptyset(set)); }
static void block_pair(void) {
    sigset_t set; empty(&set); CHECK(!sigaddset(&set,SIGUSR1)); CHECK(!sigaddset(&set,SIGUSR2));
    CHECK(!sigprocmask(SIG_SETMASK,&set,NULL));
}
static void sets(void) {
    sigset_t left,right,out;
    memset(&left,0xa5,sizeof left); OBS(sigemptyset(&left)); tail(&left,0xa5); CHECK(word(&left)==0);
    OBS(sigisemptyset(&left)); OBS(sigaddset(&left,SIGUSR1)); OBS(sigaddset(&left,64));
    OBS(sigismember(&left,SIGUSR1)); OBS(sigismember(&left,SIGUSR2)); OBS(sigisemptyset(&left));
    tail(&left,0xa5); CHECK(word(&left)==((1UL<<(SIGUSR1-1))|(1UL<<63)));
    memset(&right,0x5a,sizeof right); OBS(sigfillset(&right)); tail(&right,0x5a);
    CHECK(word(&right)==0xfffffffc7fffffffUL);
    memset(&out,0x37,sizeof out); OBS(sigandset(&out,&left,&right)); tail(&out,0x37); CHECK(word(&out)==word(&left));
    OBS(sigdelset(&right,SIGUSR1)); OBS(sigandset(&left,&left,&right)); CHECK(word(&left)==(1UL<<63));
    OBS(sigorset(&left,&right,&left)); CHECK(word(&left)==word(&right)); tail(&left,0xa5);
    OBS(sigorset(&out,&out,&out)); tail(&out,0x37);
    const int invalid[]={-1,0,32,33,34,65};
    for (size_t i=0;i<sizeof invalid/sizeof *invalid;i++) {
        int signal_number=invalid[i]; sigset_t before=left;
        printf("signal-number=%d\n",signal_number);
        OBS(sigaddset(&left,signal_number)); CHECK(!memcmp(&left,&before,sizeof left));
        OBS(sigdelset(&left,signal_number)); CHECK(!memcmp(&left,&before,sizeof left));
        OBS(sigismember(&left,signal_number));
    }
    OBS(__libc_current_sigrtmin()); OBS(__libc_current_sigrtmax());
    CHECK(SIGRTMIN==35 && SIGRTMAX==64);
}
static volatile sig_atomic_t calls;
static void handler(int signal_number) { if (signal_number==SIGUSR1) calls++; }
static unsigned long internal_thread_signals(void) {
    const unsigned long mask=(1UL<<(33-1))|(1UL<<(34-1));
    unsigned long current=0;
    CHECK(!syscall(SYS_rt_sigprocmask,SIG_SETMASK,NULL,&current,sizeof current));
    return current&mask;
}
static void block_internal_thread_signals(void) {
    const unsigned long mask=(1UL<<(33-1))|(1UL<<(34-1));
    CHECK(!syscall(SYS_rt_sigprocmask,SIG_BLOCK,&mask,NULL,sizeof mask));
    CHECK(internal_thread_signals()==mask);
}
static void initial_handler_unmasks_internal_signals(void) {
    block_internal_thread_signals();
    struct sigaction action={0}; action.sa_handler=handler;
    CHECK(!sigemptyset(&action.sa_mask));
    errno=90; int result=sigaction(SIGUSR1,&action,NULL),error=errno;
    printf("first-handler-internal-mask: result=%d errno=%d remaining=%lu\n",result,error,internal_thread_signals());
    CHECK(!result && !internal_thread_signals());
}
static void *idle_thread(void *unused) { return unused; }
static void threaded_handler_preserves_internal_mask(void) {
    pthread_t thread; CHECK(!pthread_create(&thread,NULL,idle_thread,NULL));
    CHECK(!pthread_join(thread,NULL));
    block_internal_thread_signals();
    struct sigaction action={0}; action.sa_handler=handler;
    CHECK(!sigemptyset(&action.sa_mask));
    errno=90; int result=sigaction(SIGUSR1,&action,NULL),error=errno;
    printf("threaded-first-handler-internal-mask: result=%d errno=%d remaining=%lu\n",result,error,internal_thread_signals());
    CHECK(!result && internal_thread_signals()==((1UL<<(33-1))|(1UL<<(34-1))));
}
/* SIGABRT's disposition has a lock that fork, spawn and abort share. Nobody
 * else waits for it, so the child, which dies at its first futex call, lives. */
static void abort_action_without_wake(void) {
    pid_t child=fork(); CHECK(child>=0);
    if (!child) {
        /* Linux 5.10 seccomp/filter UAPI, local to this fixture. */
        struct instruction { unsigned short code; unsigned char yes,no; unsigned int value; };
        struct program { unsigned short length; struct instruction *instructions; };
        struct instruction instructions[]={{0x20,0,0,0},{0x15,0,1,SYS_futex},
            {0x06,0,0,0x80000000},{0x06,0,0,0x7fff0000}};
        struct program filter={sizeof instructions/sizeof *instructions,instructions};
        if (syscall(SYS_prctl,PR_SET_NO_NEW_PRIVS,1L,0L,0L,0L) || syscall(SYS_seccomp,1L,0L,&filter)) _exit(2);
        struct sigaction ignore={.sa_handler=SIG_IGN},old;
        if (sigaction(SIGABRT,&ignore,NULL) || sigaction(SIGABRT,NULL,&old) || old.sa_handler!=SIG_IGN) _exit(3);
        _exit(0);
    }
    int status; CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
}
static void actions_masks(void) {
    abort_action_without_wake();
    errno=90; void (*old)(int)=signal(SIGUSR1,handler); int error=errno;
    printf("signal: previous-default=%d errno=%d\n",old==SIG_DFL,error); CHECK(old==SIG_DFL);
    struct sigaction action,queried; memset(&action,0,sizeof action);
    memset(&queried,0xa5,sizeof queried);
    OBS(sigaction(SIGUSR1,NULL,&queried));
    CHECK(queried.sa_handler==handler && (queried.sa_flags&SA_RESTART)); action_tail(&queried,0xa5);
    puts("sigaction-partial-output=preserved");
    memcpy(&action,&queried,sizeof action);
    OBS(raise(SIGUSR1)); CHECK(calls==1);
    CHECK(!sigaddset(&action.sa_mask,SIGUSR2)); action.sa_flags|=SA_NODEFER;
    OBS(sigaction(SIGUSR1,&action,NULL));
    OBS(siginterrupt(SIGUSR1,1)); OBS(sigaction(SIGUSR1,NULL,&queried));
    CHECK(queried.sa_handler==handler && (queried.sa_flags&SA_NODEFER) && !(queried.sa_flags&SA_RESTART) && sigismember(&queried.sa_mask,SIGUSR2));
    OBS(siginterrupt(SIGUSR1,0)); OBS(sigaction(SIGUSR1,NULL,&queried)); CHECK(queried.sa_flags&SA_RESTART);
    const int invalid[]={0,32,33,34,65,SIGKILL,SIGSTOP};
    for (size_t i=0;i<sizeof invalid/sizeof *invalid;i++) {
        int signal_number=invalid[i]; printf("action-number=%d\n",signal_number);
        OBS(sigaction(signal_number,&action,NULL));
    }
    sigset_t set,before,after; empty(&set); memset(&before,0xa5,sizeof before);
    OBS(sigprocmask(SIG_SETMASK,&set,&before)); tail(&before,0xa5);
    OBS(sigprocmask(123,&set,NULL)); OBS(sigprocmask(123,NULL,&before)); tail(&before,0xa5);
    CHECK(!sigfillset(&set)); memset(&after,0x5a,sizeof after);
    OBS(sigprocmask(SIG_BLOCK,&set,NULL)); OBS(sigprocmask(SIG_SETMASK,NULL,&after)); tail(&after,0x5a);
    CHECK(word(&after)==(word(&set)&~((1UL<<(SIGKILL-1))|(1UL<<(SIGSTOP-1)))));
    OBS(sigprocmask(SIG_UNBLOCK,&set,NULL)); OBS(sigprocmask(SIG_SETMASK,NULL,&after)); CHECK(word(&after)==0);
    block_pair(); OBS(raise(SIGUSR1)); CHECK(calls==1);
    memset(&after,0x37,sizeof after); OBS(sigpending(&after)); tail(&after,0x37); CHECK(sigismember(&after,SIGUSR1));
    empty(&set); OBS(sigprocmask(SIG_SETMASK,&set,NULL)); CHECK(calls==2);
    OBS(sigpending(&after)); CHECK(!sigismember(&after,SIGUSR1));
}
static void queue_delivery(void) {
    sigset_t set; empty(&set); CHECK(!sigaddset(&set,SIGRTMIN)); CHECK(!sigaddset(&set,SIGRTMAX));
    CHECK(!sigprocmask(SIG_SETMASK,&set,NULL));
    union sigval value={.sival_int=111}; OBS(sigqueue(getpid(),SIGRTMIN,value));
    value.sival_int=222; OBS(sigqueue(getpid(),SIGRTMIN,value));
    value.sival_int=333; OBS(sigqueue(getpid(),SIGRTMAX,value));
    sigset_t pending; empty(&pending); OBS(sigpending(&pending)); CHECK(sigismember(&pending,SIGRTMIN) && sigismember(&pending,SIGRTMAX));
    for (int i=0;i<3;i++) {
        siginfo_t info; memset(&info,0x5a,sizeof info); struct timespec zero={0,0};
        errno=90; int result=sigtimedwait(&set,&info,&zero),error=errno;
        printf("queued: result=%d errno=%d signal=%d code=%d sender=%d uid=%d value=%d\n",result,error,info.si_signo,info.si_code,info.si_pid==getpid(),info.si_uid==getuid(),info.si_value.sival_int);
        CHECK(result==(i==2?SIGRTMAX:SIGRTMIN) && info.si_code==SI_QUEUE && info.si_pid==getpid() && info.si_uid==getuid() && info.si_value.sival_int==(i+1)*111);
    }
    struct timespec zero={0,0}; OBS(sigtimedwait(&set,NULL,&zero));
    OBS(sigqueue(getpid(),65,value)); OBS(kill(getpid(),65)); OBS(killpg(-1,0)); OBS(kill(getpid(),0));
    int channel[2]; CHECK(!pipe(channel)); pid_t parent=getpid(),child=fork(); CHECK(child>=0);
    if (!child) {
        CHECK(!close(channel[0]) && setsid()==getpid()); alarm(5);
        empty(&set); CHECK(!sigaddset(&set,SIGUSR1) && !sigprocmask(SIG_SETMASK,&set,NULL));
        CHECK(write(channel[1],"R",1)==1 && !close(channel[1]));
        siginfo_t info; errno=90; int result=sigwaitinfo(&set,&info),error=errno;
        printf("group-delivery: result=%d errno=%d code=%d parent=%d\n",result,error,info.si_code,info.si_pid==parent);
        CHECK(result==SIGUSR1 && info.si_code==SI_USER && info.si_pid==parent); _exit(0);
    }
    CHECK(!close(channel[1])); char ready; CHECK(read(channel[0],&ready,1)==1 && ready=='R' && !close(channel[0]));
    errno=90; int result=killpg(child,SIGUSR1),error=errno,status;
    CHECK(waitpid(child,&status,0)==child); printf("killpg: result=%d errno=%d child-status=%d\n",result,error,status); CHECK(!result && status==0);
}
static void suspend_delivery(void) {
    CHECK(signal(SIGUSR1,handler)!=SIG_ERR); block_pair(); CHECK(!raise(SIGUSR1));
    OBS(sigpause(SIGUSR1)); CHECK(calls==1);
    sigset_t mask; empty(&mask); CHECK(!sigprocmask(SIG_SETMASK,NULL,&mask));
    CHECK(sigismember(&mask,SIGUSR1) && sigismember(&mask,SIGUSR2));
    CHECK(!raise(SIGUSR1)); CHECK(!sigdelset(&mask,SIGUSR1)); OBS(sigsuspend(&mask)); CHECK(calls==2);
    CHECK(!sigprocmask(SIG_SETMASK,NULL,&mask)); CHECK(sigismember(&mask,SIGUSR1) && sigismember(&mask,SIGUSR2));
    const int invalid[]={0,32,33,34,65};
    for (size_t i=0;i<sizeof invalid/sizeof *invalid;i++) { int signal_number=invalid[i]; printf("pause-number=%d\n",signal_number); OBS(sigpause(signal_number)); }
}
struct cancel_state { int pause,pending,disabled; _Atomic int tid,returned,cleanup; int result,error,mask1,mask2; };
static void cleanup_suspend(void *opaque) {
    struct cancel_state *state=opaque; sigset_t mask; empty(&mask); CHECK(!pthread_sigmask(SIG_SETMASK,NULL,&mask));
    state->mask1=sigismember(&mask,SIGUSR1); state->mask2=sigismember(&mask,SIGUSR2); atomic_store(&state->cleanup,1);
}
static void *suspend_worker(void *opaque) {
    struct cancel_state *state=opaque; block_pair(); sigset_t temporary; empty(&temporary); CHECK(!sigaddset(&temporary,SIGUSR2));
    CHECK(!pthread_setcancelstate(state->disabled?PTHREAD_CANCEL_DISABLE:PTHREAD_CANCEL_ENABLE,NULL));
    pthread_cleanup_push(cleanup_suspend,state);
    if (state->pending) { CHECK(!raise(SIGUSR1)); CHECK(!pthread_cancel(pthread_self())); }
    errno=90; atomic_store(&state->tid,(int)syscall(SYS_gettid));
    state->result=state->pause?sigpause(SIGUSR1):sigsuspend(&temporary); state->error=errno; atomic_store(&state->returned,1);
    CHECK(!pthread_setcancelstate(PTHREAD_CANCEL_ENABLE,NULL)); pthread_testcancel();
    pthread_cleanup_pop(1);
    return NULL;
}
static void witness_suspend(struct cancel_state *state) {
    const struct timespec delay={0,1000000};
    for (int attempt=0;attempt<2000;attempt++) {
        int tid=atomic_load(&state->tid);
        if (tid) {
            char path[96],buffer[128]; snprintf(path,sizeof path,"/proc/self/task/%d/syscall",tid);
            int fd=owned_cancellation_open_proc(path); CHECK(fd>=0); ssize_t count=read(fd,buffer,sizeof buffer-1); CHECK(!close(fd));
            if (count>0) { buffer[count]=0; long number=-1; if (sscanf(buffer,"%ld",&number)==1 && number==SYS_rt_sigsuspend) return; }
        }
        CHECK(!atomic_load(&state->returned)); CHECK(!nanosleep(&delay,NULL));
    }
    CHECK(0);
}
static void suspend_cancellation(int pause) {
    CHECK(signal(SIGUSR1,handler)!=SIG_ERR);
    for (int kind=0;kind<3;kind++) {
        struct cancel_state state={.pause=pause,.pending=kind!=2,.disabled=kind==1}; pthread_t thread;
        CHECK(!pthread_create(&thread,NULL,suspend_worker,&state));
        if (!state.pending) { witness_suspend(&state); CHECK(!pthread_cancel(thread)); }
        void *result; CHECK(!pthread_join(thread,&result));
        printf("suspend-cancel: pause=%d kind=%d canceled=%d returned=%d cleanup=%d mask=%d,%d result=%d errno=%d\n",pause,kind,result==PTHREAD_CANCELED,atomic_load(&state.returned),atomic_load(&state.cleanup),state.mask1,state.mask2,state.result,state.error);
        CHECK(result==PTHREAD_CANCELED && atomic_load(&state.cleanup));
    }
}
static void deny_futex_interrupt(void) {
    struct instruction { unsigned short code; unsigned char yes,no; unsigned value; };
    struct program { unsigned short count; struct instruction *instructions; };
    struct instruction instructions[]={{0x20,0,0,0},{0x15,0,1,SYS_futex},{0x06,0,0,0x00050000|EINTR},{0x06,0,0,0x7fff0000}};
    struct program program={sizeof instructions/sizeof *instructions,instructions};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)); CHECK(!syscall(SYS_seccomp,1,0,&program));
}
static void interrupt_bookkeeping(void) {
    CHECK(signal(SIGUSR1,handler)!=SIG_ERR); OBS(siginterrupt(SIGUSR1,1));
    sem_t semaphore; CHECK(!sem_init(&semaphore,0,0)); deny_futex_interrupt();
    struct timespec deadline; CHECK(!clock_gettime(CLOCK_REALTIME,&deadline)); deadline.tv_sec++;
    OBS(sem_timedwait(&semaphore,&deadline)); CHECK(!sem_destroy(&semaphore));
}
static unsigned char alternate[65536] __attribute__((aligned(16)));
static volatile sig_atomic_t on_alternate,onstack_flag,disable_result,disable_error;
static void alternate_handler(int signal_number) {
    (void)signal_number; volatile unsigned char local; uintptr_t address=(uintptr_t)&local;
    on_alternate=address>=(uintptr_t)alternate && address<(uintptr_t)alternate+sizeof alternate;
    stack_t current; CHECK(!sigaltstack(NULL,&current)); onstack_flag=!!(current.ss_flags&SS_ONSTACK);
    stack_t disabled={.ss_flags=SS_DISABLE}; errno=90; disable_result=sigaltstack(&disabled,NULL); disable_error=errno;
}
static void alternate_stack(int minimum_only) {
    stack_t request={.ss_sp=alternate,.ss_size=minimum_only?2048:sizeof alternate},old;
    if (minimum_only) {
        OBS(sigaltstack(&request,NULL)); request.ss_flags=SS_DISABLE; CHECK(!sigaltstack(&request,NULL));
        request.ss_flags=SS_ONSTACK; OBS(sigaltstack(&request,NULL)); return;
    }
    OBS(sigaltstack(NULL,&old)); CHECK(old.ss_flags&SS_DISABLE);
    request.ss_size=0; OBS(sigaltstack(&request,NULL)); request.ss_flags=SS_ONSTACK; OBS(sigaltstack(&request,NULL));
    request.ss_size=sizeof alternate; OBS(sigaltstack(&request,NULL)); request.ss_flags=4; OBS(sigaltstack(&request,NULL));
    request.ss_flags=0; OBS(sigaltstack(&request,&old)); CHECK(old.ss_flags&SS_DISABLE);
    OBS(sigaltstack(NULL,&old)); CHECK(old.ss_sp==alternate && old.ss_size==sizeof alternate && old.ss_flags==0);
    struct sigaction action; memset(&action,0,sizeof action); action.sa_handler=alternate_handler; action.sa_flags=SA_ONSTACK; empty(&action.sa_mask);
    CHECK(!sigaction(SIGUSR1,&action,NULL)); CHECK(!raise(SIGUSR1));
    printf("alternate-handler: entered=%d onstack=%d disable-result=%d disable-errno=%d\n",on_alternate,onstack_flag,disable_result,disable_error);
    CHECK(on_alternate && onstack_flag && disable_result==-1 && disable_error==EPERM);
    request.ss_flags=SS_DISABLE; OBS(sigaltstack(&request,&old)); CHECK(old.ss_sp==alternate && old.ss_flags==0);
    OBS(sigaltstack(NULL,&old)); CHECK(old.ss_flags&SS_DISABLE);
}
static void signal_descriptor(void) {
    sigset_t set,other; empty(&set); empty(&other); CHECK(!sigaddset(&set,SIGRTMIN)); CHECK(!sigaddset(&other,SIGUSR2));
    sigset_t both; empty(&both); CHECK(!sigorset(&both,&set,&other)); CHECK(!sigprocmask(SIG_SETMASK,&both,NULL));
    errno=90; int fd=signalfd(-1,&set,SFD_CLOEXEC|SFD_NONBLOCK),error=errno;
    printf("signalfd-create: result=%d errno=%d\n",fd,error); CHECK(fd>=0);
    CHECK((fcntl(fd,F_GETFD)&FD_CLOEXEC) && (fcntl(fd,F_GETFL)&O_NONBLOCK));
    struct signalfd_siginfo info; OBS(read(fd,&info,sizeof info));
    union sigval value={.sival_int=123}; CHECK(!sigqueue(getpid(),SIGRTMIN,value));
    OBS(read(fd,&info,sizeof info-1)); OBS(read(fd,&info,sizeof info));
    printf("signalfd-info: signal=%u code=%d sender=%d uid=%d value=%d\n",info.ssi_signo,info.ssi_code,info.ssi_pid==(unsigned)getpid(),info.ssi_uid==getuid(),info.ssi_int);
    CHECK(info.ssi_signo==(unsigned)SIGRTMIN && info.ssi_code==SI_QUEUE && info.ssi_int==123);
    OBS(signalfd(fd,&other,0)); value.sival_int=456; CHECK(!sigqueue(getpid(),SIGUSR2,value));
    OBS(read(fd,&info,sizeof info)); CHECK(info.ssi_signo==SIGUSR2 && info.ssi_int==456);
    value.sival_int=789; CHECK(!sigqueue(getpid(),SIGRTMIN,value)); OBS(read(fd,&info,sizeof info));
    OBS(signalfd(fd,&set,1)); OBS(signalfd(-2,&set,0));
    int channel[2]; CHECK(!pipe(channel)); OBS(signalfd(channel[0],&set,0)); CHECK(!close(channel[0]) && !close(channel[1]));
    OBS(signalfd(fd,&set,0)); OBS(read(fd,&info,sizeof info)); CHECK(info.ssi_signo==(unsigned)SIGRTMIN && info.ssi_int==789);
    CHECK(!close(fd));
}
static volatile sig_atomic_t interruptions;
static void interrupting_handler(int signal_number) { if (signal_number==SIGALRM) interruptions++; }
struct interrupter { pthread_t target; };
/* Interrupt the waiting thread with an unselected handled signal, then send a
 * selected one. Musl retries EINTR with the original relative timeout. */
static void *interrupt_then_signal(void *opaque) {
    struct interrupter *state=opaque; const struct timespec delay={0,20000000};
    CHECK(!nanosleep(&delay,NULL)); CHECK(!pthread_kill(state->target,SIGALRM));
    CHECK(!nanosleep(&delay,NULL)); CHECK(!kill(getpid(),SIGUSR1));
    return NULL;
}
static void waits(void) {
    sigset_t set; empty(&set); CHECK(!sigaddset(&set,SIGUSR1)); CHECK(!sigaddset(&set,SIGUSR2));
    CHECK(!sigprocmask(SIG_SETMASK,&set,NULL));
    int received=-1; CHECK(!raise(SIGUSR2));
    errno=90; int result=sigwait(&set,&received),error=errno;
    printf("sigwait: result=%d errno=%d signal=%d\n",result,error,received); CHECK(!result && received==SIGUSR2);
    union sigval value={.sival_int=515}; CHECK(!sigqueue(getpid(),SIGUSR1,value));
    siginfo_t info; memset(&info,0x5a,sizeof info);
    errno=90; result=sigwaitinfo(&set,&info); error=errno;
    printf("sigwaitinfo: result=%d errno=%d signal=%d code=%d value=%d\n",result,error,info.si_signo,info.si_code,info.si_value.sival_int);
    CHECK(result==SIGUSR1 && info.si_code==SI_QUEUE && info.si_value.sival_int==515);
    struct timespec zero={0,0},short_wait={0,1000000},invalid={0,1000000000};
    memset(&info,0x5a,sizeof info); OBS(sigtimedwait(&set,&info,&zero));
    OBS(sigtimedwait(&set,NULL,&short_wait)); OBS(sigtimedwait(&set,NULL,&invalid));
    invalid.tv_nsec=-1; OBS(sigtimedwait(&set,NULL,&invalid));
    CHECK(!raise(SIGUSR2)); OBS(sigtimedwait(&set,NULL,&zero));
    struct sigaction action; memset(&action,0,sizeof action); action.sa_handler=interrupting_handler; empty(&action.sa_mask);
    CHECK(!sigaction(SIGALRM,&action,NULL));
    struct interrupter state={pthread_self()}; pthread_t thread;
    CHECK(!pthread_create(&thread,NULL,interrupt_then_signal,&state));
    struct timespec bounded={5,0};
    errno=90; result=sigtimedwait(&set,&info,&bounded); error=errno; CHECK(!pthread_join(thread,NULL));
    printf("interrupted-sigtimedwait: result=%d errno=%d interruptions=%d code=%d\n",result,error,interruptions,info.si_code);
    CHECK(result==SIGUSR1 && interruptions==1 && info.si_code==SI_USER);
    state.target=pthread_self(); interruptions=0;
    CHECK(!pthread_create(&thread,NULL,interrupt_then_signal,&state));
    errno=90; result=sigwait(&set,&received); error=errno; CHECK(!pthread_join(thread,NULL));
    printf("interrupted-sigwait: result=%d errno=%d interruptions=%d signal=%d\n",result,error,interruptions,received);
    CHECK(!result && interruptions==1 && received==SIGUSR1);
}
/* These ordinary deliveries retain the complete caller-owned alternate
 * backing and the installed handler until the last synchronous return. */
static unsigned char ordinary_alternate[65536] __attribute__((aligned(16)));
static volatile sig_atomic_t ordinary_calls,ordinary_error,ordinary_code,ordinary_value;
static volatile sig_atomic_t ordinary_onstack,ordinary_self_blocked,ordinary_peer_blocked;
static void ordinary_handler(int signal_number, siginfo_t *info, void *context) {
    (void)context;
    int incoming=errno;
    volatile unsigned char local;
    uintptr_t address=(uintptr_t)&local;
    sigset_t current;
    ordinary_onstack=address>=(uintptr_t)ordinary_alternate
        && address<(uintptr_t)ordinary_alternate+sizeof ordinary_alternate;
    if (!sigprocmask(SIG_SETMASK,NULL,&current)) {
        ordinary_self_blocked=sigismember(&current,SIGUSR1);
        ordinary_peer_blocked=sigismember(&current,SIGUSR2);
    }
    ordinary_error=incoming;
    ordinary_code=info->si_code;
    ordinary_value=info->si_code==SI_QUEUE?info->si_value.sival_int:0;
    if (signal_number==SIGUSR1) ordinary_calls++;
    errno=ERANGE;
}
static void ordinary_lifecycle(void) {
    stack_t previous,request={.ss_sp=ordinary_alternate,.ss_size=sizeof ordinary_alternate};
    struct sigaction previous_action,action={0};
    sigset_t previous_mask,blocked,temporary,pending,observed;
    empty(&blocked); CHECK(!sigaddset(&blocked,SIGUSR1));
    CHECK(!sigprocmask(SIG_SETMASK,&blocked,&previous_mask));
    CHECK(!sigaltstack(&request,&previous));
    action.sa_sigaction=ordinary_handler; action.sa_flags=SA_SIGINFO|SA_ONSTACK;
    empty(&action.sa_mask); CHECK(!sigaddset(&action.sa_mask,SIGUSR2));
    CHECK(!sigaction(SIGUSR1,&action,&previous_action));
    empty(&temporary); CHECK(!sigprocmask(SIG_SETMASK,&temporary,NULL));
    errno=EDOM; CHECK(!raise(SIGUSR1));
    CHECK(ordinary_calls==1 && ordinary_error==EDOM && errno==ERANGE
        && ordinary_code==SI_TKILL && ordinary_onstack && ordinary_self_blocked && ordinary_peer_blocked);
    union sigval value={.sival_int=73}; errno=EDOM;
    CHECK(!sigqueue(getpid(),SIGUSR1,value));
    CHECK(ordinary_calls==2 && ordinary_error==EDOM && errno==ERANGE
        && ordinary_code==SI_QUEUE && ordinary_value==73 && ordinary_onstack);
    CHECK(!sigprocmask(SIG_SETMASK,&blocked,NULL));
    errno=EDOM; CHECK(!raise(SIGUSR1) && ordinary_calls==2 && errno==EDOM);
    CHECK(!sigpending(&pending) && sigismember(&pending,SIGUSR1));
    errno=EDOM; CHECK(sigsuspend(&temporary)==-1 && errno==EINTR);
    CHECK(ordinary_calls==3 && ordinary_error==EDOM && ordinary_onstack);
    CHECK(!sigprocmask(SIG_SETMASK,NULL,&observed) && sigismember(&observed,SIGUSR1));
    CHECK(!sigpending(&pending) && !sigismember(&pending,SIGUSR1));
    CHECK(!sigaction(SIGUSR1,&previous_action,NULL));
    CHECK(!sigaltstack(&previous,NULL));
    CHECK(!sigprocmask(SIG_SETMASK,&previous_mask,NULL));
    printf("ordinary-lifecycle: deliveries=%d mask-restored=1 altstack=1 queue=73 handler-errno=1\n",ordinary_calls);
}
int main(int argc,char **argv) {
    CHECK(argc==2); CHECK(!setvbuf(stdout,NULL,_IONBF,0));
    sigset_t baseline; empty(&baseline); CHECK(!sigprocmask(SIG_SETMASK,&baseline,NULL));
    if (!strcmp(argv[1],"ordinary-lifecycle")) ordinary_lifecycle();
    else if (!strcmp(argv[1],"sets")) sets();
    else if (!strcmp(argv[1],"initial-handler-mask")) initial_handler_unmasks_internal_signals();
    else if (!strcmp(argv[1],"threaded-handler-mask")) threaded_handler_preserves_internal_mask();
    else if (!strcmp(argv[1],"actions-masks")) actions_masks();
    else if (!strcmp(argv[1],"queue-delivery")) queue_delivery();
    else if (!strcmp(argv[1],"suspend-delivery")) suspend_delivery();
    else if (!strcmp(argv[1],"sigpause-cancellation")) suspend_cancellation(1);
    else if (!strcmp(argv[1],"sigsuspend-cancellation")) suspend_cancellation(0);
    else if (!strcmp(argv[1],"interrupt-bookkeeping")) interrupt_bookkeeping();
    else if (!strcmp(argv[1],"alternate-stack")) alternate_stack(0);
    else if (!strcmp(argv[1],"alternate-minimum")) alternate_stack(1);
    else if (!strcmp(argv[1],"signalfd")) signal_descriptor();
    else if (!strcmp(argv[1],"waits")) waits();
    else CHECK(0);
    puts("owned-posix-signals-ok"); return 0;
}
