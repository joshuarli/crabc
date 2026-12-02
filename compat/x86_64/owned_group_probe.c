#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        dprintf(2, "owned-group line %d errno %d\n", __LINE__, errno); \
        _exit(77); \
    } \
} while (0)


#include "owned_account_fd_probe.h"

static const char records[] =
    "malformed\n"
    "team:x:10:alice,bob\n"
    "empty:*:11:\n"
    "dupe:x:10:alice,alice\n"
    "wrap:x:4294967297:alice\n"
    "crlf:x:12:carol\r\n"
    "raw\xff:x:13:\xffuser\n"
    "tail:x:14:zed";

static void write_records(const char *text, size_t length)
{
    int descriptor;

    endgrent();
    descriptor = open("/etc/group", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(descriptor >= 0);
    CHECK(write(descriptor, text, length) == (ssize_t)length);
    CHECK(close(descriptor) == 0);
}

static void setup(void)
{
    write_records(records, sizeof(records) - 1);
}

static void group_in_buffer(const struct group *group, char *buffer, size_t capacity)
{
    size_t member;

    CHECK(group->gr_name >= buffer && group->gr_name < buffer + capacity);
    CHECK(group->gr_passwd >= buffer && group->gr_passwd < buffer + capacity);
    CHECK(group->gr_mem >= (char **)buffer && group->gr_mem < (char **)(buffer + capacity));
    CHECK(memchr(group->gr_name, 0, buffer + capacity - group->gr_name));
    CHECK(memchr(group->gr_passwd, 0, buffer + capacity - group->gr_passwd));
    for (member = 0; group->gr_mem[member]; member++) {
        CHECK(group->gr_mem[member] >= buffer && group->gr_mem[member] < buffer + capacity);
        CHECK(memchr(group->gr_mem[member], 0, buffer + capacity - group->gr_mem[member]));
    }
}

static void lookup(void)
{
    struct group group;
    struct group *result;
    char buffer[4096];

    setup();
    errno = EDOM;
    CHECK(getgrnam_r("team", &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && group.gr_gid == 10 && !strcmp(group.gr_passwd, "x"));
    CHECK(!strcmp(group.gr_mem[0], "alice") && !strcmp(group.gr_mem[1], "bob"));
    CHECK(!group.gr_mem[2] && errno == EDOM);
    group_in_buffer(&group, buffer, sizeof(buffer));

    CHECK(getgrgid_r(1, &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && !strcmp(group.gr_name, "wrap") && group.gr_gid == 1);
    CHECK(getgrnam_r("raw\xff", &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && !strcmp(group.gr_mem[0], "\xffuser"));
    CHECK(getgrgid_r(12, &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && !strcmp(group.gr_mem[0], "carol\r"));

    memset(buffer, 0x5a, sizeof(buffer));
    result = (void *)1;
    errno = EDOM;
    CHECK(getgrnam_r("absent", &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(!result && errno == EDOM);
    for (size_t index = 0; index < sizeof(buffer); index++) {
        CHECK(buffer[index] == 0x5a);
    }
    CHECK(!getgrgid(9999));
}

static void duplicate_cursor(void)
{
    static const char rows[] =
        "broken:x:bad:member\n"
        "first:*:20:alpha,,omega\n"
        "same:x:21:one\n"
        "same:y:22:two\n"
        "other:z:20:three\n"
        "zero:x::empty\n"
        "signed:x:+23:skip\n"
        "spaced:x: 24:skip\n"
        "last:x:25:final";
    struct group group;
    struct group *result;
    struct group *shared;
    char buffer[512];
    FILE *stream;

    write_records(rows, sizeof(rows) - 1);
    CHECK((shared = getgrent()) && !strcmp(shared->gr_name, "first"));
    CHECK(shared->gr_gid == 20 && !strcmp(shared->gr_mem[0], "alpha"));
    CHECK(!strcmp(shared->gr_mem[1], ",omega") && !shared->gr_mem[2]);

    errno = EDOM;
    CHECK(getgrnam_r("same", &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && group.gr_gid == 21 && !strcmp(group.gr_mem[0], "one"));
    group_in_buffer(&group, buffer, sizeof(buffer));
    CHECK(errno == EDOM && !strcmp(shared->gr_name, "first"));
    CHECK(getgrgid_r(20, &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && !strcmp(group.gr_name, "first"));
    CHECK(!strcmp(group.gr_mem[1], ",omega") && !group.gr_mem[2]);
    CHECK(getgrgid_r(0, &group, buffer, sizeof(buffer), &result) == 0);
    CHECK(result == &group && !strcmp(group.gr_name, "zero"));
    CHECK(getgrent() == shared && !strcmp(shared->gr_name, "same") && shared->gr_gid == 21);

    CHECK(getgrnam("same") == shared && shared->gr_gid == 21);
    CHECK(getgrent() == shared && !strcmp(shared->gr_name, "same") && shared->gr_gid == 22);
    CHECK(getgrnam("missing") == 0);
    CHECK(getgrent() == shared && !strcmp(shared->gr_name, "other") && shared->gr_gid == 20);
    CHECK(getgrent() == shared && !strcmp(shared->gr_name, "zero") && shared->gr_gid == 0);
    CHECK(getgrent() == shared && !strcmp(shared->gr_name, "last") && shared->gr_gid == 25);
    CHECK(!strcmp(shared->gr_mem[0], "fina"));
    CHECK(!getgrent());
    endgrent();

    stream = fopen("/etc/group", "r");
    CHECK(stream);
    CHECK((shared = fgetgrent(stream)) && !strcmp(shared->gr_name, "first"));
    CHECK((shared = fgetgrent(stream)) && !strcmp(shared->gr_name, "same"));
    CHECK(fclose(stream) == 0);
}

static void ranges(void)
{
    FILE *stream;
    char *line = 0;
    size_t line_capacity = 0;
    size_t required;
    struct group group;
    struct group *result;
    char buffer[4096];

    setup();
    stream = fopen("/etc/group", "r");
    CHECK(stream);
    CHECK(getline(&line, &line_capacity, stream) > 0);
    CHECK(getline(&line, &line_capacity, stream) > 0);
    CHECK(fclose(stream) == 0);
    required = line_capacity + 3 * sizeof(char *) + 32;
    CHECK(required < sizeof(buffer));
    memset(buffer, 0x5a, sizeof(buffer));
    errno = 0;
    CHECK(getgrnam_r("team", &group, buffer, required - 1, &result) == ERANGE);
    CHECK(!result && errno == ERANGE);
    for (size_t index = 0; index < sizeof(buffer); index++) {
        CHECK(buffer[index] == 0x5a);
    }
    CHECK(getgrnam_r("team", &group, buffer, required, &result) == 0 && result == &group);
    group_in_buffer(&group, buffer, required);
    printf("matching allocation capacity %zu\n", line_capacity);
    free(line);

    {
        char large[3000];
        const char final[] = "last:x:21:alice\n";

        memset(large, 'x', sizeof(large));
        large[2500] = '\n';
        memcpy(large + 2501, final, sizeof(final) - 1);
        write_records(large, 2501 + sizeof(final) - 1);
        CHECK(getgrnam_r("last", &group, buffer, 128, &result) == ERANGE && !result);
        CHECK(getgrnam_r("last", &group, buffer, sizeof(buffer), &result) == 0);
        CHECK(result && group.gr_gid == 21);
    }
}

static void enumeration(void)
{
    struct group *first;
    struct group *lookup_result;
    FILE *stream;
    int before[FD_LIMIT];
    int cursor;
    unsigned remaining = 0;
    void (*volatile reset)(void) = setgrent;
    void (*volatile finish)(void) = endgrent;

    setup();
    CHECK(reset == finish);
    snapshot_descriptors(before);
    first = getgrent();
    CHECK(first && !strcmp(first->gr_name, "team"));
    cursor = check_new_cursor(before);
    lookup_result = getgrnam("wrap");
    CHECK(lookup_result == first && lookup_result->gr_gid == 1);
    CHECK(getgrent() == first && !strcmp(first->gr_name, "empty"));

    stream = fopen("/etc/group", "r");
    CHECK(stream);
    lookup_result = fgetgrent(stream);
    CHECK(lookup_result && lookup_result != first && !strcmp(lookup_result->gr_name, "team"));
    CHECK(fgetgrent(stream) == lookup_result && !strcmp(lookup_result->gr_name, "empty"));
    CHECK(fclose(stream) == 0);

    endgrent();
    check_descriptors_unchanged(before);
    CHECK(getgrent() == first && !strcmp(first->gr_name, "team"));
    CHECK(check_new_cursor(before) == cursor);
    while (getgrent()) {
        remaining++;
    }
    CHECK(remaining == 6);
    CHECK(!getgrent());
    setgrent();
    check_descriptors_unchanged(before);
    CHECK(getgrent() == first && first->gr_gid == 10);
    endgrent();
    check_descriptors_unchanged(before);
}

static void stream(void)
{
    char bytes[] = "bad\none:x:1:a,b\ntwo:x:3:c";
    char first_bytes[] = "first:x:41:alice,bob\n";
    char second_bytes[] = "second:*:42:\n";
    FILE *input = fmemopen(bytes, sizeof(bytes) - 1, "r");
    FILE *second;
    struct group *group;
    struct group *lookup_result;

    CHECK(input);
    group = fgetgrent(input);
    CHECK(group && !strcmp(group->gr_name, "one") && !strcmp(group->gr_mem[1], "b"));
    CHECK(fgetgrent(input) == group && !strcmp(group->gr_name, "two"));
    errno = EDOM;
    CHECK(!fgetgrent(input) && feof(input) && !ferror(input) && errno == EDOM);
    CHECK(fclose(input) == 0);

    input = fmemopen(first_bytes, sizeof(first_bytes) - 1, "r");
    CHECK(input);
    group = fgetgrent(input);
    CHECK(group && group->gr_gid == 41 && !strcmp(group->gr_mem[1], "bob"));
    CHECK(fclose(input) == 0);
    CHECK(!strcmp(group->gr_name, "first") && !strcmp(group->gr_mem[0], "alice"));
    lookup_result = getgrnam("team");
    CHECK(lookup_result && lookup_result != group && lookup_result->gr_gid == 10);
    CHECK(!strcmp(group->gr_name, "first") && !strcmp(group->gr_mem[1], "bob"));
    second = fmemopen(second_bytes, sizeof(second_bytes) - 1, "r");
    CHECK(second);
    CHECK(fgetgrent(second) == group && group->gr_gid == 42);
    CHECK(!strcmp(group->gr_name, "second") && !group->gr_mem[0]);
    CHECK(fclose(second) == 0);

    input = fopen("/etc/group", "r");
    CHECK(input && close(fileno(input)) == 0);
    errno = 0;
    CHECK(!fgetgrent(input) && ferror(input) && errno == EBADF);
    CHECK(fclose(input) == -1);
}

static void output(void)
{
    char bytes[512] = {0};
    char *members[] = {"alice", "b,ob", 0};
    struct group group = {"n:x", "*", 4294967295U, members};
    FILE *stream = fmemopen(bytes, sizeof(bytes), "w+");

    CHECK(stream);
    CHECK(putgrent(&group, stream) == 0 && fflush(stream) == 0);
    CHECK(!strcmp(bytes, "n:x:*:4294967295:alice,b,ob\n"));
    CHECK(fclose(stream) == 0);

    group.gr_mem = 0;
    stream = fmemopen(bytes, sizeof(bytes), "w+");
    CHECK(stream && putgrent(&group, stream) == 0 && fflush(stream) == 0);
    CHECK(!strcmp(bytes, "n:x:*:4294967295:\n"));
    CHECK(fclose(stream) == 0);

    stream = fopen("/etc/group", "w");
    CHECK(stream && setvbuf(stream, 0, _IONBF, 0) == 0 && close(fileno(stream)) == 0);
    errno = 0;
    CHECK(putgrent(&group, stream) == -1 && errno == EBADF && ferror(stream));
    CHECK(fclose(stream) == -1);
}

static void memberships(void)
{
    gid_t groups[8] = {0};
    int count;

    setup();
    count = 8;
    errno = EDOM;
    CHECK(getgrouplist("alice", 7, groups, &count) == 4 && count == 4 && errno == EDOM);
    CHECK(groups[0] == 7 && groups[1] == 10 && groups[2] == 10 && groups[3] == 1);

    memset(groups, 0x5a, sizeof(groups));
    count = 2;
    errno = EDOM;
    CHECK(getgrouplist("alice", 7, groups, &count) == -1 && count == 4 && errno == EDOM);
    CHECK(groups[0] == 7 && groups[1] == 10);

    count = 0;
    errno = EDOM;
    CHECK(getgrouplist("alice", 7, groups, &count) == -1 && count == 4 && errno == EDOM);
    count = 8;
    CHECK(getgrouplist("nobody", 9, groups, &count) == 1 && count == 1 && groups[0] == 9);
}

static void memberships_without_local_group(const char *which)
{
    gid_t groups[4] = {0};
    int count = 4;
    int expected_errno;

    setup();
    if (!strcmp(which, "memberships-missing")) {
        CHECK(unlink("/etc/group") == 0);
        expected_errno = ENOENT;
    } else {
        CHECK(!strcmp(which, "memberships-not-directory"));
        CHECK(rename("/etc", "/saved-etc") == 0);
        {
            int descriptor = open("/etc", O_WRONLY | O_CREAT, 0600);
            CHECK(descriptor >= 0 && !close(descriptor));
        }
        expected_errno = ENOTDIR;
    }

    errno = EDOM;
    CHECK(getgrouplist("alice", 7, groups, &count) == 1);
    CHECK(count == 1 && groups[0] == 7 && errno == expected_errno);

    if (!strcmp(which, "memberships-not-directory")) {
        CHECK(unlink("/etc") == 0 && rename("/saved-etc", "/etc") == 0);
    }
}

static void initgroups_isolated(void)
{
    pid_t child;
    int status;

    setup();
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        gid_t groups[8] = {0};
        int count;

        CHECK(initgroups("alice", 7) == 0);
        count = getgroups((int)(sizeof(groups) / sizeof(*groups)), groups);
        CHECK(count == 4);
        {
            int primary = 0;
            int duplicate = 0;
            int wrapped = 0;

            // Linux stores the setgroups input in kernel order. The source
            // list is file ordered, but this post-syscall observation need
            // only prove the exact multiset handed to the credential boundary.
            for (int index = 0; index < count; index++) {
                primary += groups[index] == 7;
                duplicate += groups[index] == 10;
                wrapped += groups[index] == 1;
            }
            CHECK(primary == 1 && duplicate == 2 && wrapped == 1);
        }
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
}

static void filter(int number, unsigned action)
{
    struct instruction {
        unsigned short code;
        unsigned char yes;
        unsigned char no;
        unsigned value;
    };
    struct program {
        unsigned short count;
        struct instruction *instructions;
    };
    struct instruction instructions[] = {
        {0x20, 0, 0, 0},
        {0x15, 0, 1, (unsigned)number},
        {0x06, 0, 0, action},
        {0x06, 0, 0, 0x7fff0000},
    };
    struct program program = {4, instructions};

    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    CHECK(syscall(SYS_seccomp, 1, 0, &program) == 0);
}

static void errors(const char *which)
{
    struct group group;
    struct group *result = (void *)1;
    char buffer[4096];
    int expected;

    setup();
    if (!strcmp(which, "missing")) {
        CHECK(unlink("/etc/group") == 0);
        expected = ENOENT;
    } else if (!strcmp(which, "directory")) {
        CHECK(unlink("/etc/group") == 0);
        CHECK(mkdir("/etc/group", 0700) == 0);
        expected = EISDIR;
    } else if (!strcmp(which, "not-directory")) {
        CHECK(rename("/etc", "/saved-etc") == 0);
        {
            int descriptor = open("/etc", O_WRONLY | O_CREAT, 0600);
            CHECK(descriptor >= 0 && !close(descriptor));
        }
        expected = ENOTDIR;
    } else if (!strcmp(which, "read-error")) {
        filter(SYS_read, 0x00050000 | EIO);
        expected = EIO;
    } else {
#ifdef SYS_open
        filter(SYS_open, 0x00050000 | EACCES);
#endif
        filter(SYS_openat, 0x00050000 | EACCES);
        expected = EACCES;
    }

    memset(buffer, 0x5a, sizeof(buffer));
    errno = 0;
    CHECK(getgrnam_r("team", &group, buffer, sizeof(buffer), &result) == expected);
    CHECK(!result && errno == expected);
    for (size_t index = 0; index < sizeof(buffer); index++) {
        CHECK(buffer[index] == 0x5a);
    }
    if (!strcmp(which, "directory")) {
        CHECK(rmdir("/etc/group") == 0);
    }
    if (!strcmp(which, "not-directory")) {
        CHECK(unlink("/etc") == 0 && rename("/saved-etc", "/etc") == 0);
    }
}

static void local_only(int oracle)
{
    pid_t child;
    int status;

    setup();
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        struct group group;
        struct group *result;
        gid_t groups[8];
        int count = 8;
        char buffer[256];

        filter(SYS_socket, 0x80000000);
        CHECK(getgrnam_r("absent", &group, buffer, sizeof(buffer), &result) == 0 && !result);
        CHECK(getgrouplist("alice", 7, groups, &count) == 4 && count == 4);
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child);
    if (oracle) {
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    } else {
        CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
    }
}

static void *thread_lookup(void *argument)
{
    const char *name = argument;
    unsigned expected = !strcmp(name, "team") ? 10 : 11;
    struct group group;
    struct group *result;
    char buffer[4096];

    for (unsigned iteration = 0; iteration < 100; iteration++) {
        errno = EDOM;
        CHECK(getgrnam_r(name, &group, buffer, sizeof(buffer), &result) == 0);
        CHECK(result == &group && group.gr_gid == expected && errno == EDOM);
        group_in_buffer(&group, buffer, sizeof(buffer));
        CHECK(getgrgid_r(expected, &group, buffer, sizeof(buffer), &result) == 0);
        CHECK(result == &group && group.gr_gid == expected && errno == EDOM);
        memset(buffer, 0x5a, sizeof(buffer));
        result = (void *)1;
        CHECK(getgrnam_r("absent", &group, buffer, sizeof(buffer), &result) == 0);
        CHECK(!result && errno == EDOM && buffer[0] == 0x5a && buffer[sizeof(buffer) - 1] == 0x5a);
    }
    return 0;
}

static void threads(void)
{
    pthread_t first;
    pthread_t second;
    pthread_t third;
    pthread_t fourth;

    setup();
    CHECK(!pthread_create(&first, 0, thread_lookup, "team"));
    CHECK(!pthread_create(&second, 0, thread_lookup, "empty"));
    CHECK(!pthread_create(&third, 0, thread_lookup, "empty"));
    CHECK(!pthread_create(&fourth, 0, thread_lookup, "team"));
    CHECK(!pthread_join(first, 0) && !pthread_join(second, 0));
    CHECK(!pthread_join(third, 0) && !pthread_join(fourth, 0));
}

static void fork_cursor(void)
{
    pid_t child;
    int status;

    setup();
    CHECK(getgrent()->gr_gid == 10);
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(getgrent()->gr_gid == 11);
        setgrent();
        CHECK(getgrent()->gr_gid == 10);
        endgrent();
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(getgrent()->gr_gid == 11);
    endgrent();
}

static volatile int cancellation_returned;

static void *cancel_lookup(void *unused)
{
    struct group group;
    struct group *result;
    char buffer[4096];

    (void)unused;
    CHECK(pthread_cancel(pthread_self()) == 0);
    CHECK(getgrnam_r("team", &group, buffer, sizeof(buffer), &result) == 0 && result);
    CHECK(getgrgid(11));
    CHECK(getgrent());
    endgrent();
    cancellation_returned = 1;
    pthread_testcancel();
    _exit(78);
}

static void cancellation(void)
{
    pthread_t thread;
    void *result;

    setup();
    CHECK(!pthread_create(&thread, 0, cancel_lookup, 0));
    CHECK(!pthread_join(thread, &result) && result == PTHREAD_CANCELED && cancellation_returned);
}

static void allocation(void)
{
    struct rlimit old_limit;
    struct rlimit limit;
    struct group group;
    struct group *result;
    char buffer[64];
    int descriptor;

    setup();
    descriptor = open("/etc/group", O_WRONLY | O_TRUNC);
    CHECK(descriptor >= 0 && ftruncate(descriptor, 256 * 1024 * 1024) == 0 && !close(descriptor));
    CHECK(!getrlimit(RLIMIT_AS, &old_limit));
    limit = old_limit;
    limit.rlim_cur = 64 * 1024 * 1024;
    CHECK(!setrlimit(RLIMIT_AS, &limit));
    int before[FD_LIMIT];
    snapshot_descriptors(before);
    memset(buffer, 0x5a, sizeof(buffer));
    errno = 0;
    CHECK(getgrnam_r("absent", &group, buffer, sizeof(buffer), &result) == ENOMEM && !result);
    CHECK(errno == ENOMEM);
    for (size_t index = 0; index < sizeof(buffer); index++) {
        CHECK(buffer[index] == 0x5a);
    }
    check_descriptors_unchanged(before);
    CHECK(!setrlimit(RLIMIT_AS, &old_limit));
    setup();
    {
        char recovered[4096];
        CHECK(!getgrnam_r("team", &group, recovered, sizeof(recovered), &result) && result);
    }
}

static void write_local_file(const char *path,const char *text) {
    int descriptor=open(path,O_WRONLY|O_CREAT|O_TRUNC,0600);CHECK(descriptor>=0);
    size_t length=strlen(text);
    CHECK(write(descriptor,text,length)==(ssize_t)length && !close(descriptor));
}
static void refresh_files(int phase) {
    endgrent();endpwent();
    write_local_file("/etc/group",phase?
        "alpha:y:2101:carol,dave\nbeta:y:2102:erin\n":
        "alpha:x:1101:alice,bob\nbeta:x:1102:zed\n");
    write_local_file("/etc/passwd",phase?
        "alpha:y:2101:2101:New Alpha:/new-alpha:/bin/bash\nbeta:y:2102:2102:New Beta:/new-beta:/bin/sh\n":
        "alpha:x:1101:1101:Old Alpha:/old-alpha:/bin/sh\nbeta:x:1102:1102:Old Beta:/old-beta:/bin/sh\n");
    write_local_file("/etc/services",phase?
        "new-service 45002/tcp refresh-service\n":
        "old-service 45001/tcp refresh-service\n");
    write_local_file("/etc/protocols",phase?"alternate 253\n":"fixture 252\n");
}
static void passwd_in_buffer(const struct passwd *record,char *buffer,size_t capacity) {
    char *fields[]={record->pw_name,record->pw_passwd,record->pw_gecos,record->pw_dir,record->pw_shell};
    for(unsigned i=0;i<5;i++) CHECK(fields[i]>=buffer && fields[i]<buffer+capacity && memchr(fields[i],0,buffer+capacity-fields[i]));
}
static void *refresh_worker(void *opaque) {
    int phase=*(int*)opaque;unsigned id=phase?2101:1101;
    char *storage=malloc(32768);CHECK(storage);
    char *ga=storage,*gb=storage+4096,*pa=storage+8192,*pb=storage+12288,*sa=storage+16384,*sb=storage+20480;
    for(int i=0;i<16;i++) {
        struct group first,second,*group_result;
        struct passwd user,other,*passwd_result;
        struct servent service,reverse,*service_result;
        errno=EDOM;
        CHECK(!getgrnam_r("alpha",&first,ga,4096,&group_result) && group_result==&first && first.gr_gid==id && errno==EDOM);
        group_in_buffer(&first,ga,4096);
        CHECK(!getgrgid_r(id+1,&second,gb,4096,&group_result) && group_result==&second && !strcmp(second.gr_name,"beta"));
        CHECK(!strcmp(first.gr_mem[0],phase?"carol":"alice") && !strcmp(first.gr_mem[1],phase?"dave":"bob") && !first.gr_mem[2]);
        CHECK(!getpwnam_r("alpha",&user,pa,4096,&passwd_result) && passwd_result==&user && user.pw_uid==id);
        passwd_in_buffer(&user,pa,4096);
        CHECK(!getpwuid_r(id+1,&other,pb,4096,&passwd_result) && passwd_result==&other && !strcmp(other.pw_name,"beta"));
        CHECK(!strcmp(user.pw_dir,phase?"/new-alpha":"/old-alpha") && !strcmp(first.gr_name,"alpha"));
        CHECK(!getservbyname_r("refresh-service","tcp",&service,sa,4096,&service_result) && service_result==&service);
        CHECK(service.s_port==htons(phase?45002:45001) && !strcmp(service.s_name,"refresh-service"));
        CHECK(!getservbyport_r(service.s_port,"tcp",&reverse,sb,4096,&service_result) && service_result==&reverse);
        CHECK(!strcmp(reverse.s_name,phase?"new-service":"old-service") && !strcmp(service.s_name,"refresh-service"));
        memset(gb,0x5a,4096);errno=EDOM;
        CHECK(!getgrnam_r("absent",&second,gb,4096,&group_result) && !group_result && errno==EDOM);
        CHECK(gb[0]==0x5a && gb[4095]==0x5a && !strcmp(first.gr_mem[0],phase?"carol":"alice"));
        memset(pb,0x5a,4096);errno=EDOM;
        CHECK(!getpwnam_r("absent",&other,pb,4096,&passwd_result) && !passwd_result && errno==EDOM);
        CHECK(pb[0]==0x5a && pb[4095]==0x5a && !strcmp(user.pw_dir,phase?"/new-alpha":"/old-alpha"));
        CHECK(getservbyname_r("absent-service","tcp",&reverse,sb,4096,&service_result)==ENOENT && !service_result);
        int state;CHECK(!pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&state) && state==PTHREAD_CANCEL_ENABLE);
        CHECK(!pthread_setcancelstate(state,NULL));
    }
    free(storage);return NULL;
}
static void refresh_interleaved(void) {
    int before[FD_LIMIT]; snapshot_descriptors(before);
    struct group old_group,*group_result;struct passwd old_user,*passwd_result;
    struct servent old_service,*service_result;
    char group_buffer[4096],passwd_buffer[4096],service_buffer[4096];
    refresh_files(0);
    CHECK(!getgrnam_r("alpha",&old_group,group_buffer,sizeof group_buffer,&group_result) && group_result==&old_group);
    CHECK(!getpwnam_r("alpha",&old_user,passwd_buffer,sizeof passwd_buffer,&passwd_result) && passwd_result==&old_user);
    CHECK(!getservbyport_r(htons(45001),"tcp",&old_service,service_buffer,sizeof service_buffer,&service_result) && service_result==&old_service);
    for(int phase=0;phase<2;phase++) {
        refresh_files(phase);
        pthread_t a,b;CHECK(!pthread_create(&a,NULL,refresh_worker,&phase));
        CHECK(!pthread_create(&b,NULL,refresh_worker,&phase));
        CHECK(!pthread_join(a,NULL) && !pthread_join(b,NULL));
        /* File replacement and later call-local parsing cannot retire the
         * earlier results stored in their caller-owned buffers. */
        CHECK(old_group.gr_gid==1101 && !strcmp(old_group.gr_mem[0],"alice"));
        CHECK(old_user.pw_uid==1101 && !strcmp(old_user.pw_dir,"/old-alpha"));
        CHECK(!strcmp(old_service.s_name,"old-service") && old_service.s_port==htons(45001));
        errno=EDOM;setprotoent(0);
        struct protoent *protocol=getprotoent();CHECK(protocol && !strcmp(protocol->p_name,"ip"));
        CHECK(getprotobyname("tcp")==protocol && protocol->p_proto==6);
        CHECK(getprotoent()==protocol && !strcmp(protocol->p_name,"egp") && errno==EDOM);
        endprotoent();
    }
    check_descriptors_unchanged(before);
    int descriptor=open("/etc/group",O_RDONLY|O_CLOEXEC);CHECK(descriptor>=0 && !close(descriptor));
    check_descriptors_unchanged(before);
}
int main(int argc, char **argv)
{
    CHECK(argc == 3);
    if (!strcmp(argv[1], "refresh-interleaved")) {
        refresh_interleaved();
    } else if (!strcmp(argv[1], "lookup")) {
        lookup();
    } else if (!strcmp(argv[1], "duplicate-cursor")) {
        duplicate_cursor();
    } else if (!strcmp(argv[1], "ranges")) {
        ranges();
    } else if (!strcmp(argv[1], "enumeration")) {
        enumeration();
    } else if (!strcmp(argv[1], "stream")) {
        setup();
        stream();
    } else if (!strcmp(argv[1], "output")) {
        setup();
        output();
    } else if (!strcmp(argv[1], "memberships")) {
        memberships();
    } else if (!strncmp(argv[1], "memberships-", 12)) {
        memberships_without_local_group(argv[1]);
    } else if (!strcmp(argv[1], "initgroups")) {
        initgroups_isolated();
    } else if (!strcmp(argv[1], "local-only")) {
        local_only(!strcmp(argv[2], "oracle"));
    } else if (!strcmp(argv[1], "threads")) {
        threads();
    } else if (!strcmp(argv[1], "fork")) {
        fork_cursor();
    } else if (!strcmp(argv[1], "cancellation")) {
        cancellation();
    } else if (!strcmp(argv[1], "allocation")) {
        allocation();
    } else {
        errors(argv[1]);
    }
    puts("owned group scenario passed");
    return 0;
}
