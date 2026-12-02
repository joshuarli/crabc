#ifndef CRABC_OWNED_ACCOUNT_FD_PROBE_H
#define CRABC_OWNED_ACCOUNT_FD_PROBE_H

#define FD_LIMIT 64
static void snapshot_descriptors(int flags[FD_LIMIT]) {
    for (int fd=0; fd<FD_LIMIT; fd++) {
        flags[fd]=fcntl(fd,F_GETFD);
        CHECK(flags[fd]>=0 || errno==EBADF);
    }
}
static int check_new_cursor(const int before[FD_LIMIT]) {
    int cursor=-1;
    for (int fd=0; fd<FD_LIMIT; fd++) {
        int flags=fcntl(fd,F_GETFD);
        if (before[fd]>=0) CHECK(flags==before[fd]);
        else if (flags>=0) { CHECK(cursor==-1 && (flags&FD_CLOEXEC)); cursor=fd; }
        else CHECK(errno==EBADF);
    }
    CHECK(cursor>=0);
    return cursor;
}
static void check_descriptors_unchanged(const int before[FD_LIMIT]) {
    for (int fd=0; fd<FD_LIMIT; fd++) {
        int flags=fcntl(fd,F_GETFD);
        CHECK(flags==before[fd] && (flags>=0 || errno==EBADF));
    }
}
#endif
