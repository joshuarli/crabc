#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) _exit(77); } while (0)
#include "owned_account_fd_probe.h"
int main(void) {
    for (int mode=0; mode<3; mode++) {
        pid_t pid=fork(); CHECK(pid>=0);
        if (!pid) {
            int before[FD_LIMIT]; snapshot_descriptors(before);
            int fd=open("/dev/null",O_RDONLY | (mode==1 ? 0 : O_CLOEXEC)); CHECK(fd>=0);
            CHECK(check_new_cursor(before)==fd);
            if (mode!=2) CHECK(!close(fd));
            check_descriptors_unchanged(before);
            _exit(0);
        }
        int status; CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status));
        CHECK(WEXITSTATUS(status)==(mode==0 ? 0 : 77));
    }
    return 0;
}
