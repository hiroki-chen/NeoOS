// Run from the default NeoOS login shell. Lower limits only in this process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "rlimit line %d: %s, errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))

int main(int argc, char **argv) {
    struct rlimit r, old;
    if (argc == 2) {
        CHECK(getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_cur == 32 && r.rlim_max == 64);
        return 0;
    }
    unsigned char buf[8192] __attribute__((aligned(4096)));
    unsigned char *cross = buf + 4095;
    for (int i = 0; i <= RLIMIT_RTTIME; ++i) {
        memset(cross, 0x5a, sizeof r);
        memset(&old, 0xa5, sizeof old);
        CHECK(syscall(SYS_prlimit64, 0, i, NULL, cross) == 0);
        CHECK(syscall(SYS_getrlimit, i, &old) == 0);
        memcpy(&r, cross, sizeof r);
        CHECK(r.rlim_cur == old.rlim_cur && r.rlim_max == old.rlim_max);
        CHECK(r.rlim_cur <= r.rlim_max);
        if (i == RLIMIT_NOFILE) CHECK(r.rlim_cur == 1024 && r.rlim_max == 4096);
        if (i == RLIMIT_STACK) CHECK(r.rlim_cur == 4 * 1024 * 1024);
        if (i == RLIMIT_RTTIME) CHECK(r.rlim_cur == RLIM_INFINITY && r.rlim_max == RLIM_INFINITY);
    }
    ERROR(syscall(SYS_getrlimit, 16, &r), EINVAL);
    ERROR(syscall(SYS_getrlimit, 0, NULL), EFAULT);
    ERROR(syscall(SYS_setrlimit, 0, NULL), EFAULT);
    ERROR(syscall(SYS_prlimit64, 0, 16, NULL, NULL), EINVAL);
    ERROR(syscall(SYS_prlimit64, -1, 0, NULL, &r), ESRCH);
    ERROR(syscall(SYS_prlimit64, 0, 0, (void *)-1, &r), EFAULT);
    if (geteuid()) ERROR(syscall(SYS_prlimit64, 1, RLIMIT_NOFILE, NULL, &r), EPERM);
    CHECK(syscall(SYS_prlimit64, getpid(), RLIMIT_NOFILE, NULL, NULL) == 0);

    r = (struct rlimit){65, 64};
    ERROR(setrlimit(RLIMIT_NOFILE, &r), EINVAL);
    r = (struct rlimit){32, 64};
    ERROR(syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &r, (void *)-1), EFAULT);
    memcpy(cross, &r, sizeof r);
    CHECK(syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, cross, cross) == 0);
    memcpy(&old, cross, sizeof old);
    CHECK(old.rlim_cur == 1024 && old.rlim_max == 4096);
    if (geteuid()) ERROR(setrlimit(RLIMIT_NOFILE, &old), EPERM);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        execl(argv[0], argv[0], "exec", (char *)NULL);
        _exit(2);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);

    CHECK(dup2(0, 31) == 31);
    ERROR(dup2(0, 32), EBADF);
    ERROR(dup3(0, 32, O_CLOEXEC), EBADF);
    ERROR(fcntl(0, F_DUPFD, 32), EINVAL);
    ERROR(fcntl(0, F_DUPFD_CLOEXEC, 31), EMFILE);
    r.rlim_cur = 4;
    CHECK(syscall(SYS_setrlimit, RLIMIT_NOFILE, &r) == 0);
    CHECK(fcntl(31, F_GETFD) >= 0);
    close(3);
    int fds[2] = {-1, -1};
    ERROR(pipe(fds), EMFILE);
    ERROR(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), EMFILE);
    CHECK(fds[0] == -1 && fds[1] == -1);
    CHECK(open("/dev/null", O_RDONLY) == 3);
    ERROR(open("/dev/null", O_RDONLY), EMFILE);
    ERROR(dup(0), EMFILE);
    CHECK(close(3) == 0 && dup(0) == 3);
    puts("rlimit test PASSED");
    return 0;
}
