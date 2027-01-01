// Run as root on a test guest. Restore the original hostname after the checks.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "hostname failed at line %d (%s), errno=%d\n", \
            __LINE__, #expr, errno); return 1; \
} } while (0)

static int check_hostname(void) {
    char name[65], line[66];
    struct utsname u;
    memset(name, 'x', sizeof name);
    CHECK(!sethostname(name, 64));
    CHECK(!uname(&u) && !memcmp(u.nodename, name, 64) && !u.nodename[64]);
    CHECK(sethostname(name, 65) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_sethostname, NULL, 1) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_sethostname, name, -1) == -1 && errno == EINVAL);
    CHECK(!uname(&u) && !memcmp(u.nodename, name, 64));
    CHECK(!sethostname("node-extra", 4));
    CHECK(!uname(&u) && !strcmp(u.nodename, "node"));
    for (size_t i = 4; i < sizeof u.nodename; i++) CHECK(!u.nodename[i]);
    int fd = open("/proc/sys/kernel/hostname", O_RDONLY);
    CHECK(fd >= 0 && read(fd, line, sizeof line) == 5 && !memcmp(line, "node\n", 5));
    CHECK(!close(fd));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (setuid(1000) || gethostname(name, sizeof name) || strcmp(name, "node")) _exit(1);
        _exit(sethostname("denied", 6) == -1 && errno == EPERM ? 0 : 1);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(!gethostname(name, sizeof name) && !strcmp(name, "node"));
    CHECK(!syscall(SYS_sethostname, NULL, 0));
    CHECK(!uname(&u) && !u.nodename[0]);
    return 0;
}

int main(void) {
    struct utsname original;
    CHECK(!geteuid() && !uname(&original));
    int result = check_hostname();
    CHECK(!sethostname(original.nodename, strlen(original.nodename)));
    if (!result) puts("hostname test PASSED");
    return result;
}
