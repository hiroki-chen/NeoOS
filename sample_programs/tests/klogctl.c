// Run on a fresh image with the default info log level.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "klogctl line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))

enum { CLOSE, OPEN, READ, READ_ALL, READ_CLEAR, CLEAR, CONSOLE_OFF, CONSOLE_ON,
       CONSOLE_LEVEL, SIZE_UNREAD, SIZE_BUFFER };

static volatile sig_atomic_t interrupted;
static void timeout(int sig) {
    interrupted = sig == SIGALRM;
}

int main(int argc, char **argv) {
    int size = klogctl(SIZE_BUFFER, NULL, 0);
    CHECK(size > 0);
    char *buf = malloc(size), *copy = malloc(size);
    CHECK(buf && copy);
    CHECK(klogctl(OPEN, NULL, 0) == 0);
    ERROR(klogctl(11, NULL, 0), EINVAL);
    ERROR(klogctl(READ_ALL, NULL, 1), EINVAL);
    ERROR(klogctl(READ_ALL, buf, -1), EINVAL);
    ERROR(klogctl(READ_CLEAR, (char *)1, 1), EFAULT);
    ERROR(klogctl(READ, (char *)1, 1), EFAULT);
    ERROR(klogctl(CONSOLE_LEVEL, NULL, 0), EINVAL);
    ERROR(klogctl(CONSOLE_LEVEL, NULL, 9), EINVAL);
    CHECK(klogctl(READ, buf, 0) == 0);
    int n = klogctl(READ_ALL, buf, size);
    CHECK(n > 0 && n <= size && buf[0] == '<' && buf[n - 1] == '\n');
    CHECK(!memchr(buf, '\033', n));
    CHECK(klogctl(READ_ALL, copy, size) >= n && !memcmp(buf, copy, n));
    CHECK(klogctl(READ_ALL, copy, 1) == 1 && copy[0] == '\n');
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(setuid(1000) == 0);
        ERROR(klogctl(READ_ALL, buf, size), EPERM);
        ERROR(klogctl(CLEAR, NULL, 0), EPERM);
        ERROR(klogctl(CONSOLE_OFF, NULL, 0), EPERM);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);

    if (argc == 2 && !strcmp(argv[1], "--clear")) {
        CHECK(klogctl(CONSOLE_OFF, NULL, 0) == 0);
        CHECK(klogctl(CONSOLE_ON, NULL, 0) == 0);
        CHECK(klogctl(CONSOLE_LEVEL, NULL, 8) == 0);
        int unread = klogctl(SIZE_UNREAD, NULL, 0);
        CHECK(unread >= n && unread <= size);
        CHECK(klogctl(READ_CLEAR, copy, size) >= n && !memcmp(buf, copy, n));
        CHECK(klogctl(READ_ALL, copy, size) == 0);
        CHECK(klogctl(CLEAR, NULL, 0) == 0);
        CHECK(klogctl(SIZE_UNREAD, NULL, 0) == unread);
        CHECK(klogctl(READ, copy, 1) == 1 && copy[0] == buf[0]);
        CHECK(klogctl(SIZE_UNREAD, NULL, 0) == unread - 1);
        CHECK(klogctl(READ, copy + 1, size - 1) == unread - 1);
        CHECK(!memcmp(buf, copy, n) && klogctl(SIZE_UNREAD, NULL, 0) == 0);
        struct sigaction sa = { .sa_handler = timeout };
        sigemptyset(&sa.sa_mask);
        CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
        ualarm(100000, 0);
        ERROR(klogctl(READ, buf, size), EINTR);
        CHECK(interrupted);
    }
    CHECK(klogctl(CLOSE, NULL, 0) == 0);
    free(copy);
    free(buf);
    puts("klogctl test PASSED");
    return 0;
}
