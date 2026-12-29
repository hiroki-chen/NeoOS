// Exercise the x86-64 privilege boundary and the random interfaces in NeoOS.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "security test failed at line %d (%s), errno=%d\n", \
            __LINE__, #expr, errno); return 1; \
} } while (0)

static int user_flags(void) {
    unsigned long flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags));
    return (flags & (0x3000 | 0x200)) == 0x200;
}

static volatile sig_atomic_t handler_ok;

static void handler(int signo) {
    handler_ok = signo == SIGUSR1 && user_flags();
}

static int privileges(void) {
    CHECK(user_flags());
    CHECK(syscall(SYS_iopl, 3) == -1 && errno == EPERM);
    CHECK(syscall(SYS_ioperm, 0x80, 1, 1) == -1 && errno == EPERM);
    CHECK(signal(SIGUSR1, handler) != SIG_ERR);
    CHECK(kill(getpid(), SIGUSR1) == 0 && handler_ok && user_flags());

    for (int ignore = 0; ignore <= 1; ++ignore) {
        int status;
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            if (!user_flags() || (ignore && signal(SIGSEGV, SIG_IGN) == SIG_ERR))
                _exit(2);
            // Reading the POST port must cause #GP and leave the parent runnable.
            __asm__ volatile("inb $0x80, %%al" ::: "rax");
            _exit(3);
        }
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
    }
    return 0;
}

static int device(const char *path, int number, unsigned char *out) {
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    struct stat st;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && S_ISCHR(st.st_mode));
    CHECK(major(st.st_rdev) == 1 && minor(st.st_rdev) == (unsigned)number);
    CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));
    CHECK(syscall(SYS_read, fd, UINTPTR_MAX, 16) == -1 && errno == EFAULT);
    CHECK(read(fd, out, 256) == 256);
    CHECK(close(fd) == 0);
    return 0;
}

int main(void) {
    static unsigned char buf[8194];
    unsigned char a[256], b[256], zero[256] = {0};
    CHECK(privileges() == 0);
    const void *aux = (const void *)getauxval(AT_RANDOM);
    CHECK(aux && memcmp(aux, zero, 16) != 0);
    CHECK(getrandom(NULL, 0, 0) == 0);
    CHECK(getrandom(a, sizeof(a), 8) == -1 && errno == EINVAL);
    CHECK(getrandom(a, sizeof(a), GRND_RANDOM | 4) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_getrandom, UINTPTR_MAX, 16, 0) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_getrandom, 0, 16, 0) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_getrandom, 1, 16, 0) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_getrandom, (1UL << 47) - 8, 16, 0) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_getrandom, main, 16, 0) == -1 && errno == EFAULT);
    CHECK(getrandom(a, sizeof(a), 4) == sizeof(a));
    CHECK(getrandom(a, sizeof(a), GRND_NONBLOCK) == sizeof(a));
    CHECK(getrandom(b, sizeof(b), GRND_RANDOM) == sizeof(b));
    CHECK(memcmp(a, b, sizeof(a)) && memcmp(a, zero, sizeof(a)));
    CHECK(getrandom(buf + 1, sizeof(buf) - 2, 0) == sizeof(buf) - 2);
    CHECK(!buf[0] && !buf[sizeof(buf) - 1]);
    CHECK(memcmp(buf + 1, buf + 4097, 4096) != 0);
    CHECK(device("/dev/random", 8, a) == 0);
    CHECK(device("/dev/urandom", 9, b) == 0);
    CHECK(memcmp(a, b, sizeof(a)) && memcmp(a, zero, sizeof(a)));
    puts("security test PASSED");
    return 0;
}
