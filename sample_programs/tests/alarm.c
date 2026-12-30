// ITIMER_REAL lifetime, cancellation, and interruption of blocked UDP reads.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "alarm line %d (%s), errno %d\n", \
    __LINE__, #test, errno); return 1; } } while (0)

static volatile sig_atomic_t count;
static unsigned char alt[32768];
static volatile sig_atomic_t used_alt;

static void received(int sig) {
    int saved = errno;
    stack_t current, off = { .ss_flags = SS_DISABLE };
    uintptr_t sp = (uintptr_t)&current;
    if (sig == SIGALRM && sp >= (uintptr_t)alt && sp < (uintptr_t)(alt + sizeof(alt)) &&
        sigaltstack(NULL, &current) == 0 && (current.ss_flags & SS_ONSTACK) &&
        sigaltstack(&off, NULL) == -1 && errno == EPERM)
        ++used_alt;
    ++count;
    errno = saved;
}

int main(int argc, char **argv) {
    struct itimerval left;
    stack_t stack = { .ss_sp = alt, .ss_size = sizeof(alt) }, old;
    CHECK(sigaltstack(NULL, &old) == 0 && (old.ss_flags & SS_DISABLE));
    if (argc > 1) {
        CHECK(getitimer(ITIMER_REAL, &left) == 0 && timerisset(&left.it_value));
        CHECK(alarm(0) > 0);
        return 0;
    }
    stack_t small = { .ss_sp = alt, .ss_size = 32 };
    CHECK(sigaltstack(&small, NULL) == -1 && errno == ENOMEM);
    CHECK(sigaltstack(&stack, &old) == 0 && (old.ss_flags & SS_DISABLE));
    struct sigaction sa = { .sa_handler = received, .sa_flags = SA_ONSTACK };
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
    CHECK(syscall(SYS_alarm, 5) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(sigaltstack(NULL, &old) == 0 && old.ss_sp == alt && old.ss_size == sizeof(alt));
        CHECK(getitimer(ITIMER_REAL, &left) == 0 && !timerisset(&left.it_value));
        CHECK(alarm(5) == 0);
        execl(argv[0], argv[0], "exec", (char *)NULL);
        return 1;
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    struct itimerval invalid = { .it_value = { 0, 1000000 } };
    CHECK(setitimer(ITIMER_REAL, &invalid, NULL) == -1 && errno == EINVAL);
    CHECK(alarm(0) > 0);
    CHECK(getitimer(ITIMER_REAL, &left) == 0 && !timerisset(&left.it_value));

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    char buf[4];
    struct itimerval periodic = { .it_interval = { 0, 100000 }, .it_value = { 0, 100000 } };
    CHECK(setitimer(ITIMER_REAL, &periodic, NULL) == 0);
    for (int i = 0; i < 2; ++i) {
        CHECK(recv(fd, buf, sizeof(buf), 0) == -1 && errno == EINTR);
        CHECK(count >= i + 1 && used_alt == count);
        CHECK(sigaltstack(NULL, &old) == 0 && old.ss_flags == 0 && old.ss_sp == alt);
    }
    struct itimerval disarm = {0};
    CHECK(setitimer(ITIMER_REAL, &disarm, &left) == 0 && left.it_interval.tv_usec == 100000);
    sig_atomic_t before = count;
    CHECK(usleep(150000) == 0 && count == before);
    stack_t off = { .ss_flags = SS_DISABLE };
    CHECK(sigaltstack(&off, NULL) == 0);
    CHECK(sigaltstack(NULL, &old) == 0 && (old.ss_flags & SS_DISABLE));
    CHECK(close(fd) == 0);
    puts("alarm test PASSED");
    return 0;
}
