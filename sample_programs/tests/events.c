// Event multiplexing, pending signal masks and per-process POSIX timers.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "events line %d (%s), errno %d\n", __LINE__, #expr, errno); \
    exit(1); \
} } while (0)

static void multiplex(void) {
    int p[2], q[2], e = epoll_create1(EPOLL_CLOEXEC), nested = epoll_create(1);
    struct epoll_event ev = {.events=EPOLLIN | EPOLLET, .data.u64=0xaabbccdd11223344ULL}, got;
    CHECK(e >= 0 && nested >= 0 && !pipe(p) && !pipe(q));
    CHECK(epoll_create1(2) == -1 && errno == EINVAL);
    CHECK(fcntl(e, F_GETFD) == FD_CLOEXEC);
    int copy = dup(e);
    CHECK(copy >= 0 && !fcntl(copy, F_GETFD));
    CHECK(epoll_ctl(e, EPOLL_CTL_ADD, copy, &ev) == -1 && errno == EINVAL);
    CHECK(!epoll_ctl(e, EPOLL_CTL_ADD, p[0], &ev));
    CHECK(epoll_ctl(copy, EPOLL_CTL_ADD, p[0], &ev) == -1 && errno == EEXIST);
    CHECK(!epoll_ctl(nested, EPOLL_CTL_ADD, e, &ev));
    CHECK(epoll_ctl(e, EPOLL_CTL_ADD, nested, &ev) == -1 && errno == ELOOP);
    CHECK(!epoll_wait(e, &got, 1, 0));
    CHECK(write(p[1], "ab", 2) == 2);
    struct pollfd pollfd = {nested, POLLIN, 0};
    CHECK(poll(&pollfd, 1, 100) == 1 && pollfd.revents == POLLIN);
    CHECK(epoll_wait(nested, &got, 1, 0) == 1);
    CHECK(epoll_wait(copy, &got, 1, 100) == 1 && got.data.u64 == ev.data.u64);
    char b[2];
    CHECK(read(p[0], b, 1) == 1 && !epoll_wait(e, &got, 1, 0));
    CHECK(read(p[0], b, 1) == 1 && write(p[1], "x", 1) == 1);
    struct timespec ts = {0, 5000000};
    CHECK(syscall(441, e, &got, 1, &ts, NULL, 8) == 1); // x86-64 epoll_pwait2
    ev.events = EPOLLIN | EPOLLONESHOT;
    CHECK(!epoll_ctl(e, EPOLL_CTL_MOD, p[0], &ev));
    CHECK(syscall(SYS_epoll_wait, e, NULL, 1, 0) == -1 && errno == EFAULT);
    CHECK(epoll_wait(e, &got, 1, 0) == 1 && !epoll_wait(e, &got, 1, 0));
    CHECK(!epoll_ctl(e, EPOLL_CTL_MOD, p[0], &ev) && epoll_wait(e, &got, 1, 0) == 1);
    ev.events = EPOLLIN;
    CHECK(!epoll_ctl(e, EPOLL_CTL_MOD, p[0], &ev));
    ev.data.u64++;
    CHECK(!epoll_ctl(e, EPOLL_CTL_ADD, q[0], &ev) && write(q[1], "z", 1) == 1);
    CHECK(epoll_wait(e, &got, 1, 0) == 1);
    uint64_t first = got.data.u64;
    CHECK(epoll_wait(e, &got, 1, 0) == 1 && got.data.u64 != first);
    CHECK(!epoll_ctl(e, EPOLL_CTL_DEL, q[0], NULL));
    int reader = dup(p[0]);
    CHECK(reader >= 0 && !close(p[0]) && epoll_wait(e, &got, 1, 0) == 1);
    CHECK(!close(reader) && !epoll_wait(e, &got, 1, 0));
    close(q[0]); close(q[1]); close(p[1]);
    close(copy); close(nested); close(e);
}

static volatile sig_atomic_t fired, overrun;
static void signal_handler(int sig, siginfo_t *info, void *ctx) {
    (void)ctx;
    if (sig == SIGUSR1 && info->si_code == SI_TIMER &&
        (uintptr_t)info->si_value.sival_ptr == 0x1122334455667788ULL) {
        overrun = info->si_overrun;
        fired++;
    }
}

static void timers(void) {
    timer_t timer;
    struct sigaction sa = {.sa_sigaction=signal_handler, .sa_flags=SA_SIGINFO};
    struct sigevent ev = {.sigev_notify=SIGEV_SIGNAL, .sigev_signo=SIGUSR1,
        .sigev_value.sival_ptr=(void *)(uintptr_t)0x1122334455667788ULL};
    sigset_t mask, old, current;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(!sigaction(SIGUSR1, &sa, NULL) && !sigprocmask(SIG_BLOCK, &mask, &old));
    CHECK(!timer_create(CLOCK_MONOTONIC, &ev, &timer));
    struct itimerspec setting = {{0, 1000000}, {0, 1000000}}, was;
    CHECK(!timer_settime(timer, 0, &setting, &was));
    CHECK(!was.it_value.tv_sec && !was.it_value.tv_nsec);
    int e = epoll_create1(0);
    struct epoll_event got;
    CHECK(e >= 0 && !epoll_wait(e, &got, 1, 120) && !fired);
    CHECK(!timer_gettime(timer, &was) && was.it_interval.tv_nsec == 1000000);
    CHECK(epoll_pwait(e, &got, 1, 500, &old) == -1 && errno == EINTR);
    CHECK(fired == 1 && overrun > 0 && timer_getoverrun(timer) == overrun);
    CHECK(!sigprocmask(SIG_SETMASK, NULL, &current) && sigismember(&current, SIGUSR1));
    setting.it_value.tv_nsec = 1000000000;
    CHECK(timer_settime(timer, 0, &setting, NULL) == -1 && errno == EINVAL);
    setting = (struct itimerspec){0};
    CHECK(!timer_settime(timer, 0, &setting, NULL) && !timer_delete(timer));
    CHECK(timer_gettime(timer, &was) == -1 && errno == EINVAL);
    CHECK(!sigprocmask(SIG_SETMASK, &old, NULL));
    ev.sigev_notify = SIGEV_NONE;
    CHECK(!timer_create(CLOCK_REALTIME, &ev, &timer));
    CHECK(!clock_gettime(CLOCK_REALTIME, &setting.it_value));
    setting.it_value.tv_sec++;
    CHECK(!timer_settime(timer, TIMER_ABSTIME, &setting, NULL));
    CHECK(!timer_gettime(timer, &was) && was.it_value.tv_sec <= 1);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) _exit(timer_gettime(timer, &was) == -1 && errno == EINVAL ? 0 : 1);
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    CHECK(!timer_delete(timer));
    close(e);
}

int main(void) {
    multiplex();
    timers();
    puts("epoll and POSIX timers PASSED");
    return 0;
}
