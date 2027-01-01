// Event multiplexing, pending signal masks and per-process POSIX timers.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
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

static void stream_edges(void) {
    int ep = epoll_create1(0), pair[2];
    struct epoll_event ev = {.events=EPOLLIN | EPOLLET}, got;
    CHECK(ep >= 0);
    for (int local = 0; local < 2; ++local) {
        if (local)
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
        else
            CHECK(!pipe2(pair, O_NONBLOCK));
        CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, pair[0], &ev));
        // Two separate notifications, even though the first byte is unread.
        for (int i = 0; i < 2; ++i) {
            CHECK(write(pair[1], "x", 1) == 1);
            CHECK(epoll_wait(ep, &got, 1, 100) == 1 && got.events == EPOLLIN);
            CHECK(!epoll_wait(ep, &got, 1, 0));
        }
        char bytes[2];
        CHECK(read(pair[0], bytes, 1) == 1 && !epoll_wait(ep, &got, 1, 0));
        CHECK(!close(pair[1]));
        CHECK(epoll_wait(ep, &got, 1, 100) == 1 && (got.events & EPOLLHUP));
        CHECK(read(pair[0], bytes, 2) == 1 && !read(pair[0], bytes, 1));
        close(pair[0]);
    }

    // A short frame needs an atomic write. Only one byte of space remains
    // when the writer gets EAGAIN, then the peer drains the pipe in one go.
    CHECK(!pipe2(pair, O_NONBLOCK));
    ev.events = EPOLLOUT | EPOLLET;
    CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, pair[1], &ev));
    CHECK(epoll_wait(ep, &got, 1, 0) == 1 && got.events == EPOLLOUT);
    int capacity = fcntl(pair[1], F_GETPIPE_SZ);
    CHECK(capacity >= PIPE_BUF);
    char *data = calloc(capacity, 1);
    CHECK(data && write(pair[1], data, capacity - 1) == capacity - 1);
    CHECK(write(pair[1], "ping", 4) == -1 && errno == EAGAIN);
    CHECK(read(pair[0], data, capacity) == capacity - 1);
    CHECK(epoll_wait(ep, &got, 1, 100) == 1 && got.events == EPOLLOUT);
    CHECK(write(pair[1], "ping", 4) == 4 && !epoll_wait(ep, &got, 1, 0));
    free(data);
    close(pair[0]); close(pair[1]); close(ep);
}

static int64_t monotonic_ns(void) {
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static void deadlines(void) {
    int ep = epoll_create1(0);
    struct epoll_event event;
    CHECK(ep >= 0);
    for (int i = 0; i < 3; ++i) {
        int64_t start = monotonic_ns();
        CHECK(!epoll_wait(ep, &event, 1, 10));
        CHECK(monotonic_ns() - start >= 10000000);
    }
    close(ep);
}

static void eventfd_edges(void) {
    int ep = epoll_create1(0), fd = eventfd(0, EFD_NONBLOCK);
    struct epoll_event ev = {.events=EPOLLIN | EPOLLET, .data.fd=fd}, got;
    eventfd_t count;
    CHECK(ep >= 0 && fd >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    int copy = dup(fd);
    CHECK(copy >= 0 && !eventfd_write(fd, 1));
    CHECK(epoll_wait(ep, &got, 1, 0) == 1 && got.events == EPOLLIN);
    CHECK(!epoll_wait(ep, &got, 1, 0));

    // Async runtimes can wake a waiter again without draining the counter.
    CHECK(!eventfd_write(copy, 1) && !eventfd_write(copy, 1));
    struct pollfd probe = {ep, POLLIN, 0};
    CHECK(poll(&probe, 1, 0) == 1 && probe.revents == POLLIN);
    CHECK(epoll_wait(ep, &got, 1, 0) == 1 && got.data.fd == fd);
    CHECK(!epoll_wait(ep, &got, 1, 0));
    CHECK(eventfd_write(fd, UINT64_MAX - 1) == -1 && errno == EAGAIN);
    CHECK(!epoll_wait(ep, &got, 1, 0));
    CHECK(!eventfd_read(fd, &count) && count == 3);
    CHECK(!epoll_wait(ep, &got, 1, 0));

    ev.events = EPOLLOUT | EPOLLET;
    CHECK(!epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev));
    CHECK(epoll_wait(ep, &got, 1, 0) == 1 && got.events == EPOLLOUT);
    CHECK(!eventfd_write(fd, 1) && !epoll_wait(ep, &got, 1, 0));
    CHECK(!eventfd_read(copy, &count) && count == 1);
    CHECK(epoll_wait(ep, &got, 1, 0) == 1 && got.events == EPOLLOUT);
    CHECK(!epoll_wait(ep, &got, 1, 0));
    close(copy);

    // Only the child keeps the counter open while the parent waits.
    ev.events = EPOLLIN | EPOLLET;
    CHECK(!epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev));
    int ack[2], status;
    CHECK(!pipe(ack));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        char byte;
        close(ack[1]);
        _exit(eventfd_write(fd, 1) || read(ack[0], &byte, 1) != 1);
    }
    close(ack[0]); close(fd);
    CHECK(epoll_wait(ep, &got, 1, 1000) == 1 && got.data.fd == fd);
    CHECK(write(ack[1], "x", 1) == 1);
    CHECK(waitpid(child, &status, 0) == child && !status);
    close(ack[1]); close(ep);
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

static void child_monitor(void) {
    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    sigaddset(&mask, SIGUSR2);
    CHECK(!sigprocmask(SIG_BLOCK, &mask, &old));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) _exit(23);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WEXITSTATUS(status) == 23);
    // A blocked SIGCHLD can arrive before the monitor creates its descriptor.
    int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
    struct signalfd_siginfo info[2];
    struct pollfd pfd = {fd, POLLIN, 0};
    CHECK(poll(&pfd, 1, 0) == 1 && pfd.revents == POLLIN);
    CHECK(read(fd, info, 127) == -1 && errno == EINVAL);
    CHECK(read(fd, info, sizeof(info)) == sizeof(*info));
    CHECK(info[0].ssi_signo == SIGCHLD && info[0].ssi_code == CLD_EXITED);
    CHECK(info[0].ssi_pid == (unsigned)pid && info[0].ssi_status == 23);
    CHECK(info[0].ssi_uid == getuid());
    CHECK(read(fd, info, sizeof(info)) == -1 && errno == EAGAIN);
    int copy = dup(fd);
    CHECK(copy >= 0 && !fcntl(copy, F_GETFD));
    sigdelset(&mask, SIGUSR2);
    CHECK(signalfd(copy, &mask, 0) == copy);
    CHECK(!kill(getpid(), SIGUSR2) && !poll(&pfd, 1, 0));
    sigaddset(&mask, SIGUSR2);
    CHECK(syscall(SYS_signalfd, copy, &mask, 8) == copy);
    CHECK(poll(&pfd, 1, 0) == 1);
    CHECK(read(fd, info, sizeof(info)) == sizeof(*info) && info[0].ssi_signo == SIGUSR2);
    CHECK(info[0].ssi_pid == (unsigned)getpid());
    CHECK(syscall(SYS_signalfd4, -1, &mask, 7, 0) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_signalfd4, -1, NULL, 8, 0) == -1 && errno == EFAULT);
    CHECK(!close(copy) && !close(fd));
    CHECK(!sigprocmask(SIG_SETMASK, &old, NULL));
}

static void close_interval(void) {
    int fd = eventfd(0, 0);
    int a = fcntl(fd, F_DUPFD, 100), b = fcntl(fd, F_DUPFD, 120);
    CHECK(fd >= 0 && a >= 100 && b >= 120);
    CHECK(syscall(SYS_close_range, b, a, 0) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_close_range, a, b, 1) == -1 && errno == EINVAL);
    CHECK(!syscall(SYS_close_range, a, b, 4)); // CLOSE_RANGE_CLOEXEC
    CHECK(fcntl(a, F_GETFD) == FD_CLOEXEC && fcntl(b, F_GETFD) == FD_CLOEXEC);
    CHECK(!syscall(SYS_close_range, a, b, 2)); // CLOSE_RANGE_UNSHARE
    CHECK(fcntl(a, F_GETFD) == -1 && errno == EBADF);
    CHECK(fcntl(b, F_GETFD) == -1 && errno == EBADF);
    CHECK(!fcntl(fd, F_GETFD) && !close(fd));
}

// Make a nonblocking endpoint fd[0] and its peer fd[1].
static void endpoints(int kind, int fd[2]) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(addr);
    if (kind == 2) {
        struct termios raw;
        fd[0] = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
        CHECK(fd[0] >= 0 && !grantpt(fd[0]) && !unlockpt(fd[0]));
        fd[1] = open(ptsname(fd[0]), O_RDWR | O_NOCTTY);
        CHECK(fd[1] >= 0 && !tcgetattr(fd[1], &raw));
        cfmakeraw(&raw);
        CHECK(!tcsetattr(fd[1], TCSANOW, &raw));
        return;
    }
    int s = socket(AF_INET, kind ? SOCK_DGRAM : SOCK_STREAM, 0);
    CHECK(s >= 0 && !bind(s, (void *)&addr, size) && !getsockname(s, (void *)&addr, &size));
    CHECK(kind || !listen(s, 1));
    fd[1] = socket(AF_INET, kind ? SOCK_DGRAM : SOCK_STREAM, 0);
    CHECK(fd[1] >= 0 && !connect(fd[1], (void *)&addr, size));
    fd[0] = kind ? s : accept(s, NULL, NULL);
    CHECK(fd[0] >= 0 && !fcntl(fd[0], F_SETFL, O_NONBLOCK));
    CHECK(kind || !close(s));
}

struct waiter {
    int ep, wake[2];
};

// Report each edge to another thread, which does the I/O meanwhile.
static void *wait_edges(void *arg) {
    struct waiter *w = arg;
    struct epoll_event got;
    for (;;) {
        int n = epoll_wait(w->ep, &got, 1, 2000);
        CHECK(n >= 0);
        if (!n || got.data.u32 == 1)
            return NULL;
        CHECK(write(w->wake[1], "e", 1) == 1);
    }
}

// A short read from a stream also shows that it is empty.
static void drain_edges(int fd, int wake, int acks, int stream) {
    char buf[64];
    while (read(wake, buf, 1) == 1) {
        ssize_t n;
        do {
            n = read(fd, buf, sizeof(buf));
            CHECK(n > 0 || (n == -1 && errno == EAGAIN));
            CHECK(n < 0 || write(acks, buf, n) == n);
        } while (n == sizeof(buf) || (n > 0 && !stream));
    }
    exit(0);
}

// The second write of a round races with the drain of the first and with
// a call that is already waiting. Drain in a child that shares the
// descriptor, because the kernel never runs two system calls of the same
// process at once.
static void split_edges(void) {
    enum { ROUNDS = 1000 };
    for (int kind = 0; kind < 3; ++kind) {
        int fd[2], acks[2], stop = eventfd(0, 0);
        struct waiter w = {.ep = epoll_create1(0)};
        endpoints(kind, fd);
        CHECK(stop >= 0 && w.ep >= 0 && !pipe(acks) && !pipe(w.wake));
        struct epoll_event ev = {.events = EPOLLIN | EPOLLET}, quit = {.events = EPOLLIN, .data.u32 = 1};
        CHECK(!epoll_ctl(w.ep, EPOLL_CTL_ADD, fd[0], &ev));
        CHECK(!epoll_ctl(w.ep, EPOLL_CTL_ADD, stop, &quit));
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            close(w.wake[1]);
            drain_edges(fd[0], w.wake[0], acks[1], kind != 1);
        }
        pthread_t waiting;
        CHECK(!pthread_create(&waiting, NULL, wait_edges, &w));
        for (int round = 0; round < ROUNDS; ++round) {
            char buf[2];
            CHECK(write(fd[1], "x", 1) == 1);
            int64_t second = monotonic_ns() + round * 7919 % 1500 * 1000;
            while (monotonic_ns() < second);
            CHECK(write(fd[1], "x", 1) == 1);
            for (int seen = 0; seen < 2;) {
                struct pollfd ack = {acks[0], POLLIN, 0};
                if (poll(&ack, 1, 1000) != 1) {
                    fprintf(stderr, "events: lost an edge on kind %d in round %d\n", kind, round);
                    kill(child, SIGKILL);
                    exit(1);
                }
                ssize_t n = read(acks[0], buf, sizeof(buf));
                CHECK(n > 0);
                seen += n;
            }
        }
        CHECK(!eventfd_write(stop, 1) && !pthread_join(waiting, NULL));
        int status;
        CHECK(!close(w.wake[1]) && waitpid(child, &status, 0) == child && !status);
        close(w.wake[0]); close(acks[0]); close(acks[1]);
        close(fd[0]); close(fd[1]); close(stop); close(w.ep);
    }

    // sendfile fills the socket while another thread waits for space.
    int fd[2], file = open("/tmp/events.sendfile", O_RDWR | O_CREAT | O_TRUNC, 0600);
    struct waiter w = {.ep = epoll_create1(0)};
    struct epoll_event ev = {.events = EPOLLOUT | EPOLLET}, got;
    char block[4096] = {0};
    endpoints(0, fd);
    CHECK(file >= 0 && !unlink("/tmp/events.sendfile") && !ftruncate(file, 1 << 20));
    CHECK(w.ep >= 0 && !pipe(w.wake) && !epoll_ctl(w.ep, EPOLL_CTL_ADD, fd[0], &ev));
    CHECK(epoll_wait(w.ep, &got, 1, 1000) == 1 && got.events == EPOLLOUT);
    pthread_t waiting;
    CHECK(!pthread_create(&waiting, NULL, wait_edges, &w));
    CHECK(!usleep(20000));
    size_t sent = 0;
    for (;;) {
        off_t offset = 0;
        ssize_t n = sendfile(fd[0], file, &offset, 65536);
        if (n < 0) {
            CHECK(errno == EAGAIN);
            struct pollfd space = {fd[0], POLLOUT, 0};
            if (!poll(&space, 1, 50))
                break;
            continue;
        }
        sent += n;
    }
    struct pollfd edge = {w.wake[0], POLLIN, 0};
    while (poll(&edge, 1, 0) == 1)
        CHECK(read(w.wake[0], block, 1) == 1);
    for (size_t n = 0; n < sent;) {
        ssize_t got = read(fd[1], block, sizeof(block));
        CHECK(got > 0);
        n += got;
    }
    CHECK(poll(&edge, 1, 1000) == 1);
    CHECK(!pthread_join(waiting, NULL));
    close(w.wake[0]); close(w.wake[1]); close(w.ep); close(file);
    close(fd[0]); close(fd[1]);
}

int main(void) {
    child_monitor();
    close_interval();
    multiplex();
    stream_edges();
    deadlines();
    eventfd_edges();
    split_edges();
    timers();
    puts("epoll and POSIX timers PASSED");
    return 0;
}
