// poll, select and epoll must wake for every kind of descriptor, promptly and
// without losing an event. Prints the median latency for each of them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "wakeups line %d (%s), errno %d\n", __LINE__, #expr, errno); \
    exit(1); \
} } while (0)

enum { ROUNDS = 40, LIMIT = 2000 }; // A lost wakeup shows up after LIMIT ms.
enum { POLL, SELECT, EPOLL, EDGE, NESTED, MODES };
static const char *const modes[] = {"poll", "select", "epoll", "epoll-et", "nested"};

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}

static void pause_us(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) && errno == EINTR);
}

static int add(int set, int fd, uint32_t events) {
    struct epoll_event ev = {.events = events, .data.fd = fd};
    return epoll_ctl(set, EPOLL_CTL_ADD, fd, &ev);
}

// Sleep until fd is ready for events, without checking it beforehand.
static int wait_for(int mode, int set, int fd, short events) {
    struct epoll_event got;
    if (mode == SELECT) {
        struct timeval t = {LIMIT / 1000, 0};
        fd_set s;
        FD_ZERO(&s);
        FD_SET(fd, &s);
        return select(fd + 1, events == POLLIN ? &s : NULL, events == POLLOUT ? &s : NULL, NULL, &t);
    }
    if (mode == POLL) {
        struct pollfd p = {fd, events, 0};
        return poll(&p, 1, LIMIT) == 1 && p.revents & events;
    }
    return epoll_wait(set, &got, 1, LIMIT);
}

struct source {
    const char *name;
    int fd;         // watched by the waiting process
    short events;
    void (*fire)(struct source *);
    void (*consume)(struct source *);
    int peer;
    size_t size;
};

static void fire_bytes(struct source *s) { char c[8] = {1}; CHECK(write(s->peer, c, s->size) == (ssize_t)s->size); }
static void consume_bytes(struct source *s) { char c[8]; CHECK(read(s->fd, c, s->size) == (ssize_t)s->size); }
static void fire_line(struct source *s) { CHECK(write(s->peer, "x\n", 2) == 2); }
static void drain(struct source *s) { char b[4096]; while (read(s->peer, b, sizeof b) > 0); }
static void fill(struct source *s) {
    static char b[4096];
    while (write(s->fd, b, sizeof b) > 0);
    CHECK(errno == EAGAIN);
}
static void fire_signal(struct source *s) { CHECK(!kill(s->peer, SIGUSR1)); }
static void consume_signal(struct source *s) { struct signalfd_siginfo i; CHECK(read(s->fd, &i, sizeof i) == sizeof i); }
static struct sockaddr_storage address;
static socklen_t address_len;
static void fire_connect(struct source *s) {
    int c = socket(address.ss_family, SOCK_STREAM, 0);
    CHECK(c >= 0 && !connect(c, (void *)&address, address_len) && !close(c));
}
static void consume_connect(struct source *s) { int c = accept(s->fd, NULL, NULL); CHECK(c >= 0 && !close(c)); }

static int by_value(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

// The child waits, the parent causes the event a moment later. Both stamp the
// shared monotonic clock. Returns the median latency in microseconds.
static double measure(struct source *s, int mode) {
    int go[2], done[2], set = epoll_create1(0), outer = epoll_create1(0);
    CHECK(set >= 0 && outer >= 0 && !pipe(go) && !pipe(done));
    CHECK(!add(set, s->fd, (s->events == POLLIN ? EPOLLIN : EPOLLOUT) | (mode == EDGE ? EPOLLET : 0)));
    CHECK(!add(outer, set, EPOLLIN));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char c;
        if (s->fire == fire_signal) {
            // Signals belong to a process, so the reader opens its own.
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGUSR1);
            CHECK(signalfd(s->fd, &mask, 0) == s->fd);
        }
        for (int i = 0; i < ROUNDS; i++) {
            if (s->events == POLLOUT) fill(s);
            if (mode == EDGE) { struct epoll_event e; while (epoll_wait(set, &e, 1, 0) > 0); }
            CHECK(write(done[1], "r", 1) == 1);
            if (wait_for(mode, mode == NESTED ? outer : set, s->fd, s->events) != 1) {
                fprintf(stderr, "%s: %s missed wakeup %d\n", s->name, modes[mode], i);
                _exit(1);
            }
            uint64_t t = now();
            if (s->consume) s->consume(s);
            CHECK(write(done[1], &t, sizeof t) == sizeof t && read(go[0], &c, 1) == 1);
        }
        _exit(0);
    }
    CHECK(!close(done[1]));
    if (s->fire == fire_signal) s->peer = pid;
    uint64_t taken[ROUNDS];
    for (int i = 0; i < ROUNDS; i++) {
        char c;
        uint64_t t;
        if (read(done[0], &c, 1) != 1) break;
        pause_us(300 + i * 137 % 1000); // Let it fall asleep.
        uint64_t start = now();
        s->fire(s);
        if (read(done[0], &t, sizeof t) != sizeof t) break;
        taken[i] = t > start ? t - start : 0;
        CHECK(write(go[1], "g", 1) == 1);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (status) exit(1);
    close(go[0]); close(go[1]); close(done[0]); close(set); close(outer);
    qsort(taken, ROUNDS, sizeof *taken, by_value);
    return taken[ROUNDS / 2] / 1e3;
}

static void nonblocking(int fd) { CHECK(!fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)); }

static void sources(void) {
    int p[2], q[2], u[2], v[2], d[2], e, sig, l, t, c, udp[2];
    CHECK(!pipe(p) && !pipe(q) && !socketpair(AF_UNIX, SOCK_STREAM, 0, u));
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, v) && !socketpair(AF_UNIX, SOCK_DGRAM, 0, d));
    nonblocking(q[0]); nonblocking(q[1]); nonblocking(v[0]); nonblocking(v[1]);
    CHECK((e = eventfd(0, 0)) >= 0);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(!sigprocmask(SIG_BLOCK, &mask, NULL) && (sig = signalfd(-1, &mask, 0)) >= 0);
    // A local listener and a loopback one take the same connections.
    struct sockaddr_un name = {.sun_family = AF_UNIX};
    snprintf(name.sun_path + 1, 32, "wakeups-%d", getpid());
    int local = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(local >= 0 && !bind(local, (void *)&name, sizeof name) && !listen(local, 8));
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof in;
    l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(l >= 0 && !bind(l, (void *)&in, len) && !listen(l, 4) && !getsockname(l, (void *)&in, &len));
    c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c >= 0 && !connect(c, (void *)&in, len) && (t = accept(l, NULL, NULL)) >= 0);
    for (int i = 0; i < 2; i++) {
        struct sockaddr_in any = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        CHECK((udp[i] = socket(AF_INET, SOCK_DGRAM, 0)) >= 0 && !bind(udp[i], (void *)&any, sizeof any));
    }
    struct sockaddr_in to;
    len = sizeof to;
    CHECK(!getsockname(udp[0], (void *)&to, &len) && !connect(udp[1], (void *)&to, len));
    int master = posix_openpt(O_RDWR | O_NOCTTY), slave;
    CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
    CHECK((slave = open(ptsname(master), O_RDWR | O_NOCTTY)) >= 0);
    struct termios raw;
    CHECK(!tcgetattr(slave, &raw));
    raw.c_lflag &= ~(ECHO | ICANON);
    raw.c_iflag = raw.c_oflag = 0;
    CHECK(!tcsetattr(slave, TCSANOW, &raw));
    struct source all[] = {
        {"pipe", p[0], POLLIN, fire_bytes, consume_bytes, p[1], 1},
        {"pipe space", q[1], POLLOUT, drain, NULL, q[0], 0},
        {"eventfd", e, POLLIN, fire_bytes, consume_bytes, e, 8},
        {"signalfd", sig, POLLIN, fire_signal, consume_signal, 0, 0},
        {"unix stream", u[0], POLLIN, fire_bytes, consume_bytes, u[1], 1},
        {"unix space", v[1], POLLOUT, drain, NULL, v[0], 0},
        {"unix dgram", d[0], POLLIN, fire_bytes, consume_bytes, d[1], 1},
        {"unix accept", local, POLLIN, fire_connect, consume_connect, 1, 0},
        {"tcp", t, POLLIN, fire_bytes, consume_bytes, c, 1},
        {"tcp accept", l, POLLIN, fire_connect, consume_connect, 0, 0},
        {"udp", udp[0], POLLIN, fire_bytes, consume_bytes, udp[1], 1},
        {"pty slave", slave, POLLIN, fire_line, consume_bytes, master, 2},
        {"pty master", master, POLLIN, fire_line, consume_bytes, slave, 2},
    };
    printf("median wake latency (us)\n%-12s", "");
    for (int m = 0; m < MODES; m++) printf(" %9s", modes[m]);
    puts("");
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
        struct source *s = &all[i];
        if (s->fire == fire_connect) {
            address_len = sizeof address;
            CHECK(!getsockname(s->fd, (void *)&address, &address_len));
        }
        printf("%-12s", s->name);
        for (int m = 0; m < MODES; m++) {
            printf(" %9.1f", measure(s, m));
            fflush(stdout);
        }
        puts("");
    }
}

static int shared;
static void *add_later(void *arg) {
    pause_us(5000);
    CHECK(!add(shared, *(int *)arg, EPOLLIN));
    return NULL;
}
static void *shutdown_later(void *arg) {
    pause_us(5000);
    CHECK(!shutdown(*(int *)arg, SHUT_RDWR));
    return NULL;
}
static void on_signal(int n) {}

// Changes to the waited set, closes, timeouts and signals.
static void transitions(void) {
    struct epoll_event got;
    pthread_t t;
    int p[2], q[2], u[2];
    CHECK(!pipe(p) && !pipe(q) && write(p[1], "x", 1) == 1);
    CHECK((shared = epoll_create1(0)) >= 0 && !add(shared, q[0], EPOLLIN));
    uint64_t start = now();
    CHECK(!pthread_create(&t, NULL, add_later, &p[0]));
    CHECK(epoll_wait(shared, &got, 1, LIMIT) == 1 && got.data.fd == p[0]);
    CHECK(now() - start < LIMIT * 1000000ull && !pthread_join(t, NULL));

    // The last writer leaves while the reader waits for data.
    struct pollfd fd = {q[0], POLLIN, 0};
    pid_t pid = fork();
    if (!pid) { close(q[1]); CHECK(poll(&fd, 1, LIMIT) == 1 && fd.revents == POLLHUP); _exit(0); }
    pause_us(5000);
    close(q[1]);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);

    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, u));
    fd = (struct pollfd){u[0], POLLIN, 0};
    CHECK(!pthread_create(&t, NULL, shutdown_later, &u[1]));
    CHECK(poll(&fd, 1, LIMIT) == 1 && fd.revents & POLLHUP && !pthread_join(t, NULL));

    // Nothing else is due, so these depend on the timer queue alone.
    CHECK(!pipe(q));
    fd = (struct pollfd){q[0], POLLIN, 0};
    for (int ms = 1; ms <= 40; ms += 13) {
        start = now();
        CHECK(!poll(&fd, 1, ms));
        uint64_t took = now() - start;
        CHECK(took >= ms * 1000000ull && took < (ms + 500) * 1000000ull);
        start = now();
        CHECK(!epoll_wait(epoll_create1(0), &got, 1, ms) && now() - start >= ms * 1000000ull);
        struct timeval tv = {0, ms * 1000};
        start = now();
        CHECK(!select(0, NULL, NULL, NULL, &tv) && now() - start >= ms * 1000000ull);
    }
    struct sigaction act = {.sa_handler = on_signal};
    CHECK(!sigaction(SIGUSR2, &act, NULL));
    pid = fork();
    if (!pid) { CHECK(poll(&fd, 1, -1) == -1 && errno == EINTR); _exit(0); }
    pause_us(5000);
    CHECK(!kill(pid, SIGUSR2) && waitpid(pid, &status, 0) == pid && !status);
}

// Many processes wait for one event, and for none. Report the CPU time the
// idle ones use, which should not depend on how long they wait.
static void idle(int count) {
    int p[2], status;
    CHECK(!pipe(p));
    for (int i = 0; i < count; i++) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            close(p[1]);
            struct pollfd fd = {p[0], POLLIN, 0};
            CHECK(poll(&fd, 1, 60000) == 1 && fd.revents == POLLHUP);
            _exit(0);
        }
    }
    pause_us(200000);
    FILE *f = fopen("/proc/stat", "r");
    unsigned long long a[4], b[4];
    CHECK(f && fscanf(f, "cpu %llu %llu %llu %llu", a, a + 1, a + 2, a + 3) == 4 && !fclose(f));
    uint64_t start = now();
    pause_us(1000000);
    CHECK((f = fopen("/proc/stat", "r")) && fscanf(f, "cpu %llu %llu %llu %llu", b, b + 1, b + 2, b + 3) == 4);
    double busy = (b[0] + b[1] + b[2] - a[0] - a[1] - a[2]) / 100.0 / ((now() - start) / 1e9);
    close(p[1]);
    for (int i = 0; i < count; i++) CHECK(wait(&status) > 0 && !status);
    printf("%d idle pollers used %.2f CPUs\n", count, busy);
}

int main(void) {
    alarm(80);
    sources();
    transitions();
    idle(200);
    puts("wakeups OK");
}
