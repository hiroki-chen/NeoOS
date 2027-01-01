// PTY isolation, session ownership, job control and last-close semantics.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "PTY line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)

static int ready(int fd, int ms) {
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd, &set);
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    return select(fd + 1, &set, NULL, NULL, &tv);
}

static int read_until(int fd, const char *expected) {
    char buf[2048] = {0};
    size_t used = 0;
    while (used < sizeof(buf)-1 && ready(fd, 3000) == 1) {
        ssize_t n = read(fd, buf+used, sizeof(buf)-1-used);
        if (n <= 0) break;
        used += n;
        if (strstr(buf, expected)) return 1;
    }
    printf("waiting for %s, got %s\n", expected, buf);
    return 0;
}

static volatile sig_atomic_t resized;
static void resized_handler(int sig) {
    resized = sig == SIGWINCH;
}

static int hangup(void) {
    int master, status;
    pid_t pid = forkpty(&master, NULL, NULL, NULL);
    CHECK(pid >= 0);
    if (!pid) {
        if (signal(SIGWINCH, resized_handler) == SIG_ERR) _exit(2);
        if (write(1, "started", 7) != 7) _exit(3);
        while (!resized) usleep(10000);
        struct winsize got;
        if (ioctl(0, TIOCGWINSZ, &got) || got.ws_row != 41) _exit(4);
        if (write(1, "resized", 7) != 7) _exit(5);
        for (;;) pause();
    }
    CHECK(read_until(master, "started"));
    struct winsize size = {.ws_row=41, .ws_col=101};
    CHECK(ioctl(master, TIOCSWINSZ, &size) == 0 && read_until(master, "resized"));
    CHECK(close(master) == 0);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGHUP);
    return 0;
}

static int shell(void) {
    int master, status;
    pid_t pid = forkpty(&master, NULL, NULL, NULL);
    CHECK(pid >= 0);
    if (!pid) {
        execl("/busybox", "busybox", "ash", "-i", (char*)NULL);
        _exit(100);
    }
    CHECK(read_until(master, geteuid() == 0 ? "# " : "$ "));
    const char cmd[] = "echo remote-$((20+22))\r";
    CHECK(write(master, cmd, sizeof(cmd)-1) == sizeof(cmd)-1);
    CHECK(read_until(master, "remote-42"));
    CHECK(write(master, "exit\r", 5) == 5);
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    close(master);
    return 0;
}

static int flow(void) {
    int m, s, n = -1, on = 1;
    struct termios t;
    unsigned char buf[8];
    CHECK(!openpty(&m, &s, NULL, NULL, NULL));
    CHECK(!tcgetattr(s, &t));
    cfmakeraw(&t);
    t.c_iflag |= IXON;
    t.c_cc[VSTOP] = '!';
    t.c_cc[VSTART] = '+';
    CHECK(!tcsetattr(s, TCSANOW, &t));
    CHECK(!fcntl(s, F_SETFL, O_NONBLOCK));
    CHECK(!tcflow(s, TCOOFF));
    struct pollfd p = {s, POLLOUT, 0};
    CHECK(poll(&p, 1, 0) == 0);
    CHECK(write(s, "x", 1) == -1 && errno == EAGAIN);
    CHECK(!tcflow(s, TCOON) && poll(&p, 1, 100) == 1);
    CHECK(write(s, "xy", 2) == 2 && !tcdrain(s));
    CHECK(!ioctl(s, TIOCOUTQ, &n) && n == 0);
    CHECK(ready(m, 200) && !ioctl(m, FIONREAD, &n) && n == 2);
    CHECK(read(m, buf, sizeof buf) == 2 && !memcmp(buf, "xy", 2));
    CHECK(!tcflow(s, TCIOFF) && !tcflow(s, TCION));
    CHECK(read(m, buf, 1) == 1 && buf[0] == '!');
    CHECK(read(m, buf, 1) == 1 && buf[0] == '+');
    CHECK(ioctl(s, TCXONC, 4) == -1 && errno == EINVAL);
    CHECK(!ioctl(m, TIOCPKT, &on));
    CHECK(write(m, "!", 1) == 1 && ready(m, 200) == 1);
    CHECK(read(m, buf, sizeof buf) == 1 && buf[0] == TIOCPKT_STOP);
    CHECK(write(s, "x", 1) == -1 && errno == EAGAIN);
    CHECK(write(m, "+", 1) == 1 && ready(m, 200) == 1);
    CHECK(read(m, buf, sizeof buf) == 1 && buf[0] == TIOCPKT_START);
    CHECK(write(s, "z", 1) == 1 && read(m, buf, sizeof buf) == 2);
    CHECK(buf[0] == TIOCPKT_DATA && buf[1] == 'z' && !ready(s, 0));
    close(m);
    close(s);
    return 0;
}

// Terminal applications can return to epoll after parsing a fixed-size
// buffer. More input must wake each watcher even with unread bytes queued.
static int input_edges(void) {
    int m, s;
    struct termios t;
    CHECK(openpty(&m, &s, NULL, NULL, NULL) == 0 && !tcgetattr(s, &t));
    cfmakeraw(&t);
    CHECK(!tcsetattr(s, TCSANOW, &t));
    int a = epoll_create1(0), b = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET}, got;
    CHECK(a >= 0 && b >= 0);
    CHECK(!epoll_ctl(a, EPOLL_CTL_ADD, s, &ev));
    CHECK(!epoll_ctl(b, EPOLL_CTL_ADD, s, &ev));
    char burst[1728], buf[1024];
    memset(burst, 'x', sizeof(burst));
    CHECK(write(m, burst, sizeof(burst)) == sizeof(burst));
    CHECK(epoll_wait(a, &got, 1, 250) == 1 && got.events == EPOLLIN);
    CHECK(epoll_wait(b, &got, 1, 250) == 1);
    CHECK(read(s, buf, sizeof(buf)) == sizeof(buf));
    CHECK(epoll_wait(a, &got, 1, 0) == 0);
    CHECK(write(m, "q", 1) == 1);
    CHECK(epoll_wait(a, &got, 1, 250) == 1 && got.events == EPOLLIN);
    CHECK(epoll_wait(b, &got, 1, 250) == 1);
    CHECK(epoll_wait(a, &got, 1, 0) == 0);
    const size_t left = sizeof(burst) - sizeof(buf);
    CHECK(read(s, buf, sizeof(buf)) == (ssize_t)(left + 1) && buf[left] == 'q');
    CHECK(write(m, "?", 1) == 1 && epoll_wait(a, &got, 1, 250) == 1);
    CHECK(read(s, buf, 1) == 1 && buf[0] == '?');

    // A new canonical record makes the slave readable. Consuming the
    // record alone must not generate another writable notification.
    t.c_lflag |= ICANON;
    CHECK(!tcsetattr(s, TCSANOW, &t));
    ev.events |= EPOLLOUT;
    CHECK(!epoll_ctl(a, EPOLL_CTL_MOD, s, &ev));
    CHECK(epoll_wait(a, &got, 1, 250) == 1 && got.events == EPOLLOUT);
    CHECK(write(m, "x", 1) == 1 && epoll_wait(a, &got, 1, 10) == 0);
    CHECK(write(m, "\n", 1) == 1 && epoll_wait(a, &got, 1, 250) == 1);
    CHECK(got.events == (EPOLLIN | EPOLLOUT));
    CHECK(read(s, buf, sizeof(buf)) == 2 && !memcmp(buf, "x\n", 2));
    CHECK(epoll_wait(a, &got, 1, 0) == 0);
    CHECK(!tcflow(s, TCOOFF) && !tcflow(s, TCOON));
    CHECK(epoll_wait(a, &got, 1, 250) == 1 && got.events == EPOLLOUT);
    close(a);
    close(b);
    close(s);
    close(m);
    return 0;
}

int main(void) {
    CHECK(!input_edges());
    CHECK(!flow());
    // Device nodes must not alias each other or the /dev/pts mount point.
    const char *devices[] = {"/dev/ptmx", "/dev/tty", "/dev/console", "/dev/urandom",
                             "/dev/random", "/dev/zero", "/dev/ttyS0"};
    struct stat nodes[sizeof(devices) / sizeof(devices[0])];
    for (size_t i = 0; i < sizeof(devices) / sizeof(devices[0]); i++) {
        CHECK(stat(devices[i], &nodes[i]) == 0 && S_ISCHR(nodes[i].st_mode));
        for (size_t j = 0; j < i; j++)
            CHECK(nodes[i].st_ino != nodes[j].st_ino);
    }
    int m, s, m2, s2, child_status;
    char path[64], path2[64], buf[80];
    struct winsize size = { .ws_row=33, .ws_col=99 }, got;
    struct stat st;
    struct statfs fs;
    int locked = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    int n;
    CHECK(locked >= 0 && ioctl(locked, TIOCGPTN, &n) == 0);
    snprintf(path, sizeof(path), "/dev/pts/%d", n);
    CHECK(open(path, O_RDWR | O_NOCTTY) == -1 && errno == EIO);
    close(locked);
    CHECK(openpty(&m, &s, path, NULL, &size) == 0);
    CHECK(openpty(&m2, &s2, path2, NULL, NULL) == 0);
    CHECK(strcmp(path, path2) && stat(path, &st) == 0 && S_ISCHR(st.st_mode));
    CHECK(st.st_uid == geteuid() && st.st_gid == getegid());
    // musl ttyname_r uses /proc/self/fd/<n> to identify the slave.
    CHECK(ttyname_r(s, buf, sizeof(buf)) == 0 && !strcmp(buf, path));
    int slave_copy = dup(s);
    CHECK(slave_copy >= 0 && ttyname_r(slave_copy, buf, sizeof(buf)) == 0 && !strcmp(buf, path));
    CHECK(close(slave_copy) == 0);
    snprintf(buf, sizeof(buf), "/proc/self/fd/%d", slave_copy);
    CHECK(lstat(buf, &st) == -1 && errno == ENOENT);
    CHECK(statfs("/dev/pts", &fs) == 0 && fs.f_type == 0x1cd1);
    CHECK(ioctl(s, TIOCGWINSZ, &got) == 0 && got.ws_row == 33 && got.ws_col == 99);
    CHECK(write(m, "hi", 2) == 2 && !ready(s, 0));
    CHECK(write(m, "\r", 1) == 1 && ready(s, 200) == 1);
    CHECK(read(s, buf, sizeof(buf)) == 3 && !memcmp(buf, "hi\n", 3));
    CHECK(read_until(m, "hi\r\n") && !ready(m2, 0) && !ready(s2, 0));
    struct termios term;
    CHECK(tcgetattr(s2, &term) == 0);
    cfmakeraw(&term);
    CHECK(tcsetattr(s2, TCSANOW, &term) == 0);
    CHECK(write(m2, "\3", 1) == 1 && ready(s2, 100) == 1);
    CHECK(read(s2, buf, 1) == 1 && buf[0] == 3 && !ready(m2, 0));
    CHECK(write(s2, "end", 3) == 3);
    close(s2);
    CHECK(read(m2, buf, sizeof(buf)) == 3 && !memcmp(buf, "end", 3));
    CHECK(read(m2, buf, sizeof(buf)) < 0 && errno == EIO);
    close(m2);

    pid_t original = getsid(0);
    CHECK(original > 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(m);
        CHECK(getsid(0) == original);
        CHECK(setsid() == getpid() && getpgrp() == getpid());
        CHECK(setsid() == -1 && errno == EPERM);
        CHECK(open("/dev/tty", O_RDWR) < 0 && errno == ENXIO);
        CHECK(ioctl(s, TIOCSCTTY, 0) == 0 && tcgetsid(s) == getpid());
        CHECK(tcgetpgrp(s) == getpid() && tcsetpgrp(s, getpgrp()) == 0);
        CHECK(tcsetpgrp(s, original) == -1 && errno == EPERM);
        int tty = open("/dev/tty", O_RDWR);
        CHECK(tty >= 0 && write(tty, "child\n", 6) == 6);
        for (;;) pause();
    }
    CHECK(read_until(m, "child\r\n"));
    CHECK(getsid(child) == child && getsid(0) == original);
    CHECK(tcgetpgrp(m) == child);
    CHECK(write(m, "\3", 1) == 1);
    CHECK(waitpid(child, &child_status, 0) == child);
    CHECK(WIFSIGNALED(child_status) && WTERMSIG(child_status) == SIGINT);
    int copy = dup(m);
    CHECK(copy >= 0 && close(m) == 0 && stat(path, &st) == 0);
    CHECK(close(copy) == 0 && stat(path, &st) == -1 && errno == ENOENT);
    CHECK(read(s, buf, 1) == 0);
    CHECK(write(s, "x", 1) < 0 && errno == EIO);
    close(s);
    puts("PTY session and I/O passed");
    CHECK(hangup() == 0);
    CHECK(shell() == 0);
    puts("PTY test PASSED");
    return 0;
}
