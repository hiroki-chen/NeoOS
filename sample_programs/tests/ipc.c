// Exercise the libc wrappers and the Linux x86-64 syscall ABI.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "IPC line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)

static volatile sig_atomic_t caught;
static void handle(int sig) {
    if (sig == SIGUSR1) ++caught;
}

static int masks(void) {
    struct timespec ts = {0, 10000000};
    sigset_t empty, blocked, old;
    sigemptyset(&empty);
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    CHECK(signal(SIGUSR1, handle) != SIG_ERR);
    CHECK(sigprocmask(SIG_BLOCK, &blocked, NULL) == 0);
    CHECK(kill(getpid(), SIGUSR1) == 0 && caught == 0);
    CHECK(pselect(0, NULL, NULL, NULL, &ts, &blocked) == 0 && caught == 0);
    ts.tv_nsec = 200000000;
    CHECK(pselect(0, NULL, NULL, NULL, &ts, &empty) == -1 && errno == EINTR);
    CHECK(caught == 1);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &old) == 0 && sigismember(&old, SIGUSR1));
    CHECK(kill(getpid(), SIGUSR1) == 0 && caught == 1);
    CHECK(ppoll(NULL, 0, &ts, &empty) == -1 && errno == EINTR && caught == 2);
    CHECK(sigprocmask(SIG_SETMASK, &empty, NULL) == 0);
    ts.tv_nsec = 1000000000;
    CHECK(pselect(0, NULL, NULL, NULL, &ts, NULL) == -1 && errno == EINVAL);
    return 0;
}

static int stream(void) {
    int s[2], n, status;
    char bytes[32];
    struct stat st;
    CHECK(socketpair(AF_INET, SOCK_STREAM, 0, s) == -1 && errno == EAFNOSUPPORT);
    CHECK(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, UINTPTR_MAX) == -1 && errno == EFAULT);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, s) == 0);
    CHECK(fstat(s[1], &st) == 0 && S_ISSOCK(st.st_mode));
    CHECK(fcntl(s[0], F_GETFL) & O_NONBLOCK);
    CHECK(fcntl(s[1], F_GETFD) == FD_CLOEXEC);
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    CHECK(getpeername(s[0], (struct sockaddr *)&addr, &len) == 0 && len == 2 && addr.ss_family == AF_UNIX);
    len = sizeof(n);
    CHECK(getsockopt(s[0], SOL_SOCKET, SO_TYPE, &n, &len) == 0 && n == SOCK_STREAM);
    CHECK(read(s[1], bytes, 1) == -1 && errno == EAGAIN);
    int high = fcntl(s[0], F_DUPFD, 73);
    CHECK(high >= 73 && fcntl(high, F_GETFD) == 0);
    CHECK(fcntl(high, F_SETFL, 0) == 0 && !(fcntl(s[0], F_GETFL) & O_NONBLOCK));
    close(s[0]);
    fd_set r, w, e;
    struct timeval tv = {0};
    FD_ZERO(&r);
    FD_SET(high, &r);
    w = e = r;
    CHECK(select(high+1, &r, &w, &e, &tv) == 1);
    CHECK(FD_ISSET(high, &w) && !FD_ISSET(high, &r) && !FD_ISSET(high, &e));
    CHECK(write(s[1], "ping", 4) == 4 && ioctl(high, FIONREAD, &n) == 0 && n == 4);
    r = w;
    CHECK(syscall(SYS_select, high+1, &r, &w, NULL, &tv) == 2);
    CHECK(FD_ISSET(high, &r) && FD_ISSET(high, &w));
    CHECK(recv(high, bytes, 4, MSG_PEEK) == 4 && !memcmp(bytes, "ping", 4));
    CHECK(read(high, bytes, 4) == 4);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(high);
        usleep(30000);
        CHECK(send(s[1], "child", 5, 0) == 5);
        CHECK(shutdown(s[1], SHUT_WR) == 0);
        CHECK(fcntl(s[1], F_SETFL, 0) == 0);
        CHECK(read(s[1], bytes, 1) == 1 && *bytes == 'x');
        _exit(0);
    }
    close(s[1]);
    struct timespec timeout = {2, 0};
    CHECK(pselect(high+1, &r, NULL, NULL, &timeout, NULL) == 1 && FD_ISSET(high, &r));
    CHECK(recv(high, bytes, sizeof(bytes), 0) == 5 && !memcmp(bytes, "child", 5));
    CHECK(read(high, bytes, 1) == 0 && write(high, "x", 1) == 1);
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    CHECK(send(high, "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    struct pollfd fd = { .fd = high, .events = POLLIN };
    CHECK(poll(&fd, 1, 0) == 1 && (fd.revents & POLLHUP));
    close(high);
    CHECK(select(high+1, &r, NULL, NULL, &tv) == -1 && errno == EBADF);
    CHECK(syscall(SYS_select, 1, UINTPTR_MAX, NULL, NULL, &tv) == -1 && errno == EFAULT);
    return 0;
}

static int records(int kind) {
    int s[2];
    char b[8];
    CHECK(socketpair(AF_UNIX, kind, 0, s) == 0);
    CHECK(send(s[0], "hello", 5, 0) == 5 && send(s[0], "next", 4, 0) == 4);
    CHECK(recv(s[1], b, 2, 0) == 2 && !memcmp(b, "he", 2));
    CHECK(read(s[1], b, 8) == 4 && !memcmp(b, "next", 4));
    CHECK(send(s[0], "", 0, 0) == 0 && recv(s[1], b, 8, MSG_DONTWAIT) == 0);
    close(s[0]);
    close(s[1]);
    return 0;
}

int main(void) {
    CHECK(stream() == 0);
    CHECK(records(SOCK_DGRAM) == 0 && records(SOCK_SEQPACKET) == 0);
    CHECK(masks() == 0);
    puts("IPC test PASSED");
    return 0;
}
