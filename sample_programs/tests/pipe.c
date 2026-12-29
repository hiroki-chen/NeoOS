// Exercise both x86_64 pipe syscalls and their interaction with fork and signals.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr)                                                       \
  do {                                                                    \
    if (!(expr)) {                                                        \
      printf("pipe failed at line %d, errno %d: %s\n", __LINE__, errno,  \
             #expr);                                                      \
      return 1;                                                           \
    }                                                                     \
  } while (0)

static unsigned char data[131093];

static volatile sig_atomic_t interrupted;

static void interrupt_write(int sig) {
  interrupted = sig;
}

// A signal after a partial transfer must return the byte count even when
// SA_RESTART is set. The reader waits for data without draining the pipe.
static int partial_write(void) {
  int p[2], status;
  CHECK(pipe(p) == 0);
  int capacity = fcntl(p[1], F_GETPIPE_SZ);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    close(p[0]);
    struct sigaction sa = {.sa_handler = interrupt_write, .sa_flags = SA_RESTART};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0)
      _exit(1);
    ssize_t n = write(p[1], data, sizeof(data));
    _exit(n == capacity && interrupted == SIGUSR1 ? 0 : 1);
  }
  CHECK(close(p[1]) == 0);
  struct pollfd event = {p[0], POLLIN, 0};
  CHECK(poll(&event, 1, 2000) == 1 && event.revents == POLLIN);
  CHECK(kill(pid, SIGUSR1) == 0);
  CHECK(waitpid(pid, &status, 0) == pid && status == 0);
  int bytes;
  CHECK(ioctl(p[0], FIONREAD, &bytes) == 0 && bytes == capacity);
  CHECK(close(p[0]) == 0);
  return 0;
}

int main(void) {
  int p[2], count, status;
  char text[8] = {0};
  static char record[8192] __attribute__((aligned(4096)));
  CHECK(syscall(SYS_pipe, record + 4095) == 0);
  memcpy(p, record + 4095, sizeof(p));
  int first = p[0];
  CHECK(close(p[0]) == 0 && close(p[1]) == 0);
  CHECK(syscall(SYS_pipe, (void *)-1) == -1 && errno == EFAULT);
  CHECK(syscall(SYS_pipe2, p, O_APPEND) == -1 && errno == EINVAL);
  CHECK(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0 && p[0] == first);
  CHECK(fcntl(p[0], F_GETFD) == FD_CLOEXEC);
  CHECK(fcntl(p[1], F_GETFD) == FD_CLOEXEC);
  CHECK(fcntl(p[0], F_GETFL) == (O_RDONLY | O_NONBLOCK));
  CHECK(fcntl(p[1], F_GETFL) == (O_WRONLY | O_NONBLOCK));
  struct stat rd, wr;
  CHECK(fstat(p[0], &rd) == 0 && fstat(p[1], &wr) == 0);
  CHECK(S_ISFIFO(rd.st_mode) && rd.st_ino == wr.st_ino);
  struct statfs fs;
  CHECK(fstatfs(p[0], &fs) == 0 && fs.f_type == 0x50495045);
  CHECK(lseek(p[0], 0, SEEK_CUR) == -1 && errno == ESPIPE);
  CHECK(pread(p[0], text, 1, 0) == -1 && errno == ESPIPE);
  CHECK(pwrite(p[1], "x", 1, 0) == -1 && errno == ESPIPE);
  CHECK(read(p[1], text, 1) == -1 && errno == EBADF);
  CHECK(write(p[0], "x", 1) == -1 && errno == EBADF);
  CHECK(read(p[0], text, 1) == -1 && errno == EAGAIN);
  CHECK(read(p[0], text, 0) == 0);
  int copy = dup(p[1]);
  CHECK(copy >= 0 && fcntl(copy, F_GETFD) == 0);
  CHECK(fcntl(copy, F_SETFL, 0) == 0 && fcntl(p[1], F_GETFL) == O_WRONLY);
  CHECK(close(p[1]) == 0);
  struct pollfd event = {p[0], POLLIN, 0};
  CHECK(poll(&event, 1, 0) == 0);
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.fd = p[0]};
  CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == 0);
  CHECK(epoll_wait(ep, &ev, 1, 0) == 0);
  struct iovec in[] = {{"ab", 2}, {"cde", 3}};
  struct iovec out[] = {{text, 3}, {text + 3, 4}};
  CHECK(writev(copy, in, 2) == 5 && close(copy) == 0);
  CHECK(ioctl(p[0], FIONREAD, &count) == 0 && count == 5);
  CHECK(poll(&event, 1, 0) == 1 && event.revents == (POLLIN | POLLHUP));
  CHECK(epoll_wait(ep, &ev, 1, 0) == 1 && ev.data.fd == p[0]);
  CHECK(ev.events == (EPOLLIN | EPOLLHUP) && close(ep) == 0);
  CHECK(readv(p[0], out, 2) == 5 && !strcmp(text, "abcde"));
  CHECK(poll(&event, 1, 0) == 1 && event.revents == POLLHUP);
  CHECK(read(p[0], text, 1) == 0 && close(p[0]) == 0);

  CHECK(pipe2(p, O_NONBLOCK) == 0);
  int capacity = fcntl(p[1], F_GETPIPE_SZ);
  CHECK(capacity >= PIPE_BUF && (size_t)capacity < sizeof(data));
  CHECK(write(p[1], data, sizeof(data)) == capacity);
  CHECK(read(p[0], text, 1) == 1);
  CHECK(write(p[1], data, PIPE_BUF) == -1 && errno == EAGAIN);
  CHECK(ioctl(p[0], FIONREAD, &count) == 0 && count == capacity - 1);
  CHECK(read(p[0], data, PIPE_BUF - 1) == PIPE_BUF - 1);
  CHECK(write(p[1], data, PIPE_BUF) == PIPE_BUF);
  CHECK(write(p[1], "x", 1) == -1 && errno == EAGAIN);
  CHECK(close(p[0]) == 0);
  event = (struct pollfd){p[1], POLLOUT, 0};
  CHECK(poll(&event, 1, 0) == 1 && (event.revents & POLLERR));
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    signal(SIGPIPE, SIG_DFL);
    write(p[1], "x", 1);
    _exit(1);
  }
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE);
  CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
  CHECK(write(p[1], "x", 1) == -1 && errno == EPIPE);
  CHECK(write(p[1], "", 0) == 0 && close(p[1]) == 0);

  CHECK(pipe(p) == 0);
  pid = fork();
  CHECK(pid >= 0);
  if (pid == 0) {
    close(p[0]);
    for (size_t i = 0; i < sizeof(data); ++i)
      data[i] = i % 251;
    _exit(write(p[1], data, sizeof(data)) == sizeof(data) ? 0 : 1);
  }
  CHECK(close(p[1]) == 0);
  size_t total = 0;
  unsigned char buf[3127];
  for (;;) {
    ssize_t n = read(p[0], buf, sizeof(buf));
    CHECK(n >= 0);
    if (!n)
      break;
    for (ssize_t i = 0; i < n; ++i)
      CHECK(buf[i] == total++ % 251);
  }
  CHECK(total == sizeof(data) && close(p[0]) == 0);
  CHECK(waitpid(pid, &status, 0) == pid && status == 0);
  CHECK(partial_write() == 0);
  puts("pipe test PASSED");
  return 0;
}
