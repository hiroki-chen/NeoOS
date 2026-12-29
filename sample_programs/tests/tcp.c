// Run as /bin/tcp on the Linux QEMU network. A peer sends "ping" to port
// 8080, receives "pong" and closes the connection.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <time.h>

#define CHECK(expr) do { if (!(expr)) { \
  printf("TCP FAIL line %d errno %d\n", __LINE__, errno); return 1; \
} } while (0)

int main(void) {
  setbuf(stdout, NULL);
  puts("TCP test started");
  struct timespec start, end;
  struct timespec req = {.tv_nsec = 30000000};
  CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
  CHECK(nanosleep(&req, NULL) == 0);
  CHECK(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
  CHECK((end.tv_sec - start.tv_sec) * 1000000000L + end.tv_nsec - start.tv_nsec >= req.tv_nsec);
  req.tv_nsec = 1000000000L;
  CHECK(nanosleep(&req, NULL) == -1 && errno == EINVAL);
  CHECK(clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &start, NULL) == 0);
  puts("TCP nanosleep passed");
  struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(8080)};
  struct timeval timeout = {.tv_usec = 100000};
  for (int i = 0; i < 4; i++) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0);
    CHECK(bind(fd, (void *)&local, sizeof(local)) == 0);
    CHECK(listen(fd, 4) == 0);
    CHECK(accept(fd, NULL, NULL) == -1 && errno == EAGAIN);
    int copy = dup(fd);
    CHECK(copy >= 0 && close(fd) == 0);
    CHECK(fcntl(copy, F_GETFL) & O_NONBLOCK);
    struct pollfd fds[] = {{-1, POLLIN, -1}, {copy, POLLIN, -1}, {987, POLLOUT, -1}};
    CHECK(poll(fds, 3, 0) == 1);
    CHECK(fds[0].revents == 0 && fds[1].revents == 0 && fds[2].revents == POLLNVAL);
    CHECK(close(copy) == 0);
  }
  puts("TCP listener close passed");
  CHECK(poll(NULL, 0, 30) == 0);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(fd >= 0 && bind(fd, (void *)&local, sizeof(local)) == 0);
  CHECK(listen(fd, 4) == 0);
  CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
  CHECK(accept(fd, NULL, NULL) == -1 && errno == EAGAIN);
  puts("TCP poll and accept timeout passed");

  struct sockaddr_in remote = {.sin_family = AF_INET, .sin_port = htons(9090),
                               .sin_addr.s_addr = inet_addr("192.168.179.250")};
  int out = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(setsockopt(out, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
  CHECK(connect(out, (void *)&remote, sizeof(remote)) < 0 && errno == ETIMEDOUT);
  CHECK(close(out) == 0);
  out = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  CHECK(setsockopt(out, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
  CHECK(connect(out, (void *)&remote, sizeof(remote)) < 0 && errno == EINPROGRESS);
  struct pollfd connecting = {out, POLLOUT, 0};
  CHECK(poll(&connecting, 1, 1000) == 1 && (connecting.revents & POLLERR));
  int error = 0;
  socklen_t errlen = sizeof(error);
  CHECK(getsockopt(out, SOL_SOCKET, SO_ERROR, &error, &errlen) == 0);
  CHECK(error == ETIMEDOUT && errlen == sizeof(error));
  CHECK(close(out) == 0);
  puts("TCP connect timeout passed");

  timeout.tv_sec = 30;
  CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
  puts("TCP listening on 8080");
  struct pollfd p = {fd, POLLIN, 0};
  CHECK(poll(&p, 1, 30000) == 1 && p.revents == POLLIN);
  socklen_t size = sizeof(remote);
  int client = accept(fd, (void *)&remote, &size);
  CHECK(client >= 0 && size == sizeof(remote) && remote.sin_port != local.sin_port);
  CHECK(close(fd) == 0);
  char buf[4];
  CHECK(read(client, buf, 0) == 0);
  p = (struct pollfd){client, POLLIN | POLLOUT, 0};
  CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLOUT));
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 1234};
  CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, client, &ev) == 0);
  CHECK(epoll_wait(ep, &ev, 1, 2000) == 1 && ev.data.u64 == 1234 && (ev.events & EPOLLIN));
  CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, client, NULL) == 0 && close(ep) == 0);
  for (int n = 0; n < 4;) {
    int got = recv(client, buf + n, 4 - n, 0);
    CHECK(got > 0);
    n += got;
  }
  CHECK(memcmp(buf, "ping", 4) == 0);
  CHECK(send(client, "pong", 4, 0) == 4);
  CHECK(shutdown(client, SHUT_WR) == 0);
  CHECK(read(client, buf, sizeof(buf)) == 0);
  CHECK(close(client) == 0);
  puts("TCP test PASSED");
  return 0;
}
