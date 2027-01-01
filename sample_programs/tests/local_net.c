#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s failed (errno %d)\n", __LINE__, #expr, errno); \
    exit(1); \
} } while (0)

static void check_type(int fd, int expected) {
    int type = -1;
    socklen_t len = sizeof type;
    CHECK(!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len));
    CHECK(len == sizeof type && type == expected);
}

static void socket_types(void) {
    const int flags[] = {0, SOCK_NONBLOCK, SOCK_CLOEXEC, SOCK_NONBLOCK | SOCK_CLOEXEC};
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; ++i) {
        int fd = socket(AF_INET, SOCK_STREAM | flags[i], 0);
        CHECK(fd >= 0);
        check_type(fd, SOCK_STREAM);
        int status = fcntl(fd, F_GETFL);
        CHECK(status >= 0 && !!(status & O_NONBLOCK) == !!(flags[i] & SOCK_NONBLOCK));
        CHECK(fcntl(fd, F_GETFD) == (flags[i] & SOCK_CLOEXEC ? FD_CLOEXEC : 0));
        CHECK(!close(fd));
    }

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    CHECK(fd >= 0);
    int type = SOCK_DGRAM;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_TYPE, &type, sizeof type) == -1 && errno == ENOPROTOOPT);
    check_type(fd, SOCK_STREAM);
    int copy = dup(fd);
    CHECK(copy >= 0 && !close(fd));
    check_type(copy, SOCK_STREAM);
    unsigned char short_value[2] = {0, 0xff};
    socklen_t len = 1;
    CHECK(!getsockopt(copy, SOL_SOCKET, SO_TYPE, short_value, &len));
    CHECK(len == 1 && short_value[0] == SOCK_STREAM && short_value[1] == 0xff);
    CHECK(!close(copy));

    fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    check_type(fd, SOCK_DGRAM);
    CHECK(!close(fd));

    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    CHECK(fd >= 0);
    check_type(fd, SOCK_DGRAM);
    CHECK(!close(fd));
    fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    CHECK(fd >= 0);
    if (geteuid() == 0) {
        // IP_HDRINCL and SO_TYPE have the same number at different levels.
        int header = 1;
        CHECK(!setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &header, sizeof header));
        header = 0;
        len = sizeof header;
        CHECK(!getsockopt(fd, IPPROTO_IP, IP_HDRINCL, &header, &len));
        CHECK(len == sizeof header && header == 1);
    }
    check_type(fd, SOCK_RAW);
    CHECK(!close(fd));
}

static void tcp_fin(int wildcard) {
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET};
    if (!wildcard)
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(server >= 0 && !bind(server, (void *)&a, sizeof a));
    CHECK(!listen(server, 2));
    socklen_t len = sizeof a;
    CHECK(!getsockname(server, (void *)&a, &len) && a.sin_port);
    if (wildcard)
        a.sin_addr.s_addr = htonl(0x7f000002);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(client >= 0 && !connect(client, (void *)&a, sizeof a));
    int peer = accept(server, NULL, NULL);
    CHECK(peer >= 0 && !close(server));
    check_type(peer, SOCK_STREAM);
    struct sockaddr_in local;
    CHECK(!getsockname(peer, (void *)&local, &len));
    CHECK(local.sin_addr.s_addr == a.sin_addr.s_addr);
    pid_t pid = fork();
    CHECK(pid >= 0);
    char buf[16];
    if (!pid) {
        close(peer);
        usleep(50000);
        if (wildcard)
            CHECK(write(client, "last", 4) == 4);
        CHECK(!shutdown(client, SHUT_WR));
        CHECK(read(client, buf, sizeof buf) == 3 && !memcmp(buf, "ack", 3));
        CHECK(!read(client, buf, sizeof buf));
        close(client);
        _exit(0);
    }
    close(client);
    int count = -1;
    CHECK(ioctl(peer, FIONREAD, NULL) == -1 && errno == EFAULT);
    if (wildcard) {
        int ep = epoll_create1(0);
        struct epoll_event e = {.events = EPOLLRDHUP};
        CHECK(ep >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, peer, &e));
        CHECK(epoll_wait(ep, &e, 1, 2000) == 1 && (e.events & EPOLLRDHUP));
        close(ep);
        CHECK(!ioctl(peer, FIONREAD, &count) && count == 4);
        CHECK(read(peer, buf, sizeof buf) == 4 && !memcmp(buf, "last", 4));
    }
    CHECK(!recv(peer, buf, sizeof buf, 0));
    CHECK(!ioctl(peer, FIONREAD, &count) && count == 0);
    CHECK(!read(peer, buf, sizeof buf));
    struct pollfd p = {peer, POLLIN | POLLRDHUP, 0};
    CHECK(poll(&p, 1, 0) == 1 && (p.revents & p.events) == p.events);
    CHECK(write(peer, "ack", 3) == 3);
    close(peer);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
}

static void udp(void) {
    struct sockaddr_in a = {.sin_family = AF_INET};
    int server = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(server >= 0 && !bind(server, (void *)&a, sizeof a));
    check_type(server, SOCK_DGRAM);
    socklen_t len = sizeof a;
    CHECK(!getsockname(server, (void *)&a, &len));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int client = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(client >= 0 && !connect(client, (void *)&a, len));
    CHECK(write(client, "lo", 2) == 2);
    CHECK(write(client, "data", 4) == 4);
    struct pollfd p = {server, POLLIN, 0};
    int n = -1;
    CHECK(poll(&p, 1, 1000) == 1 && !ioctl(server, FIONREAD, &n) && n == 2);
    char buf[8];
    CHECK(recvfrom(server, buf, sizeof buf, 0, (void *)&a, &len) == 2);
    CHECK(!memcmp(buf, "lo", 2) && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    CHECK(poll(&p, 1, 1000) == 1 && !ioctl(server, FIONREAD, &n) && n == 4);
    CHECK(read(server, buf, sizeof buf) == 4 && !memcmp(buf, "data", 4));
    CHECK(sendto(server, "ok", 2, 0, (void *)&a, len) == 2);
    CHECK(read(client, buf, sizeof buf) == 2 && !memcmp(buf, "ok", 2));
    close(client);
    close(server);
}

// Exercise the case where smoltcp must wake more than one reader on FIN.
static void shared_readers(void) {
    struct sockaddr_in a = {.sin_family = AF_INET};
    int server = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(server >= 0 && !bind(server, (void *)&a, sizeof a) && !listen(server, 1));
    socklen_t len = sizeof a;
    CHECK(!getsockname(server, (void *)&a, &len) && a.sin_addr.s_addr == 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    // stress-ng uses the wildcard destination for its default IPv4 client.
    CHECK(client >= 0 && !connect(client, (void *)&a, len));
    int peer = accept(server, NULL, NULL);
    CHECK(peer >= 0 && !close(server));
    CHECK(!getpeername(client, (void *)&a, &len) && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    char buf;
    struct timeval tv = {.tv_usec = 40000};
    CHECK(!setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));
    CHECK(read(peer, &buf, 1) == -1 && errno == EAGAIN);
    tv.tv_usec = 0;
    CHECK(!setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv));
    pid_t children[2];
    for (int i = 0; i < 2; ++i) {
        children[i] = fork();
        CHECK(children[i] >= 0);
        if (!children[i]) {
            alarm(4);
            close(client);
            ssize_t n = i ? recv(peer, &buf, 1, 0) : read(peer, &buf, 1);
            _exit(n != 0);
        }
    }
    usleep(120000);
    close(client);
    for (int i = 0; i < 2; ++i) {
        int status;
        CHECK(waitpid(children[i], &status, 0) == children[i] && !status);
    }
    close(peer);
}

// Use the ABI structures directly so this test also builds with musl-gcc
// installations without Linux UAPI headers.
static void route_dump(void) {
    struct nl_address { unsigned short family, pad; unsigned int pid, groups; };
    struct nl_address kernel = {.family = AF_NETLINK}, sender, local;
    struct header { unsigned int len; unsigned short type, flags; unsigned int seq, pid; };
    struct { struct header header; unsigned char family, pad[3]; } req =
        {{20, 22, 0x301, 0x11223344, 0}, AF_INET, {0}};
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0 && !bind(fd, (void *)&kernel, sizeof kernel));
    check_type(fd, SOCK_RAW);
    socklen_t len = sizeof local;
    CHECK(!getsockname(fd, (void *)&local, &len) && len == sizeof local && local.pid);
    CHECK(send(fd, &req, 8, 0) == -1 && errno == EINVAL);
    struct iovec iov = {&req, sizeof req};
    struct msghdr msg = {.msg_name = &kernel, .msg_namelen = sizeof kernel,
                         .msg_iov = &iov, .msg_iovlen = 1};
    CHECK(sendmsg(fd, &msg, 0) == sizeof req);
    struct header hdr;
    CHECK(recv(fd, &hdr, sizeof hdr, MSG_TRUNC | MSG_PEEK) > (ssize_t)sizeof hdr);
    CHECK(hdr.type == 20 && hdr.seq == req.header.seq);
    unsigned char bytes[512];
    int count = 0;
    for (;;) {
        iov = (struct iovec){bytes, sizeof bytes};
        msg.msg_name = &sender;
        msg.msg_namelen = sizeof sender;
        ssize_t n = recvmsg(fd, &msg, 0);
        CHECK(n >= (ssize_t)sizeof hdr && !msg.msg_flags && msg.msg_namelen == sizeof sender);
        CHECK(sender.family == AF_NETLINK && !sender.pid && !sender.groups);
        memcpy(&hdr, bytes, sizeof hdr);
        CHECK(hdr.len == (unsigned)n && hdr.seq == req.header.seq && hdr.pid == local.pid);
        CHECK(hdr.flags & 2);
        if (hdr.type == 3)
            break;
        CHECK(hdr.type == 20 && bytes[16] == AF_INET);
        ++count;
    }
    CHECK(count && recv(fd, bytes, sizeof bytes, 0) == -1 && errno == EAGAIN);
    close(fd);
}

static void interfaces(void) {
    struct ifaddrs *list;
    CHECK(!getifaddrs(&list));
    int found = 0, addresses = 0;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET)
            continue;
        struct ifreq req = {0};
        snprintf(req.ifr_name, sizeof req.ifr_name, "%s", i->ifa_name);
        CHECK(!ioctl(fd, SIOCGIFADDR, &req));
        struct sockaddr_in *ip = (void *)i->ifa_addr;
        CHECK(ip->sin_addr.s_addr == ((struct sockaddr_in *)&req.ifr_addr)->sin_addr.s_addr);
        printf("getifaddrs %s %s\n", i->ifa_name, inet_ntoa(ip->sin_addr));
        ++addresses;
        if (!strcmp(i->ifa_name, "lo")) {
            CHECK(i->ifa_flags & IFF_LOOPBACK);
            CHECK(ip->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
            CHECK(i->ifa_netmask && ((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr == htonl(0xff000000));
            ++found;
        }
    }
    struct ifconf conf = {0};
    CHECK(!ioctl(fd, SIOCGIFCONF, &conf));
    CHECK(found == 1 && conf.ifc_len == (int)(addresses * sizeof(struct ifreq)));
    close(fd);
    freeifaddrs(list);
}

static void unix_listener(int kind) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int path = kind == SOCK_STREAM;
    if (path) {
        strcpy(a.sun_path, "/tmp/neo-local.sock");
        unlink(a.sun_path);
    } else {
        memcpy(a.sun_path, "\0neo\0seq", 8);
    }
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + (path ? strlen(a.sun_path)+1 : 8);
    int server = socket(AF_UNIX, kind | SOCK_NONBLOCK, 0);
    int client = socket(AF_UNIX, kind, 0);
    CHECK(server >= 0 && client >= 0);
    int opt = 1;
    socklen_t optlen = sizeof opt;
    CHECK(!setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt));
    opt = 0;
    CHECK(!getsockopt(server, SOL_SOCKET, SO_REUSEADDR, &opt, &optlen) && opt);
    CHECK(!bind(server, (void *)&a, len));
    CHECK(bind(client, (void *)&a, len) == -1 && errno == EADDRINUSE);
    if (path) {
        struct stat st;
        CHECK(!stat(a.sun_path, &st) && S_ISSOCK(st.st_mode));
    }
    CHECK(!listen(server, 1));
    CHECK(accept(server, NULL, NULL) == -1 && errno == EAGAIN);
    CHECK(!connect(client, (void *)&a, len));
    CHECK(write(client, "early", 5) == 5);
    struct pollfd p = {server, POLLIN, 0};
    CHECK(poll(&p, 1, 0) == 1 && (p.revents & POLLIN));
    struct sockaddr_un other;
    socklen_t n = sizeof other;
    int peer = accept4(server, (void *)&other, &n, SOCK_CLOEXEC);
    CHECK(peer >= 0 && n == 2 && other.sun_family == AF_UNIX);
    check_type(peer, kind);
    struct ucred cred;
    socklen_t size = sizeof cred;
    CHECK(!getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &cred, &size));
    CHECK(cred.pid == getpid() && cred.uid == geteuid() && cred.gid == getegid());
    n = sizeof other;
    CHECK(!getpeername(client, (void *)&other, &n) && n == len && !memcmp(&other, &a, n));
    if (path)
        CHECK(!unlink(a.sun_path));
    int next = socket(AF_UNIX, kind, 0);
    if (!path)
        close(server);
    CHECK(next >= 0 && !bind(next, (void *)&a, len));
    if (path)
        close(server);
    char buf[16];
    CHECK(read(peer, buf, sizeof buf) == 5 && !memcmp(buf, "early", 5));
    CHECK(!shutdown(client, SHUT_WR) && !read(peer, buf, sizeof buf));
    CHECK(write(peer, "ok", 2) == 2 && read(client, buf, sizeof buf) == 2);
    close(peer);
    close(client);
    close(next);
    if (path) {
        int stale = socket(AF_UNIX, kind, 0);
        CHECK(connect(stale, (void *)&a, len) == -1 && errno == ECONNREFUSED);
        CHECK(!unlink(a.sun_path));
        close(stale);
    }
}

static void unix_datagrams(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX}, b = {.sun_family = AF_UNIX}, from;
    memcpy(a.sun_path, "\0a\0z", 4);
    memcpy(b.sun_path, "\0a\0z", 4);
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + 4;
    int server = socket(AF_UNIX, SOCK_DGRAM, 0);
    int client = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(server >= 0 && client >= 0);
    CHECK(!bind(server, (void *)&a, len));
    CHECK(!bind(client, (void *)&b, len+1));
    CHECK(!connect(client, (void *)&a, len));
    CHECK(write(client, "xyz", 3) == 3);
    char buf[8];
    socklen_t n = sizeof from;
    CHECK(recvfrom(server, buf, 1, MSG_PEEK | MSG_TRUNC, (void *)&from, &n) == 3);
    CHECK(n == len+1 && !memcmp(&from, &b, n));
    CHECK(read(server, buf, sizeof buf) == 3 && !memcmp(buf, "xyz", 3));
    CHECK(sendto(server, "ok", 2, 0, (void *)&from, n) == 2);
    CHECK(read(client, buf, sizeof buf) == 2 && !memcmp(buf, "ok", 2));
    close(server);
    close(client);
}

static void pass_fd(int kind) {
    int s[2], p[2], fd;
    CHECK(!socketpair(AF_UNIX, kind, 0, s) && !pipe(p));
    check_type(s[0], kind);
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    char byte = 'x';
    struct iovec iov = {&byte, 1};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1,
        .msg_control=control.bytes, .msg_controllen=sizeof control};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &p[1], sizeof(int));
    CHECK(sendmsg(s[0], &msg, 0) == 1 && sendmsg(s[0], &msg, 0) == 1);
    close(p[1]);
    memset(control.bytes, 0, sizeof control);
    CHECK(recvmsg(s[1], &msg, MSG_CMSG_CLOEXEC) == 1 && !(msg.msg_flags & MSG_CTRUNC));
    c = CMSG_FIRSTHDR(&msg);
    CHECK(c && c->cmsg_type == SCM_RIGHTS && c->cmsg_level == SOL_SOCKET);
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(write(fd, "!", 1) == 1 && read(p[0], &byte, 1) == 1 && byte == '!');
    close(fd);
    msg.msg_controllen = 0;
    CHECK(recvmsg(s[1], &msg, 0) == 1 && (msg.msg_flags & MSG_CTRUNC));
    CHECK(!read(p[0], &byte, 1));
    close(p[0]);
    close(s[0]);
    close(s[1]);
}

int main(void) {
    socket_types();
    // The kernel must be able to fault in the sockaddr while copying it.
    static const struct sockaddr_un cold __attribute__((aligned(4096))) = {
        .sun_family = AF_UNIX, .sun_path = "/tmp/neo-missing-log.sock"
    };
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(fd >= 0 && connect(fd, (const void *)&cold, sizeof cold) < 0 && errno == ENOENT);
    close(fd);
    pass_fd(SOCK_STREAM);
    pass_fd(SOCK_DGRAM);
    pass_fd(SOCK_SEQPACKET);
    alarm(15);
    tcp_fin(0);
    tcp_fin(1);
    shared_readers();
    puts("TCP FIN passed");
    udp();
    interfaces();
    route_dump();
    unix_listener(SOCK_STREAM);
    unix_listener(SOCK_SEQPACKET);
    unix_datagrams();
    puts("Local networking test PASSED");
    return 0;
}
