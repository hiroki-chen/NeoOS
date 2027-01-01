// Run as root in a disposable guest. Only the child enters new namespaces.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "namespaces line %d (%s), errno=%d\n", __LINE__, #x, errno); \
    _exit(1); \
} } while (0)
#define DENIED(x, err) CHECK((x) == -1 && errno == (err))

static int configure(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) return -1;
    int n = write(fd, text, strlen(text)), error = errno;
    CHECK(!close(fd));
    errno = error;
    return n;
}

static void linkname(const char *path, char *out) {
    ssize_t len = readlink(path, out, 63);
    CHECK(len > 0);
    out[len] = 0;
}

static void reap(pid_t pid) {
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && !status);
}

static void mounts(void) {
    int procfd = open("/proc", O_DIRECTORY | O_PATH | O_CLOEXEC);
    CHECK(procfd >= 0);
    CHECK(!mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL));
    CHECK(!mount("tmpfs", "/tmp", "tmpfs", MS_NODEV | MS_NOSUID, "mode=755"));
    CHECK(!chdir("/tmp") && !mkdir("new", 0755) && !mkdir("old", 0755));
    CHECK(!mount("new", "new", NULL, MS_BIND | MS_REC, NULL));
    CHECK(!syscall(SYS_pivot_root, "/tmp", "old") && !chdir("/"));
    int info = openat(procfd, "self/mountinfo", O_RDONLY);
    char line[128];
    CHECK(info >= 0 && read(info, line, sizeof(line)) > 0 && !close(info));
    CHECK(!mkdir("proc", 0755) && !mkdir("work", 0755));
    CHECK(!mount("old/proc", "proc", NULL, MS_BIND | MS_REC, NULL));
    CHECK(!mount("work", "new", NULL, MS_BIND | MS_REC, NULL));
    CHECK(configure("work/missing", "x") == -1 && errno == ENOENT);
    int fd = open("work/data", O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && !close(fd));
    CHECK(!symlink("/data", "work/link"));
    CHECK(!mount("none", "new", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY |
                 MS_NODEV | MS_NOSUID, NULL));
    DENIED(open("new/data", O_WRONLY | O_TRUNC), EROFS);
    DENIED(open("new/no", O_CREAT | O_RDWR, 0600), EROFS);
    DENIED(unlink("new/data"), EROFS);
    DENIED(chmod("new/data", 0), EROFS);
    DENIED(rename("new", "moved"), EBUSY);
    DENIED(rmdir("new"), EBUSY);
    int handle = open("new/data", O_PATH | O_CLOEXEC);
    CHECK(handle >= 0 && (fcntl(handle, F_GETFL) & O_PATH));
    char byte;
    DENIED(read(handle, &byte, 1), EBADF);
    DENIED(write(handle, "x", 1), EBADF);
    CHECK(!close(handle));
    CHECK(!access("new/../work/data", R_OK));
    char text[4096] = {0};
    fd = open("proc/self/mountinfo", O_RDONLY);
    CHECK(fd >= 0 && read(fd, text, sizeof(text)-1)>0 && !close(fd));
    CHECK(strstr(text, " /new ro,") && strstr(text, " /old "));
    CHECK(!umount2("old", MNT_DETACH));
    DENIED(access("old/proc", F_OK), ENOENT);
    info = openat(procfd, "self/mountinfo", O_RDONLY);
    CHECK(info >= 0 && !close(info));
    CHECK(!umount2("proc", MNT_DETACH));
    DENIED(openat(procfd, "self/mountinfo", O_RDONLY), ENOENT);
    CHECK(!close(procfd));
    int outside = open("/", O_DIRECTORY | O_RDONLY);
    CHECK(outside >= 0 && !chdir("new"));
    CHECK(!syscall(SYS_pivot_root, ".", "."));
    CHECK(!fchdir(outside) && !umount2(".", MNT_DETACH) && !chdir("/"));
    CHECK(!close(outside));
    DENIED(access("/../work/data", F_OK), ENOENT);
    DENIED(open("/link", O_RDWR), EROFS);
    fd = open("/../../link", O_RDONLY);
    CHECK(fd >= 0 && read(fd, text, 3) == 3 && !memcmp(text, "abc", 3) && !close(fd));
}

static int abstract_socket(void) {
    struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = "\0ns-test" };
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(fd >= 0 && !bind(fd, (void *)&addr, sizeof(addr)));
    return fd;
}

static void isolated_processes(void) {
    char before[65], after[65], path[64], name[64];
    CHECK(!gethostname(before, sizeof(before)));
    int outer = abstract_socket();
    int parent = getpid();
    pid_t pid = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
                        CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS | SIGCHLD, 0, 0, 0, 0);
    CHECK(pid >= 0);
    if (pid) {
        reap(pid);
        CHECK(!gethostname(after, sizeof(after)) && !strcmp(before, after));
        CHECK(!close(outer));
        return;
    }
    CHECK(getpid() == 1 && getppid() == 0 && syscall(SYS_gettid) == 1);
    linkname("/proc/self", name);
    CHECK(!strcmp(name, "1") && !access("/proc/1/status", R_OK));
    snprintf(path, sizeof(path), "/proc/%d/status", parent);
    DENIED(access(path, F_OK), ENOENT);
    DENIED(kill(parent, 0), ESRCH);
    CHECK(!kill(1, 0));
    CHECK(!sethostname("nested", 6) && !gethostname(after, sizeof(after)));
    CHECK(!strcmp(after, "nested"));
    int inner = abstract_socket();
    CHECK(!close(inner));
    int net = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(net >= 0);
    struct sockaddr_in addr = { .sin_family=AF_INET, .sin_port=htons(1234),
                                .sin_addr.s_addr=htonl(0xc0000201) };
    DENIED(connect(net, (void *)&addr, sizeof(addr)), ENETUNREACH);
    CHECK(!close(net));
    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(getpid() == 2 && getppid() == 1);
        CHECK(!kill(1, 0));
        _exit(0);
    }
    CHECK(pid == 2);
    reap(pid);
    DENIED(kill(pid, 0), ESRCH);
    _exit(0);
}

static void as_user(void) {
    CHECK(!setgroups(0, NULL) && !setgid(1000) && !setuid(1000));
    char original[64], inside[64], mnt[64];
    linkname("/proc/self/ns/user", original);
    linkname("/proc/self/ns/mnt", mnt);
    DENIED(unshare(CLONE_NEWNS), EPERM);
    isolated_processes();
    pid_t pid = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWNS | SIGCHLD, 0, 0, 0, 0);
    CHECK(pid >= 0);
    if (!pid) {
        linkname("/proc/self/ns/user", inside);
        CHECK(strcmp(original, inside));
        linkname("/proc/self/ns/mnt", inside);
        CHECK(strcmp(mnt, inside));
        CHECK(getuid() == 65534 && getgid() == 65534);
        DENIED(configure("/proc/self/uid_map", "0 0 1\n"), EPERM);
        DENIED(configure("/proc/self/uid_map", "0 1000 0\n"), EINVAL);
        CHECK(configure("/proc/self/uid_map", "0 1000 1\n") == 9);
        DENIED(configure("/proc/self/uid_map", "0 1000 1\n"), EPERM);
        DENIED(configure("/proc/self/gid_map", "0 1000 1\n"), EPERM);
        CHECK(configure("/proc/self/setgroups", "deny\n") == 5);
        DENIED(configure("/proc/self/setgroups", "allow\n"), EPERM);
        CHECK(configure("/proc/self/gid_map", "0 1000 1\n") == 9);
        CHECK(!getuid() && !geteuid() && !getgid() && !getegid());
        CHECK(!setuid(0) && !setgid(0));
        DENIED(setuid(123), EINVAL);
        DENIED(setgroups(0, NULL), EPERM);
        DENIED(sethostname("denied", 6), EPERM);
        DENIED(open("secret", O_RDONLY), EACCES);
        struct stat st;
        CHECK(!stat("secret", &st) && st.st_uid == 65534);
        int fd = open("/proc/self/uid_map", O_RDONLY);
        char line[128] = {0};
        CHECK(fd >= 0 && read(fd, line, sizeof(line)-1) > 0 && !close(fd));
        unsigned local, outside, length;
        CHECK(sscanf(line, "%u %u %u", &local, &outside, &length) == 3);
        CHECK(!local && outside == 1000 && length == 1);
        mounts();
        _exit(0);
    }
    reap(pid);
    CHECK(!access("secret", F_OK));
    CHECK(getuid() == 1000 && getgid() == 1000);
    linkname("/proc/self/ns/user", inside);
    CHECK(!strcmp(original, inside));
    linkname("/proc/self/ns/mnt", inside);
    CHECK(!strcmp(mnt, inside));
    CHECK(!unshare(CLONE_NEWUSER | CLONE_NEWNS));
    CHECK(getuid() == 65534);
}

int main(void) {
    char dir[] = "/tmp/namespace-XXXXXX";
    CHECK(!geteuid() && mkdtemp(dir) && !chmod(dir, 0755) && !chdir(dir));
    CHECK(!close(open("secret", O_WRONLY | O_CREAT, 0600)));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) { as_user(); _exit(0); }
    reap(pid);
    CHECK(!unlink("secret") && !chdir("/") && !rmdir(dir));
    puts("namespace credentials, mounts, PID, UTS and network PASSED");
    return 0;
}
