// Run as root in a disposable guest. Files without a name, seals, and links
// in /proc/PID/fd that lead to the open file and not to its name.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 8
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x10
#endif
#ifndef F_SEAL_FUTURE_WRITE
#define F_SEAL_FUTURE_WRITE 0x10
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x20
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "memfd line %d (%s), errno=%d\n", __LINE__, #x, errno); \
    exit(1); \
} } while (0)
#define FAILS(x, err) do { errno = 0; CHECK((long)(x) == -1 && errno == (err)); } while (0)
#define TOP "/memfd-test"
#define PAGE 4096
#define ALL (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)

static const char *self;

static int memfd(const char *name, unsigned flags) {
    return syscall(SYS_memfd_create, name, flags);
}

static int execat(int dir, const char *path, char **argv, int flags) {
    return syscall(SYS_execveat, dir, path, argv, environ, flags);
}

static const char *link_of(int fd) {
    // A call can need two of them.
    static char names[4][32];
    static unsigned next;
    char *name = names[next++ % 4];
    snprintf(name, sizeof names[0], "/proc/self/fd/%d", fd);
    return name;
}

static const char *text_of(int fd) {
    static char text[512];
    ssize_t n = readlink(link_of(fd), text, sizeof text - 1);
    CHECK(n > 0);
    text[n] = 0;
    return text;
}

static void same(int a, int b) {
    struct stat x, y;
    CHECK(!fstat(a, &x) && !fstat(b, &y));
    CHECK(x.st_dev == y.st_dev && x.st_ino == y.st_ino);
}

static void contains(int fd, const char *expected) {
    char text[256] = "";
    ssize_t n = pread(fd, text, sizeof text - 1, 0);
    CHECK(n == (ssize_t)strlen(expected) && !strcmp(text, expected));
}

static int child(void (*f)(void)) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        f();
        _exit(0);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void creation(void) {
    char name[251];
    memset(name, 'n', sizeof name);
    name[250] = 0;
    FAILS(memfd(name, 0), EINVAL);
    name[249] = 0;
    int fd = memfd(name, 0);
    CHECK(fd >= 0 && !close(fd));
    FAILS(memfd("x", 0x8000), EINVAL);
    FAILS(memfd("x", MFD_HUGETLB), EINVAL);
    FAILS(memfd("x", MFD_EXEC | MFD_NOEXEC_SEAL), EINVAL);
    FAILS(memfd((char *)8, 0), EFAULT);

    fd = memfd("a name", MFD_CLOEXEC);
    struct stat st;
    struct statfs fs;
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0777);
    CHECK(st.st_nlink == 0 && st.st_size == 0 && st.st_uid == geteuid());
    CHECK(!fstatfs(fd, &fs) && fs.f_type == 0x01021994);
    CHECK((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR);
    CHECK(!strcmp(text_of(fd), "/memfd:a name (deleted)"));
    CHECK(write(fd, "hello", 5) == 5 && pwrite(fd, "!", 1, 3 * PAGE) == 1);
    CHECK(!fstat(fd, &st) && st.st_size == 3 * PAGE + 1 && st.st_blocks == 16);
    CHECK(!ftruncate(fd, 5));
    contains(fd, "hello");
    FAILS(linkat(AT_FDCWD, link_of(fd), AT_FDCWD, TOP "/linked", AT_SYMLINK_FOLLOW), EXDEV);
    // Without MFD_ALLOW_SEALING it has the seal against seals.
    CHECK(fcntl(fd, F_GET_SEALS) == F_SEAL_SEAL);
    FAILS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EPERM);
    int other = memfd("a name", 0);
    CHECK(other >= 0 && !fstat(other, &st) && st.st_size == 0);
    CHECK(!close(other) && !close(fd));

    // A process can map it and pass the mapping on to a child.
    fd = memfd("shared", 0);
    CHECK(!ftruncate(fd, PAGE));
    int *map = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED);
    pid_t pid = fork();
    if (!pid) {
        *map = 42;
        _exit(0);
    }
    CHECK(waitpid(pid, NULL, 0) == pid && *map == 42);
    int value;
    CHECK(pread(fd, &value, sizeof value, 0) == sizeof value && value == 42);
    CHECK(!munmap(map, PAGE) && !close(fd));
}

static void seals(void) {
    int fd = memfd("sealed", MFD_ALLOW_SEALING);
    CHECK(fd >= 0 && fcntl(fd, F_GET_SEALS) == 0 && !ftruncate(fd, 2 * PAGE));
    FAILS(fcntl(fd, F_ADD_SEALS, 0x40), EINVAL);
    int reader = open(link_of(fd), O_RDONLY);
    CHECK(reader >= 0);
    FAILS(fcntl(reader, F_ADD_SEALS, F_SEAL_WRITE), EPERM);

    CHECK(!fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK));
    FAILS(ftruncate(fd, PAGE), EPERM);
    FAILS(open(link_of(fd), O_RDWR | O_TRUNC), EPERM);
    CHECK(!ftruncate(fd, 3 * PAGE));
    CHECK(!fcntl(fd, F_ADD_SEALS, F_SEAL_GROW));
    FAILS(ftruncate(fd, 4 * PAGE), EPERM);
    FAILS(pwrite(fd, "x", 1, 3 * PAGE), EPERM);
    CHECK(pwrite(fd, "x", 1, 3 * PAGE - 1) == 1);
    CHECK(fcntl(reader, F_GET_SEALS) == (F_SEAL_SHRINK | F_SEAL_GROW));

    // A mapping that is or can become writable stands in the way.
    char *map = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED);
    FAILS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY);
    CHECK(!mprotect(map, 2 * PAGE, PROT_READ) && !munmap(map, PAGE));
    FAILS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY);
    int ready[2], done[2];
    CHECK(!pipe(ready) && !pipe(done));
    pid_t pid = fork();
    if (!pid) {
        char c;
        close(done[1]);
        _exit(write(ready[1], "r", 1) != 1 || read(done[0], &c, 1) != 0);
    }
    char c;
    CHECK(read(ready[0], &c, 1) == 1 && !munmap(map + PAGE, PAGE));
    FAILS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY);
    int status;
    CHECK(!close(done[1]) && waitpid(pid, &status, 0) == pid && !status);
    CHECK(!close(ready[0]) && !close(ready[1]) && !close(done[0]));
    // Private mappings and read-only ones do not.
    char *private = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    char *view = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, reader, 0);
    CHECK(private != MAP_FAILED && view != MAP_FAILED);
    CHECK(pwrite(fd, "data", 4, 0) == 4);
    CHECK(!fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SEAL));
    CHECK(fcntl(fd, F_GET_SEALS) == ALL);
    FAILS(pwrite(fd, "x", 1, 0), EPERM);
    FAILS(write(fd, "x", 1), EPERM);
    FAILS(mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), EPERM);
    *private = 'p';
    CHECK(!memcmp(view, "data", 4));
    // The descriptor can write, but not this mapping of it.
    map = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED && !memcmp(map, "data", 4));
    FAILS(mprotect(map, PAGE, PROT_READ | PROT_WRITE), EACCES);
    FAILS(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK), EPERM);
    CHECK(!munmap(map, PAGE) && !munmap(view, PAGE) && !munmap(private, PAGE));
    CHECK(!close(reader) && !close(fd));

    // Present mappings may go on, new ones may not.
    fd = memfd("future", MFD_ALLOW_SEALING);
    CHECK(!ftruncate(fd, PAGE));
    map = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED && !fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE));
    strcpy(map, "late");
    FAILS(write(fd, "x", 1), EPERM);
    FAILS(mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), EPERM);
    char text[5];
    CHECK(read(fd, text, 5) == 5 && !strcmp(text, "late"));
    CHECK(!munmap(map, PAGE) && !close(fd));

    // The execute bits stay as they are.
    fd = memfd("noexec", MFD_NOEXEC_SEAL);
    struct stat st;
    CHECK(fd >= 0 && !fstat(fd, &st) && (st.st_mode & 07777) == 0666);
    CHECK(fcntl(fd, F_GET_SEALS) == F_SEAL_EXEC);
    FAILS(fchmod(fd, 0777), EPERM);
    CHECK(!fchmod(fd, 0600) && !close(fd));
    fd = memfd("exec", MFD_EXEC | MFD_ALLOW_SEALING);
    CHECK(!fcntl(fd, F_ADD_SEALS, F_SEAL_EXEC));
    CHECK(fcntl(fd, F_GET_SEALS) ==
          (F_SEAL_EXEC | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE));
    CHECK(!close(fd));

    // Files with a name cannot be sealed, and other objects have no seals.
    fd = open(TOP "/named", O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0 && fcntl(fd, F_GET_SEALS) == F_SEAL_SEAL);
    FAILS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EPERM);
    CHECK(!close(fd) && !unlink(TOP "/named"));
    fd = open("/proc/self/status", O_RDONLY);
    FAILS(fcntl(fd, F_GET_SEALS), EINVAL);
    CHECK(!close(fd));
    CHECK(!pipe(ready));
    FAILS(fcntl(ready[1], F_GET_SEALS), EINVAL);
    CHECK(!close(ready[0]) && !close(ready[1]));
}

// A writer runs while the file gets sealed. Nothing changes afterwards.
static void race(void) {
    for (int round = 0; round < 200; round++) {
        int fd = memfd("race", MFD_ALLOW_SEALING);
        uint64_t before, after;
        CHECK(fd >= 0 && !ftruncate(fd, PAGE));
        pid_t pid = fork();
        if (!pid) {
            for (uint64_t n = 1;; n++) {
                char *map = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (map != MAP_FAILED) {
                    *(volatile uint64_t *)map = n;
                    munmap(map, PAGE);
                }
                if (pwrite(fd, &n, sizeof n, 0) < 0) _exit(errno != EPERM || map != MAP_FAILED);
            }
        }
        while (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE)) CHECK(errno == EBUSY);
        CHECK(pread(fd, &before, sizeof before, 0) == sizeof before);
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
        CHECK(pread(fd, &after, sizeof after, 0) == sizeof after && before == after);
        CHECK(!close(fd));
    }
}

static void reopening(void) {
    int fd = open(TOP "/file", O_RDWR | O_CREAT, 0640);
    CHECK(fd >= 0 && write(fd, "content", 7) == 7);
    CHECK(!strcmp(text_of(fd), TOP "/file"));
    CHECK(!unlink(TOP "/file") && !strcmp(text_of(fd), TOP "/file (deleted)"));
    // Another file took the name.
    int other = open(TOP "/file", O_RDWR | O_CREAT, 0640);
    CHECK(other >= 0 && write(other, "other", 5) == 5);

    // The new description has an offset and a mode of its own.
    int copy = open(link_of(fd), O_RDONLY);
    CHECK(copy >= 0);
    same(fd, copy);
    char text[16] = "";
    CHECK(read(copy, text, 3) == 3 && !strcmp(text, "con"));
    CHECK(lseek(fd, 0, SEEK_CUR) == 7 && lseek(copy, 0, SEEK_CUR) == 3);
    FAILS(write(copy, "x", 1), EBADF);
    int append = open(link_of(copy), O_WRONLY | O_APPEND);
    CHECK(append >= 0 && write(append, "+", 1) == 1);
    contains(fd, "content+");
    struct stat st, link;
    CHECK(!stat(link_of(fd), &st) && st.st_nlink == 0 && st.st_size == 8);
    CHECK(!lstat(link_of(fd), &link) && S_ISLNK(link.st_mode));
    CHECK((link.st_mode & 0700) == 0700);
    CHECK(!lstat(link_of(copy), &link) && (link.st_mode & 0700) == 0500);
    CHECK(!lstat(link_of(append), &link) && (link.st_mode & 0700) == 0300);
    CHECK(!chmod(link_of(fd), 0600) && !fstat(fd, &st) && (st.st_mode & 07777) == 0600);
    CHECK(!truncate(link_of(fd), 3));
    contains(fd, "con");
    CHECK(!close(open(link_of(fd), O_RDWR | O_TRUNC)));
    contains(fd, "");
    contains(other, "other");
    FAILS(open(link_of(fd), O_RDONLY | O_DIRECTORY), ENOTDIR);
    FAILS(open(link_of(fd), O_RDONLY | O_NOFOLLOW), ELOOP);
    FAILS(open(link_of(fd), O_RDWR | O_CREAT | O_EXCL, 0600), EEXIST);
    char below[80];
    snprintf(below, sizeof below, "%s/x", link_of(fd));
    FAILS(open(below, O_RDONLY), ENOTDIR);
    FAILS(linkat(AT_FDCWD, link_of(fd), AT_FDCWD, TOP "/back", AT_SYMLINK_FOLLOW), ENOENT);
    CHECK(!linkat(AT_FDCWD, link_of(other), AT_FDCWD, TOP "/back", AT_SYMLINK_FOLLOW));
    CHECK(!unlink(TOP "/back"));

    // O_PATH descriptors become usable files.
    int path = open(TOP "/file", O_PATH);
    CHECK(path >= 0);
    FAILS(fcntl(path, F_GET_SEALS), EBADF);
    int real = open(link_of(path), O_RDONLY);
    CHECK(real >= 0);
    contains(real, "other");
    CHECK(!close(real) && !close(path));
    CHECK(!symlink("file", TOP "/link"));
    path = open(TOP "/link", O_PATH | O_NOFOLLOW);
    CHECK(path >= 0);
    FAILS(open(link_of(path), O_RDONLY), ELOOP);
    CHECK(!close(path) && !unlink(TOP "/link") && !unlink(TOP "/file"));
    CHECK(!close(other) && !close(append) && !close(copy) && !close(fd));

    // Numbers that are not open, and other spellings of those that are.
    FAILS(open("/proc/self/fd/1000", O_RDONLY), ENOENT);
    FAILS(open("/proc/self/fd/+0", O_RDONLY), ENOENT);
    FAILS(open("/proc/self/fd/00", O_RDONLY), ENOENT);
    FAILS(readlink("/proc/self/fd/x", text, sizeof text), ENOENT);
}

static void directories(void) {
    CHECK(!mkdir(TOP "/dir", 0755) && !mkdir(TOP "/dir/sub", 0755));
    CHECK(!close(open(TOP "/dir/sub/file", O_CREAT | O_WRONLY, 0600)));
    int dir = open(TOP "/dir", O_PATH | O_DIRECTORY);
    CHECK(dir >= 0);
    char name[80];
    snprintf(name, sizeof name, "%s/sub/file", link_of(dir));
    struct stat a, b;
    CHECK(!stat(name, &a) && !stat(TOP "/dir/sub/file", &b) && a.st_ino == b.st_ino);
    snprintf(name, sizeof name, "%s/sub/..", link_of(dir));
    CHECK(!stat(name, &a) && !fstat(dir, &b) && a.st_ino == b.st_ino);

    // Mounts go to the place that the descriptor was opened at.
    CHECK(!mount("none", link_of(dir), "tmpfs", MS_NODEV, "size=1m"));
    struct statfs fs;
    CHECK(!statfs(TOP "/dir", &fs) && fs.f_blocks == 256);
    FAILS(access(TOP "/dir/sub", F_OK), ENOENT);
    CHECK(!umount(TOP "/dir") && !access(TOP "/dir/sub", F_OK));
    int file = open(TOP "/dir/sub/file", O_PATH);
    CHECK(file >= 0);
    int source = open(TOP "/source", O_RDWR | O_CREAT, 0644);
    CHECK(source >= 0 && write(source, "bound", 5) == 5 && !unlink(TOP "/source"));
    CHECK(!mount(link_of(source), link_of(file), NULL, MS_BIND, NULL));
    int bound = open(TOP "/dir/sub/file", O_RDONLY);
    CHECK(bound >= 0);
    contains(bound, "bound");
    same(bound, source);
    CHECK(!close(bound) && !umount(TOP "/dir/sub/file") && !close(source));
    // The name of a deleted file is no place for a mount.
    CHECK(!unlink(TOP "/dir/sub/file"));
    FAILS(mount("/proc/self/exe", link_of(file), NULL, MS_BIND, NULL), ENOENT);
    CHECK(!close(file));
    int mem = memfd("x", 0);
    CHECK(!close(open(TOP "/dir/target", O_CREAT | O_WRONLY, 0600)));
    FAILS(mount(link_of(mem), TOP "/dir/target", NULL, MS_BIND, NULL), EINVAL);
    CHECK(!close(mem));

    // Namespaces stay reachable through a bind mount.
    CHECK(!mount("/proc/self/ns/net", TOP "/dir/target", NULL, MS_BIND, NULL));
    CHECK(!stat(TOP "/dir/target", &a) && !stat("/proc/self/ns/net", &b));
    CHECK(a.st_ino == b.st_ino && a.st_dev == b.st_dev && !umount(TOP "/dir/target"));
    CHECK(!unlink(TOP "/dir/target") && !rmdir(TOP "/dir/sub"));
    CHECK(!rmdir(TOP "/dir") && strstr(text_of(dir), "/dir (deleted)"));
    CHECK(!close(dir));
}

static void mounts(void) {
    // The restrictions of a mount hold for its open files.
    CHECK(!mkdir(TOP "/mnt", 0755));
    CHECK(!mount("none", TOP "/mnt", "tmpfs", MS_NOEXEC, NULL));
    int fd = open(TOP "/mnt/file", O_RDWR | O_CREAT, 0755);
    int source = open(self, O_RDONLY);
    static char buf[65536];
    ssize_t n;
    CHECK(fd >= 0 && source >= 0);
    while ((n = read(source, buf, sizeof buf)) > 0) CHECK(write(fd, buf, n) == n);
    CHECK(!close(fd) && !close(source));
    fd = open(TOP "/mnt/file", O_RDONLY);
    char *args[] = {"memfd", "--exit", NULL};
    FAILS(execv(link_of(fd), args), EACCES);
    FAILS(execat(fd, "", args, AT_EMPTY_PATH), EACCES);
    int copy = open(link_of(fd), O_RDONLY);
    FAILS(mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, copy, 0), EPERM);
    CHECK(!close(copy));
    CHECK(!mount(NULL, TOP "/mnt", NULL, MS_REMOUNT | MS_RDONLY, NULL));
    FAILS(open(link_of(fd), O_RDWR), EROFS);
    struct statfs fs;
    CHECK(!statfs(link_of(fd), &fs) && fs.f_flags & MS_RDONLY);
    CHECK(!mount(NULL, TOP "/mnt", NULL, MS_REMOUNT, NULL));
    copy = open(link_of(fd), O_RDWR);
    CHECK(copy >= 0 && !close(copy));
    // The file outlasts a lazy unmount.
    CHECK(!umount2(TOP "/mnt", MNT_DETACH));
    copy = open(link_of(fd), O_RDONLY);
    CHECK(copy >= 0 && read(copy, buf, 4) == 4 && !memcmp(buf, "\177ELF", 4));
    CHECK(!close(copy) && !close(fd) && !rmdir(TOP "/mnt"));
}

static void streams(void) {
    int ends[2];
    char c;
    CHECK(!pipe(ends));
    CHECK(!strncmp(text_of(ends[0]), "pipe:[", 6) && !strstr(text_of(ends[0]), "deleted"));
    int writer = open(link_of(ends[0]), O_WRONLY);
    int reader = open(link_of(ends[1]), O_RDONLY | O_NONBLOCK);
    CHECK(writer >= 0 && reader >= 0);
    same(writer, ends[0]);
    FAILS(read(reader, &c, 1), EAGAIN);
    CHECK(write(writer, "a", 1) == 1 && read(ends[0], &c, 1) == 1 && c == 'a');
    CHECK(write(ends[1], "b", 1) == 1 && read(reader, &c, 1) == 1 && c == 'b');
    FAILS(read(writer, &c, 1), EBADF);
    // The pipe ends with its last writer.
    CHECK(!close(ends[1]));
    struct pollfd p = {.fd = reader, .events = POLLIN};
    CHECK(poll(&p, 1, 0) == 0 && !close(writer));
    CHECK(poll(&p, 1, 0) == 1 && p.revents & POLLHUP && read(ends[0], &c, 1) == 0);
    CHECK(!close(reader) && !close(ends[0]));

    // As in a shell script that uses /dev/stdin in a pipeline.
    CHECK(!pipe(ends) && write(ends[1], "in", 2) == 2);
    int saved = dup(0);
    CHECK(saved >= 0 && dup2(ends[0], 0) == 0);
    reader = open("/dev/stdin", O_RDONLY);
    char text[3] = "";
    CHECK(reader >= 0 && read(reader, text, 2) == 2 && !strcmp(text, "in"));
    CHECK(dup2(saved, 0) == 0 && !close(saved) && !close(reader));
    CHECK(!close(ends[0]) && !close(ends[1]));

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && !grantpt(master) && !unlockpt(master));
    int tty = open(ptsname(master), O_RDWR | O_NOCTTY);
    CHECK(tty >= 0 && !strcmp(text_of(tty), ptsname(master)));
    int again = open(link_of(tty), O_RDWR | O_NOCTTY);
    CHECK(again >= 0 && isatty(again) && write(again, "t", 1) == 1);
    CHECK(read(master, &c, 1) == 1 && c == 't');
    CHECK(!close(again) && !close(tty) && !close(master));

    // These have nothing that could be opened a second time.
    int pair[2], event = eventfd(0, 0), poller = epoll_create1(0);
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && event >= 0 && poller >= 0 && tcp >= 0);
    FAILS(open(link_of(pair[0]), O_RDWR), ENXIO);
    FAILS(open(link_of(tcp), O_RDWR), ENXIO);
    FAILS(open(link_of(event), O_RDWR), ENXIO);
    FAILS(open(link_of(poller), O_RDWR), ENXIO);
    struct stat a, b;
    CHECK(!stat(link_of(pair[0]), &a) && !fstat(pair[0], &b) && S_ISSOCK(a.st_mode));
    CHECK(a.st_ino == b.st_ino && !strncmp(text_of(pair[0]), "socket:[", 8));
    CHECK(!strcmp(text_of(poller), "anon_inode:[eventpoll]"));
    CHECK(!close(pair[0]) && !close(pair[1]) && !close(event) && !close(poller) && !close(tcp));
    int null = open("/dev/null", O_RDONLY);
    int zero = open(link_of(null), O_WRONLY);
    CHECK(null >= 0 && zero >= 0 && write(zero, "x", 1) == 1);
    CHECK(!close(null) && !close(zero));
}

static int copy_self(const char *name, unsigned flags) {
    static char buf[65536];
    int in = open("/proc/self/exe", O_RDONLY), out = memfd(name, flags);
    ssize_t n;
    CHECK(in >= 0 && out >= 0);
    while ((n = read(in, buf, sizeof buf)) > 0) CHECK(write(out, buf, n) == n);
    CHECK(!n && !close(in));
    return out;
}

static void drop_root(void) {
    CHECK(!setgroups(0, NULL) && !setresgid(1000, 1000, 1000) && !setresuid(1000, 1000, 1000));
}

static int shared_fd;

static void exec_path(void) {
    char *args[] = {"memfd", "--exit", NULL};
    execv(link_of(shared_fd), args);
    _exit(errno);
}

static void exec_empty(void) {
    char *args[] = {"memfd", "--exit", NULL};
    execat(shared_fd, "", args, AT_EMPTY_PATH);
    _exit(errno);
}

static void exec_relative(void) {
    char *args[] = {"memfd", "--exit", NULL};
    execat(shared_fd, "program", args, 0);
    _exit(errno);
}

static void exec_nofollow(void) {
    char *args[] = {"memfd", "--exit", NULL};
    execat(shared_fd, "link", args, AT_SYMLINK_NOFOLLOW);
    _exit(errno);
}

static void exec_sealed(void) {
    // What container runtimes do to protect their own program.
    char *args[] = {"memfd", "--sealed", NULL};
    fexecve(shared_fd, args, environ);
    _exit(errno);
}

static void programs(void) {
    shared_fd = copy_self("program", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    CHECK(child(exec_path) == 33 && child(exec_empty) == 33);
    CHECK(!fcntl(shared_fd, F_ADD_SEALS, ALL) && child(exec_sealed) == 34);
    CHECK(!fchmod(shared_fd, 0600) && child(exec_path) == EACCES);
    CHECK(!close(shared_fd));
    shared_fd = copy_self("noexec", MFD_NOEXEC_SEAL);
    CHECK(child(exec_path) == EACCES && !close(shared_fd));

    // A script is opened again by its interpreter.
    shared_fd = memfd("script", 0);
    char script[300];
    int n = snprintf(script, sizeof script, "#!%s --script\n", self);
    CHECK(write(shared_fd, script, n) == n);
    CHECK(child(exec_path) == 35 && child(exec_empty) == 35);
    CHECK(!fcntl(shared_fd, F_SETFD, FD_CLOEXEC) && child(exec_empty) == ENOENT);
    CHECK(!close(shared_fd));

    shared_fd = open(TOP, O_RDONLY | O_DIRECTORY);
    int program = copy_self("x", 0), out = open(TOP "/program", O_WRONLY | O_CREAT, 0755);
    static char buf[65536];
    ssize_t len;
    CHECK(shared_fd >= 0 && out >= 0 && lseek(program, 0, SEEK_SET) == 0);
    while ((len = read(program, buf, sizeof buf)) > 0) CHECK(write(out, buf, len) == len);
    CHECK(!close(program) && !close(out) && !symlink("program", TOP "/link"));
    CHECK(child(exec_relative) == 33 && child(exec_nofollow) == ELOOP);
    CHECK(child(exec_empty) == EACCES);
    FAILS(execat(shared_fd, "program", (char *[]){"x", NULL}, 1), EINVAL);
    CHECK(!unlink(TOP "/program") && !unlink(TOP "/link") && !close(shared_fd));
}

static int parent_pid, parent_file;

static void intruder(void) {
    char name[64];
    drop_root();
    // Another user sees nothing of the process.
    snprintf(name, sizeof name, "/proc/%d/fd/%d", parent_pid, parent_file);
    FAILS(open(name, O_RDONLY), EACCES);
    char text[8];
    FAILS(readlink(name, text, sizeof text), EACCES);
    snprintf(name, sizeof name, "/proc/%d/exe", parent_pid);
    FAILS(open(name, O_RDONLY), EACCES);
    // An inherited descriptor for reading does not become one for writing.
    int fd = open(link_of(parent_file), O_RDONLY);
    CHECK(fd >= 0 && !close(fd));
    FAILS(open(link_of(parent_file), O_RDWR), EACCES);
    CHECK(pwrite(parent_file, "y", 1, 0) == 1);
    FAILS(fcntl(parent_file, F_ADD_SEALS, F_SEAL_WRITE), EPERM);
}

static void access_rights(void) {
    parent_pid = getpid();
    parent_file = memfd("secret", 0);
    CHECK(parent_file >= 0 && !fchmod(parent_file, 0644) && write(parent_file, "x", 1) == 1);
    CHECK(child(intruder) == 0 && !close(parent_file));
    // Root may look into other processes.
    int ends[2];
    CHECK(!pipe(ends));
    pid_t pid = fork();
    if (!pid) {
        int fd = memfd("child", 0);
        CHECK(fd >= 0 && dup2(fd, 200) == 200 && write(fd, "inside", 6) == 6);
        CHECK(write(ends[1], "r", 1) == 1);
        pause();
    }
    char c, name[64];
    CHECK(read(ends[0], &c, 1) == 1 && !close(ends[0]) && !close(ends[1]));
    snprintf(name, sizeof name, "/proc/%d/fd/200", pid);
    int fd = open(name, O_RDONLY);
    CHECK(fd >= 0);
    contains(fd, "inside");
    snprintf(name, sizeof name, "/proc/%d/exe", pid);
    int exe = open(name, O_RDONLY), own = open("/proc/self/exe", O_RDONLY);
    CHECK(exe >= 0 && own >= 0);
    same(exe, own);
    CHECK(!close(exe) && !close(own) && !kill(pid, SIGKILL));
    // A process that waits for its parent has no program any more.
    for (int i = 0; i < 2000 && !access(name, F_OK); i++) usleep(1000);
    FAILS(open(name, O_RDONLY), ENOENT);
    CHECK(waitpid(pid, NULL, 0) == pid);
    contains(fd, "inside");
    CHECK(!close(fd));
}

static void private_tree(void) {
    // In a mount namespace of its own.
    CHECK(!unshare(CLONE_NEWNS) && !mkdir(TOP "/new", 0755));
    reopening();
    directories();
    mounts();
    CHECK(!mount("none", TOP "/new", "tmpfs", 0, NULL) && !mkdir(TOP "/new/old", 0755));
    CHECK(!mkdir(TOP "/new/dir", 0755));
    int before = open(TOP "/new/dir", O_RDONLY | O_DIRECTORY);
    int file = open(TOP "/file", O_RDWR | O_CREAT, 0600);
    int proc = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    CHECK(before >= 0 && file >= 0 && proc >= 0 && write(file, "kept", 4) == 4);
    CHECK(!syscall(SYS_pivot_root, TOP "/new", TOP "/new/old") && !chdir("/"));
    // /proc moved with the old root, and the name of the directory changed.
    char name[32], path[64];
    snprintf(name, sizeof name, "%d", file);
    snprintf(path, sizeof path, "/old/proc/self/fd/%d", file);
    int again = open(path, O_RDONLY);
    CHECK(again >= 0);
    contains(again, "kept");
    snprintf(path, sizeof path, "/old/proc/self/fd/%d", before);
    FAILS(open(path, O_RDONLY), ENOENT);
    // Without the old root there are still the files that are open.
    CHECK(!umount2("/old", MNT_DETACH));
    contains(again, "kept");
    shared_fd = memfd("isolated", 0);
    CHECK(shared_fd >= 0 && write(shared_fd, "#!/none\n", 8) == 8);
    CHECK(child(exec_empty) == ENOENT);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--exit")) return 33;
    if (argc > 1 && !strcmp(argv[1], "--script")) {
        int fd = open(argv[2], O_RDONLY);
        char text[3] = "";
        CHECK(fd >= 0 && read(fd, text, 2) == 2 && !strcmp(text, "#!"));
        return 35;
    }
    if (argc > 1 && !strcmp(argv[1], "--sealed")) {
        int fd = open("/proc/self/exe", O_RDONLY);
        char text[64] = "";
        CHECK(fd >= 0 && (fcntl(fd, F_GET_SEALS) & ALL) == ALL);
        CHECK(readlink("/proc/self/exe", text, sizeof text - 1) > 0);
        CHECK(!strcmp(text, "/memfd:program (deleted)"));
        return 34;
    }
    char path[256] = "";
    CHECK(geteuid() == 0 && readlink("/proc/self/exe", path, sizeof path - 1) > 0);
    self = path;
    setvbuf(stdout, NULL, _IONBF, 0);
    umask(022);
    CHECK(!mkdir(TOP, 0755) && !mount("none", TOP, "tmpfs", 0, NULL));
#define RUN(f) do { f(); puts("memfd: " #f); } while (0)
    RUN(creation);
    RUN(seals);
    RUN(race);
    RUN(reopening);
    RUN(directories);
    RUN(mounts);
    RUN(streams);
    RUN(programs);
    RUN(access_rights);
    CHECK(child(private_tree) == 0);
    puts("memfd: private_tree");
    CHECK(!umount(TOP) && !rmdir(TOP));
    puts("memfd: ok");
    return 0;
}
