// Run as root in a disposable guest. Mounts tmpfs, devtmpfs and the other
// filesystems of a container in the boot namespace and in new ones.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "mounts line %d (%s), errno=%d\n", __LINE__, #x, errno); \
    exit(1); \
} } while (0)
#define FAILS(x, err) do { errno = 0; CHECK((long)(x) == -1 && errno == (err)); } while (0)
#define TOP "/mnt-test"
#define PAGE 4096
#define MAGIC 0x01021994

static void reap(pid_t pid) {
    int status;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && !status);
}

static char *slurp(const char *path) {
    static char text[16384];
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    ssize_t n, len = 0;
    while ((n = read(fd, text + len, sizeof text - 1 - len)) > 0) len += n;
    CHECK(!n && !close(fd));
    text[len] = 0;
    return text;
}

static long shmem(void) {
    char *at = strstr(slurp("/proc/meminfo"), "Shmem:");
    CHECK(at);
    return atol(at + 6);
}

static void copy(const char *from, const char *to) {
    static char buf[65536];
    int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    CHECK(in >= 0 && out >= 0);
    ssize_t n;
    while ((n = read(in, buf, sizeof buf)) > 0) CHECK(write(out, buf, n) == n);
    CHECK(!n && !close(in) && !close(out));
}

static int run(const char *path) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        execl(path, path, "--exit", NULL);
        _exit(errno);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void limits(void) {
    static char chunk[65536];
    struct statfs fs;
    long before = shmem();
    CHECK(!mount("scratch", TOP "/a", "tmpfs", MS_NOSUID | MS_STRICTATIME, "size=1m,mode=750,uid=3,gid=4"));
    CHECK(strstr(slurp("/proc/self/mounts"), "scratch " TOP "/a tmpfs rw,nosuid 0 0\n"));
    struct stat st;
    CHECK(!stat(TOP "/a", &st) && st.st_mode == (S_IFDIR | 0750) && st.st_uid == 3 && st.st_gid == 4);
    CHECK(!statfs(TOP "/a", &fs) && fs.f_type == MAGIC && fs.f_blocks == 256 && fs.f_bfree == 256);
    CHECK((fs.f_flags & 15) == MS_NOSUID);
    memset(chunk, 7, sizeof chunk);
    int fd = open(TOP "/a/full", O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0);
    for (int i = 0; i < 16; i++) CHECK(write(fd, chunk, sizeof chunk) == sizeof chunk);
    FAILS(write(fd, chunk, 1), ENOSPC);
    CHECK(shmem() >= before + 1024);
    CHECK(!fstatfs(fd, &fs) && fs.f_bfree == 0);
    CHECK(!mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_NOSUID, "size=2m"));
    CHECK(write(fd, chunk, sizeof chunk) == sizeof chunk);
    FAILS(mount(NULL, TOP "/a", NULL, MS_REMOUNT, "size=4k"), EINVAL);
    CHECK(!ftruncate(fd, 0) && !fstatfs(fd, &fs) && fs.f_bfree == 512);
    CHECK(!lseek(fd, 0, SEEK_SET) && write(fd, chunk, sizeof chunk) == sizeof chunk);
    CHECK(!umount(TOP "/a"));
    // The open file outlives the mount.
    CHECK(pread(fd, chunk, 9, 100) == 9 && chunk[8] == 7);
    CHECK(!close(fd) && access(TOP "/a/full", F_OK) && shmem() == before);
    FAILS(umount(TOP "/a"), EINVAL);

    // More than fits in the initial kernel heap.
    CHECK(!mount("big", TOP "/a", "tmpfs", 0, NULL));
    fd = open(TOP "/a/big", O_RDWR | O_CREAT, 0600);
    for (int i = 0; i < 1024; i++) {
        memset(chunk, i, sizeof chunk);
        CHECK(write(fd, chunk, sizeof chunk) == sizeof chunk);
    }
    for (int i = 0; i < 1024; i++) {
        CHECK(pread(fd, chunk, sizeof chunk, i * 65536L) == sizeof chunk);
        for (size_t j = 0; j < sizeof chunk; j += 511) CHECK(chunk[j] == (char)i);
    }
    CHECK(shmem() >= before + 65536);
    CHECK(!close(fd) && !umount(TOP "/a") && shmem() == before);
}

static void mapped(const char *dir) {
    char path[64];
    snprintf(path, sizeof path, "%s/mapped", dir);
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && !ftruncate(fd, 8 * PAGE));
    char *map = mmap(NULL, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED);
    // The source and the destination are pages of the file that are not
    // mapped yet.
    CHECK(pwrite(fd, "start", 5, PAGE) == 5);
    CHECK(pwrite(fd, map + PAGE, 2 * PAGE, 4 * PAGE) == 2 * PAGE);
    CHECK(pread(fd, map + 6 * PAGE, PAGE, 4 * PAGE) == PAGE);
    CHECK(!memcmp(map + 6 * PAGE, "start", 5) && !map[6 * PAGE + 5]);
    CHECK(pwrite(fd, map, 3 * PAGE, PAGE / 2) == 3 * PAGE);
    pid_t pid = fork();
    if (!pid) {
        int again = open(path, O_RDWR);
        char *other = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, again, 7 * PAGE);
        char text[8];
        strcpy(other, "child");
        CHECK(pread(fd, text, 6, 7 * PAGE) == 6 && !strcmp(text, "child"));
        CHECK(pwrite(again, "CHILD", 5, 7 * PAGE) == 5 && !strcmp(other, "CHILD"));
        _exit(0);
    }
    reap(pid);
    CHECK(!strcmp(map + 7 * PAGE, "CHILD"));
    char *private = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 7 * PAGE);
    CHECK(!strcmp(private, "CHILD"));
    strcpy(private, "private");
    CHECK(!strcmp(map + 7 * PAGE, "CHILD"));
    // Pages behind the end become part of the file when it grows.
    map[12 * PAGE] = 'x';
    CHECK(!ftruncate(fd, 13 * PAGE) && !map[12 * PAGE]);
    map[12 * PAGE] = 'y';
    char byte;
    CHECK(pread(fd, &byte, 1, 12 * PAGE) == 1 && byte == 'y');
    CHECK(!ftruncate(fd, 0) && !map[7 * PAGE] && !ftruncate(fd, 8 * PAGE));
    CHECK(pread(fd, &byte, 1, 7 * PAGE) == 1 && !byte);
    CHECK(pwrite(fd, "z", 1, 7 * PAGE) == 1 && map[7 * PAGE] == 'z');
    CHECK(!msync(map, 8 * PAGE, MS_SYNC));
    // The mapping keeps an unlinked file.
    CHECK(!unlink(path) && !close(fd) && map[7 * PAGE] == 'z');
    map[0] = 1;
    CHECK(!munmap(map, 16 * PAGE) && !munmap(private, PAGE));
}

static void names(void) {
    struct stat a, b;
    CHECK(!chdir(TOP "/a"));
    CHECK(!mkdir("dir", 0755) && !mkdir("dir/sub", 0755) && !mkdir("other", 0755));
    CHECK(!close(open("dir/file", O_CREAT | O_EXCL | O_RDWR, 0640)));
    CHECK(!link("dir/file", "other/link") && !stat("dir/file", &a) && !stat("other/link", &b));
    CHECK(a.st_ino == b.st_ino && a.st_dev == b.st_dev && a.st_nlink == 2);
    CHECK(!rename("dir/file", "other/file") && !rename("dir/sub", "other/sub"));
    FAILS(rename("other", "other/sub/x"), EINVAL);
    FAILS(rename("other", "dir/../dir/."), EINVAL);
    CHECK(!rename("other", "dir") && !stat("dir/sub/../file", &b) && a.st_ino == b.st_ino);
    FAILS(rmdir("dir"), ENOTEMPTY);
    FAILS(link("dir/file", "/mnt-test-link"), EXDEV);
    CHECK(!symlink("dir/file", "sym") && !access("sym", R_OK));

    CHECK(!mkfifo("fifo", 0600));
    pid_t pid = fork();
    if (!pid) {
        int fd = open("fifo", O_WRONLY);
        _exit(write(fd, "pipe", 4) != 4);
    }
    char text[16] = "";
    int fd = open("fifo", O_RDONLY);
    CHECK(fd >= 0 && read(fd, text, 16) == 4 && !memcmp(text, "pipe", 4) && !close(fd));
    reap(pid);

    struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = "socket" };
    int server = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(!bind(server, (void *)&addr, sizeof addr) && !listen(server, 1));
    CHECK(!stat("socket", &a) && S_ISSOCK(a.st_mode));
    CHECK(!connect(client, (void *)&addr, sizeof addr));
    CHECK(!close(server) && !close(client) && !chdir("/"));
}

static void programs(void) {
    copy("/proc/self/exe", TOP "/a/program");
    CHECK(run(TOP "/a/program") == 42);
    int script = open(TOP "/a/script", O_WRONLY | O_CREAT, 0755);
    CHECK(dprintf(script, "#!" TOP "/a/program --exit\n") > 0 && !close(script));
    CHECK(run(TOP "/a/script") == 42);
    int fd = open(TOP "/a/program", O_RDONLY);
    void *map = mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    CHECK(map != MAP_FAILED && !munmap(map, PAGE) && !close(fd));
    CHECK(!mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_BIND | MS_NOEXEC, NULL));
    CHECK(run(TOP "/a/program") == EACCES && run(TOP "/a/script") == EACCES);
    fd = open(TOP "/a/program", O_RDONLY);
    FAILS(mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0), EPERM);
    map = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(map != MAP_FAILED);
    FAILS(mprotect(map, PAGE, PROT_READ | PROT_EXEC), EACCES);
    CHECK(!munmap(map, PAGE));
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    CHECK(run(path) == EACCES && !close(fd));
    CHECK(!mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_BIND, NULL));
    CHECK(run(TOP "/a/program") == 42);
}

static void devices(void) {
    struct stat a, b;
    struct statfs fs;
    char text[16];
    CHECK(strstr(slurp("/proc/filesystems"), "nodev\tdevtmpfs\n"));
    CHECK(!mkdir(TOP "/dev", 0755) && !mount("dev", TOP "/dev", "devtmpfs", MS_NOSUID, NULL));
    CHECK(!stat("/dev/null", &a) && !stat(TOP "/dev/null", &b));
    CHECK(a.st_ino == b.st_ino && a.st_dev == b.st_dev && b.st_rdev == makedev(1, 3));
    int fd = open(TOP "/dev/null", O_RDWR);
    CHECK(fd >= 0 && write(fd, text, 9) == 9 && !read(fd, text, 9));
    CHECK(!fstat(fd, &b) && a.st_ino == b.st_ino && !close(fd));
    CHECK(!statfs("/dev", &fs) && fs.f_type == MAGIC);
    // All mounts show the same tree, which can change like any other.
    CHECK(!mkdir(TOP "/dev/made", 0755) && !rmdir("/dev/made"));
    CHECK(!chmod("/dev/zero", 0600) && !stat(TOP "/dev/zero", &b) && (b.st_mode & 0777) == 0600);
    CHECK(!chmod("/dev/zero", 0666));
    fd = open("/dev/fd/0", O_RDONLY);
    CHECK(fd >= 0 && !close(fd));
    CHECK(!mount("devfs", TOP "/b", "devfs", 0, NULL) && !access(TOP "/b/urandom", R_OK));
    CHECK(!umount(TOP "/b"));
    // The first devpts belongs to /dev/ptmx. Others have their own.
    CHECK(!mount("pts", TOP "/b", "devpts", 0, NULL));
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY), number, unlock = 0;
    CHECK(master >= 0 && !ioctl(master, TIOCGPTN, &number));
    char path[64];
    snprintf(path, sizeof path, TOP "/b/%d", number);
    CHECK(!stat(path, &a) && a.st_rdev == makedev(136, number) && !close(master));
    CHECK(access(path, F_OK) && !umount(TOP "/b"));
    CHECK(!mount("pts", TOP "/b", "devpts", MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0600,gid=5"));
    CHECK(!statfs(TOP "/b", &fs) && fs.f_type == 0x1cd1 && (fs.f_flags & 15) == MS_NOEXEC);
    master = open(TOP "/b/ptmx", O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && !ioctl(master, TIOCGPTN, &number) && !number);
    CHECK(!ioctl(master, TIOCSPTLCK, &unlock));
    CHECK(!stat(TOP "/b/0", &a) && a.st_gid == 5 && (a.st_mode & 0777) == 0600);
    int slave = open(TOP "/b/0", O_RDWR | O_NOCTTY);
    CHECK(slave >= 0 && !fstat(slave, &b) && a.st_ino == b.st_ino && a.st_dev == b.st_dev);
    CHECK(write(slave, "hi", 2) == 2 && read(master, text, 2) == 2 && !memcmp(text, "hi", 2));
    CHECK(!umount(TOP "/b") && write(slave, "hi", 2) == 2 && read(master, text, 2) == 2);
    CHECK(!close(slave) && !close(master));

    CHECK(!mknod(TOP "/a/null", S_IFCHR | 0666, makedev(1, 3)));
    CHECK(!stat(TOP "/a/null", &a) && S_ISCHR(a.st_mode) && a.st_rdev == makedev(1, 3));
    fd = open(TOP "/a/null", O_WRONLY);
    CHECK(fd >= 0 && write(fd, text, 5) == 5 && !close(fd));
    CHECK(!mknod(TOP "/a/none", S_IFCHR | 0666, makedev(99, 300)));
    CHECK(!stat(TOP "/a/none", &a) && a.st_rdev == makedev(99, 300));
    FAILS(open(TOP "/a/none", O_RDONLY), ENXIO);
    CHECK(!mknod(TOP "/a/block", S_IFBLK | 0600, makedev(8, 0)));
    FAILS(open(TOP "/a/block", O_RDONLY), ENXIO);
    CHECK(!mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_BIND | MS_NODEV, NULL));
    FAILS(open(TOP "/a/null", O_WRONLY), EACCES);
    CHECK(!mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_BIND, NULL));
}

static void trees(void) {
    struct stat st, top;
    CHECK(!mkdir(TOP "/a/in", 0755) && !mount("inner", TOP "/a/in", "tmpfs", 0, NULL));
    CHECK(!mkdir(TOP "/a/in/deep", 0755));
    FAILS(umount(TOP "/a"), EBUSY);
    FAILS(rmdir(TOP "/a/in"), EBUSY);
    FAILS(rename(TOP "/a", TOP "/moved"), EBUSY);
    // Names below an open directory and ".." cross mounts.
    int dir = open(TOP "/a", O_RDONLY | O_DIRECTORY);
    CHECK(dir >= 0 && !fstatat(dir, "in/deep/../../..", &st, 0) && !stat(TOP, &top));
    CHECK(st.st_ino == top.st_ino && st.st_dev == top.st_dev);
    CHECK(!chdir(TOP "/a/in/deep") && !stat("../..", &st) && !fstat(dir, &top));
    CHECK(st.st_ino == top.st_ino && st.st_dev == top.st_dev && !chdir("/"));

    CHECK(!mount(TOP "/a", TOP "/b", NULL, MS_BIND | MS_REC, NULL));
    CHECK(!access(TOP "/b/in/deep", F_OK));
    CHECK(!mount(NULL, TOP "/b", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
    FAILS(open(TOP "/b/new", O_CREAT | O_RDWR, 0600), EROFS);
    int ro = open(TOP "/b", O_RDONLY | O_DIRECTORY);
    CHECK(ro >= 0);
    FAILS(mkdirat(ro, "new", 0700), EROFS);
    CHECK(!mkdirat(ro, "in/new", 0700) && !access(TOP "/a/in/new", F_OK));
    CHECK(!fchdir(ro) && !close(ro) && !mkdir("../a/up", 0700) && !rmdir(TOP "/a/up"));
    CHECK(!chdir("/"));
    FAILS(umount(TOP "/b"), EBUSY);
    CHECK(!umount2(TOP "/b", MNT_DETACH) && !access(TOP "/a/in/deep", F_OK));
    CHECK(!umount(TOP "/a/in") && access(TOP "/a/in/deep", F_OK) && !close(dir));
    FAILS(umount("/dev"), EBUSY);
    FAILS(mount("x", "/", "tmpfs", 0, NULL), EBUSY);
    FAILS(mount("x", TOP "/b", "nosuchfs", 0, NULL), ENODEV);
    FAILS(mount("x", TOP "/a/program", "tmpfs", 0, NULL), ENOTDIR);
    FAILS(mount("x", TOP "/b", "tmpfs", 0, "size=1q"), EINVAL);
    FAILS(syscall(SYS_pivot_root, TOP "/a", TOP "/a/in"), EINVAL);
    CHECK(!mount(TOP "/a/program", TOP "/a/script", NULL, MS_BIND, NULL));
    CHECK(!stat(TOP "/a/script", &st) && !stat(TOP "/a/program", &top) && st.st_ino == top.st_ino);
    CHECK(!umount(TOP "/a/script"));

    // The filesystems that containers get.
    CHECK(!mount("proc", TOP "/b", "proc", 0, NULL) && !access(TOP "/b/self/status", R_OK));
    CHECK(!umount(TOP "/b"));
    CHECK(!mount("sysfs", TOP "/b", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL));
    CHECK(!access(TOP "/b/devices", F_OK) && !umount(TOP "/b"));
    CHECK(!mount("mqueue", TOP "/b", "mqueue", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL));
    FAILS(open(TOP "/b/queue", O_CREAT | O_RDWR, 0600), ENOSPC);
    CHECK(!umount(TOP "/b"));
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    CHECK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text) && !close(fd));
}

static void isolation(void) {
    int go[2], done[2];
    char byte;
    CHECK(!pipe(go) && !pipe(done));
    pid_t pid = fork();
    if (!pid) {
        CHECK(!unshare(CLONE_NEWNS) && write(done[1], "x", 1) == 1 && read(go[0], &byte, 1) == 1);
        // Later mounts of the parent are not visible, earlier ones are.
        CHECK(access(TOP "/b/late", F_OK) && !access(TOP "/a/program", F_OK));
        CHECK(!umount2(TOP "/a", MNT_DETACH) && !mount("x", TOP "/a", "tmpfs", 0, NULL));
        _exit(0);
    }
    CHECK(read(done[0], &byte, 1) == 1 && !mount("x", TOP "/b", "tmpfs", 0, NULL));
    CHECK(!mkdir(TOP "/b/late", 0755) && write(go[1], "x", 1) == 1);
    reap(pid);
    CHECK(!access(TOP "/a/program", F_OK) && !umount(TOP "/b"));

    CHECK(!mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_BIND | MS_NOSUID, NULL));
    CHECK(!chmod(TOP "/b", 0777));
    pid = fork();
    if (!pid) {
        CHECK(!setresgid(1000, 1000, 1000) && !setresuid(1000, 1000, 1000));
        FAILS(mount("x", TOP "/b", "tmpfs", 0, NULL), EPERM);
        FAILS(umount(TOP "/a"), EPERM);
        FAILS(mknod("/tmp/mounts-null", S_IFCHR | 0666, makedev(1, 3)), EPERM);
        CHECK(!unshare(CLONE_NEWUSER | CLONE_NEWNS));
        put("/proc/self/uid_map", "0 1000 1");
        put("/proc/self/setgroups", "deny");
        put("/proc/self/gid_map", "0 1000 1");
        FAILS(umount(TOP "/a"), EBUSY);
        FAILS(mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_BIND, NULL), EPERM);
        FAILS(mount(NULL, TOP "/a", NULL, MS_REMOUNT | MS_NOSUID, "size=1g"), EPERM);
        FAILS(mount("x", TOP "/b", "devtmpfs", 0, NULL), EPERM);
        FAILS(mount("x", TOP "/b", "sysfs", 0, NULL), EPERM);
        FAILS(mount("x", TOP "/b", "proc", 0, NULL), EPERM);
        FAILS(mount("x", TOP "/b", "tmpfs", 0, "uid=5"), EINVAL);
        CHECK(!mount("x", TOP "/b", "tmpfs", 0, "uid=0,gid=0,size=1m"));
        CHECK(strstr(slurp("/proc/self/mounts"), "x " TOP "/b tmpfs rw,nodev 0 0\n"));
        FAILS(mount(NULL, TOP "/b", NULL, MS_REMOUNT | MS_BIND, NULL), EPERM);
        FAILS(mknod(TOP "/b/null", S_IFCHR | 0666, makedev(1, 3)), EPERM);
        CHECK(!close(open(TOP "/b/file", O_CREAT | O_RDWR, 0600)));
        int pts = mount("x", TOP "/b", "devpts", 0, NULL);
        CHECK(!pts && access(TOP "/b/0", F_OK) && !access(TOP "/b/ptmx", R_OK | W_OK));
        _exit(0);
    }
    reap(pid);
    CHECK(!access(TOP "/a/program", F_OK) && access(TOP "/b/file", F_OK));
}

static void shared_memory(void) {
    struct statfs fs;
    CHECK(!statfs("/dev/shm", &fs) && fs.f_type == MAGIC);
    CHECK((fs.f_flags & 15) == (MS_NOSUID | MS_NODEV));
    int fd = shm_open("/mounts-test", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && !ftruncate(fd, PAGE));
    int *value = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(value != MAP_FAILED && !close(fd));
    pid_t pid = fork();
    if (!pid) {
        fd = shm_open("/mounts-test", O_RDWR, 0);
        int *peer = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        for (int i = 0; i < 100000; i++) __atomic_fetch_add(peer, 1, __ATOMIC_RELAXED);
        _exit(0);
    }
    for (int i = 0; i < 100000; i++) __atomic_fetch_add(value, 1, __ATOMIC_RELAXED);
    reap(pid);
    CHECK(*value == 200000 && !shm_unlink("/mounts-test") && !munmap(value, PAGE));
}

// Lookups must never see a half-changed tree, and memory must come back.
static void races(void) {
    long before = shmem();
    int stop[2], workers = 3;
    CHECK(!pipe(stop));
    for (int i = 0; i < workers; i++) {
        if (fork()) continue;
        struct pollfd done = { .fd = stop[0], .events = POLLIN };
        while (!poll(&done, 1, 0)) for (int n = 0; n < 100; n++) {
            struct stat st;
            CHECK(!stat(TOP "/a/program", &st) && S_ISREG(st.st_mode));
            CHECK(!stat(TOP "/b", &st) && S_ISDIR(st.st_mode));
            int fd = open(TOP "/b/x", O_CREAT | O_RDWR, 0600);
            if (fd >= 0) CHECK(write(fd, &st, sizeof st) == sizeof st && !close(fd));
        }
        _exit(0);
    }
    for (int i = 0; i < 2000; i++) {
        CHECK(!mount("x", TOP "/b", "tmpfs", 0, NULL));
        CHECK(!umount(TOP "/b"));
    }
    CHECK(write(stop[1], "x", 1) == 1);
    while (workers--) {
        int status;
        CHECK(wait(&status) > 0 && !status);
    }
    CHECK(!close(stop[0]) && !close(stop[1]) && shmem() == before);
    unlink(TOP "/b/x");
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--exit")) return 42;
    CHECK(!mkdir(TOP, 0755) && !mkdir(TOP "/a", 0755) && !mkdir(TOP "/b", 0755));
    long before = shmem();
    limits();
    CHECK(!mount("work", TOP "/a", "tmpfs", 0, NULL));
    mapped(TOP "/a");
    mapped("/tmp");
    names();
    programs();
    devices();
    trees();
    isolation();
    races();
    CHECK(!umount(TOP "/dev") && !umount(TOP "/a"));
    shared_memory();
    CHECK(shmem() == before);
    CHECK(!rmdir(TOP "/dev") && !rmdir(TOP "/a") && !rmdir(TOP "/b") && !rmdir(TOP));
    puts("mounts: ok");
    return 0;
}
