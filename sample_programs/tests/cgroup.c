// The cgroup2 hierarchy, pids limits, freezing, killing and device filters.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "cgroup line %d (%s), errno %d\n", \
    __LINE__, #x, errno); _exit(1); } } while (0)
#define FAILS(x, error) do { errno = 0; CHECK((x) < 0); CHECK(errno == (error)); } while (0)
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif

#define ROOT "/sys/fs/cgroup"
#define TOP ROOT "/neoos-test"
#define MNT "/tmp/cgroup-mount"
enum { USER = 1000 };
static volatile uint64_t *ticks;

static char *path(const char *format, ...) {
    static char buf[4][256];
    static int next;
    char *out = buf[next++ % 4];
    va_list args;
    va_start(args, format);
    vsnprintf(out, sizeof buf[0], format, args);
    va_end(args);
    return out;
}

static int put(const char *name, const char *text) {
    int fd = open(name, O_WRONLY | O_TRUNC);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, text, strlen(text));
    int error = errno;
    close(fd);
    errno = error;
    return n == (ssize_t)strlen(text) ? 0 : -1;
}

static int put_pid(const char *group, pid_t pid) {
    return put(path("%s/cgroup.procs", group), path("%d\n", pid));
}

static const char *get(const char *name) {
    static char buf[4096];
    int fd = open(name, O_RDONLY);
    CHECK(fd >= 0);
    size_t used = 0;
    ssize_t n;
    // Short reads have to continue the same text.
    while ((n = read(fd, buf + used, used ? 7 : 3)) > 0)
        used += n;
    CHECK(n == 0);
    close(fd);
    buf[used] = 0;
    return buf;
}

static long field(const char *name, const char *key) {
    const char *at = strstr(get(name), key);
    CHECK(at);
    return atol(at + strlen(key));
}

static void pause_ms(int ms) {
    struct timespec delay = { ms / 1000, ms % 1000 * 1000000L };
    nanosleep(&delay, NULL);
}

static void wait_field(const char *name, const char *key, long value) {
    for (int i = 0; field(name, key) != value; i++) {
        CHECK(i < 500);
        pause_ms(2);
    }
}

static pid_t sleeper(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid)
        for (;;)
            pause();
    return pid;
}

static int reap(pid_t pid) {
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    return status;
}

static void finish(pid_t pid) {
    int status = reap(pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void stop(pid_t pid) {
    CHECK(kill(pid, SIGKILL) == 0);
    reap(pid);
}

static void hierarchy(void) {
    struct statfs fs;
    CHECK(statfs(ROOT, &fs) == 0 && fs.f_type == 0x63677270);
    CHECK(strstr(get("/proc/filesystems"), "cgroup2"));
    CHECK(strstr(get("/proc/self/mountinfo"), ROOT));
    CHECK(strstr(get(ROOT "/cgroup.controllers"), "pids"));
    CHECK(access(ROOT "/cgroup.type", F_OK) < 0 && errno == ENOENT);

    CHECK(mkdir(TOP, 0755) == 0);
    FAILS(mkdir(TOP, 0755), EEXIST);
    FAILS(mkdir(TOP "/cgroup.procs", 0755), EEXIST);
    FAILS(open(TOP "/file", O_CREAT | O_WRONLY, 0600), EPERM);
    FAILS(unlink(TOP "/cgroup.procs"), EPERM);
    CHECK(!strcmp(get(TOP "/cgroup.type"), "domain\n"));
    CHECK(!strcmp(get(TOP "/cgroup.events"), "populated 0\nfrozen 0\n"));
    CHECK(field(ROOT "/cgroup.stat", "nr_descendants ") >= 1);

    // The files of a controller exist only where the parent enables it.
    if (!strstr(get(ROOT "/cgroup.subtree_control"), "pids")) {
        FAILS(access(TOP "/pids.max", F_OK), ENOENT);
        FAILS(put(TOP "/cgroup.subtree_control", "+pids"), ENOENT);
        CHECK(put(ROOT "/cgroup.subtree_control", "+pids\n") == 0);
    }
    CHECK(!strcmp(get(TOP "/pids.max"), "max\n"));
    FAILS(put(TOP "/cgroup.subtree_control", "+memory"), ENOENT);
    FAILS(put(TOP "/cgroup.subtree_control", "pids"), EINVAL);

    pid_t pid = sleeper();
    FAILS(put(TOP "/cgroup.procs", "999999999"), ESRCH);
    FAILS(put(TOP "/cgroup.procs", "x"), EINVAL);
    CHECK(put_pid(TOP, pid) == 0);
    CHECK(!strcmp(get(path("/proc/%d/cgroup", pid)), "0::/neoos-test\n"));
    CHECK(atoi(get(TOP "/cgroup.procs")) == pid);
    CHECK(atoi(get(TOP "/cgroup.threads")) == pid);
    CHECK(field(TOP "/cgroup.events", "populated ") == 1);
    CHECK(atoi(get(TOP "/pids.current")) == 1);
    FAILS(rmdir(TOP), EBUSY);
    // Processes live in the leaves of a subtree with controllers.
    FAILS(put(TOP "/cgroup.subtree_control", "+pids"), EBUSY);
    CHECK(mkdir(TOP "/leaf", 0755) == 0);
    CHECK(put_pid(TOP "/leaf", pid) == 0);
    CHECK(!strcmp(get(path("/proc/%d/cgroup", pid)), "0::/neoos-test/leaf\n"));
    CHECK(put(TOP "/cgroup.subtree_control", "+pids") == 0);
    FAILS(put_pid(TOP, pid), EBUSY);
    CHECK(atoi(get(TOP "/pids.current")) == 1);
    CHECK(atoi(get(TOP "/leaf/pids.current")) == 1);
    CHECK(get(TOP "/cgroup.procs")[0] == 0);
    FAILS(rmdir(TOP), EBUSY);
    stop(pid);
    CHECK(atoi(get(TOP "/leaf/pids.current")) == 0);
    CHECK(field(TOP "/cgroup.events", "populated ") == 0);

    // An open file outlives its group but no longer acts on it.
    int fd = open(TOP "/leaf/cgroup.procs", O_RDWR);
    CHECK(fd >= 0);
    CHECK(rmdir(TOP "/leaf") == 0);
    FAILS(write(fd, "0", 1), ENODEV);
    char byte;
    FAILS(read(fd, &byte, 1), ENODEV);
    close(fd);
    CHECK(put(TOP "/cgroup.subtree_control", "-pids") == 0);
}

static void *idle(void *arg) {
    pause();
    return arg;
}

static void limits(void) {
    CHECK(put(TOP "/pids.max", "3") == 0);
    FAILS(put(TOP "/pids.max", "-1"), EINVAL);
    long refused = field(TOP "/pids.events", "max ");
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        pthread_t thread, extra;
        CHECK(put(TOP "/cgroup.procs", "0") == 0);
        pid_t child = sleeper();
        CHECK(pthread_create(&thread, NULL, idle, NULL) == 0);
        CHECK(atoi(get(TOP "/pids.current")) == 3);
        CHECK(pthread_create(&extra, NULL, idle, NULL) == EAGAIN);
        FAILS(fork(), EAGAIN);
        // A zombie still takes up a PID.
        CHECK(kill(child, SIGKILL) == 0);
        siginfo_t info;
        CHECK(waitid(P_PID, child, &info, WEXITED | WNOWAIT) == 0 || errno == ENOSYS
              || errno == EINVAL);
        reap(child);
        CHECK(atoi(get(TOP "/pids.current")) == 2);
        // exec ends the other threads.
        execl("/busybox", "sh", "-c",
              "read n < " TOP "/pids.current && [ $n = 1 ]", NULL);
        _exit(1);
    }
    finish(pid);
    CHECK(field(TOP "/pids.events", "max ") == refused + 2);
    CHECK(atoi(get(TOP "/pids.current")) == 0);
    CHECK(atoi(get(TOP "/pids.peak")) == 3);
    CHECK(put(TOP "/pids.max", "max") == 0);
}

static pid_t counter(const char *group) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(put(path("%s/cgroup.procs", group), "0") == 0);
        for (;;)
            ++*ticks;
    }
    return pid;
}

static void freezing(void) {
    *ticks = 0;
    CHECK(mkdir(TOP "/inner", 0755) == 0);
    pid_t pid = counter(TOP "/inner");
    while (!*ticks)
        pause_ms(1);
    CHECK(put(TOP "/cgroup.freeze", "1") == 0);
    wait_field(TOP "/cgroup.events", "frozen ", 1);
    wait_field(TOP "/inner/cgroup.events", "frozen ", 1);
    CHECK(atoi(get(TOP "/inner/cgroup.freeze")) == 0);
    uint64_t before = *ticks;
    // An ordinary signal waits for the process to continue.
    CHECK(kill(pid, SIGTERM) == 0);
    pause_ms(50);
    CHECK(*ticks == before && waitpid(pid, NULL, WNOHANG) == 0);
    CHECK(put(TOP "/cgroup.freeze", "0") == 0);
    int status = reap(pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);

    // A process joins a frozen group, and SIGKILL still reaches it.
    CHECK(put(TOP "/inner/cgroup.freeze", "1") == 0);
    pid = counter(TOP "/inner");
    wait_field(TOP "/inner/cgroup.events", "populated ", 1);
    wait_field(TOP "/inner/cgroup.events", "frozen ", 1);
    before = *ticks;
    pause_ms(30);
    CHECK(*ticks == before);
    stop(pid);

    // Leaving a frozen group continues the process.
    pid = counter(TOP "/inner");
    wait_field(TOP "/inner/cgroup.events", "populated ", 1);
    CHECK(put_pid(TOP, pid) == 0);
    before = *ticks;
    for (int i = 0; *ticks == before; i++) {
        CHECK(i < 500);
        pause_ms(2);
    }
    stop(pid);

    // A sleeping system call resumes with its remaining work.
    int fds[2];
    CHECK(pipe(fds) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char byte;
        CHECK(put(TOP "/cgroup.procs", "0") == 0);
        CHECK(read(fds[0], &byte, 1) == 1 && byte == 'x');
        _exit(0);
    }
    wait_field(TOP "/cgroup.events", "populated ", 1);
    CHECK(put(TOP "/cgroup.freeze", "1") == 0);
    wait_field(TOP "/cgroup.events", "frozen ", 1);
    CHECK(write(fds[1], "x", 1) == 1);
    pause_ms(30);
    CHECK(waitpid(pid, NULL, WNOHANG) == 0);
    CHECK(put(TOP "/cgroup.freeze", "0") == 0);
    finish(pid);
    CHECK(close(fds[0]) == 0 && close(fds[1]) == 0);
    CHECK(rmdir(TOP "/inner") == 0);
}

// More busy processes than CPUs. Once a write to cgroup.freeze returns, only
// those already on a CPU may run on until the next interrupt.
static void freezing_queued(void) {
    enum { BUSY = 24, ROUNDS = 20 };
    pid_t pids[BUSY];
    uint64_t before[BUSY];
    for (int i = 0; i < BUSY; i++) {
        pids[i] = fork();
        CHECK(pids[i] >= 0);
        if (!pids[i]) {
            CHECK(put(TOP "/cgroup.procs", "0") == 0);
            for (;;)
                ++ticks[i * 8];
        }
    }
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    for (int round = 0; round < ROUNDS; round++) {
        int moved = 0;
        CHECK(put(TOP "/cgroup.freeze", "1") == 0);
        for (int i = 0; i < BUSY; i++)
            before[i] = ticks[i * 8];
        wait_field(TOP "/cgroup.events", "frozen ", 1);
        for (int i = 0; i < BUSY; i++) {
            moved += before[i] != ticks[i * 8];
            before[i] = ticks[i * 8];
        }
        CHECK(moved <= cpus);
        pause_ms(15);
        for (int i = 0; i < BUSY; i++)
            CHECK(before[i] == ticks[i * 8]);
        CHECK(put(TOP "/cgroup.freeze", "0") == 0);
        // Long enough for some to use up their time slice.
        pause_ms(40);
    }
    for (int i = 0; i < BUSY; i++)
        stop(pids[i]);
}

// Processes that fork as fast as possible must not outrun cgroup.kill.
static void killing(void) {
    CHECK(mkdir(TOP "/inner", 0755) == 0);
    CHECK(put(TOP "/pids.max", "60") == 0);
    for (int round = 0; round < 10; round++) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) {
            CHECK(put(round % 2 ? TOP "/cgroup.procs" : TOP "/inner/cgroup.procs", "0") == 0);
            signal(SIGCHLD, SIG_DFL);
            for (;;) {
                pid_t child = fork();
                if (child < 0)
                    while (waitpid(-1, NULL, WNOHANG) > 0) {}
                else if (!child && rand() % 2)
                    _exit(0);
            }
        }
        while (atoi(get(TOP "/pids.current")) < 20)
            pause_ms(1);
        CHECK(put(TOP "/cgroup.kill", "1") == 0);
        int status = reap(pid);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        wait_field(TOP "/cgroup.events", "populated ", 0);
        // PID 1 or this subreaper collects the orphans.
        for (int i = 0; atoi(get(TOP "/pids.current")); i++) {
            CHECK(i < 1000);
            pause_ms(2);
        }
    }
    FAILS(put(TOP "/cgroup.kill", "0"), EINVAL);
    CHECK(put(TOP "/pids.max", "max") == 0);
    CHECK(rmdir(TOP "/inner") == 0);
}

static void cpu_time(void) {
    CHECK(mkdir(TOP "/inner", 0755) == 0);
    long start = field(TOP "/cpu.stat", "usage_usec ");
    *ticks = 0;
    pid_t pid = counter(TOP "/inner");
    long last = start;
    for (int i = 0; i < 40; i++) {
        pause_ms(2);
        // Neither moving nor exiting may reduce the sum of the parent.
        if (i == 15)
            CHECK(put_pid(TOP, pid) == 0);
        if (i == 30)
            stop(pid);
        long now = field(TOP "/cpu.stat", "usage_usec ");
        CHECK(now >= last);
        last = now;
    }
    CHECK(last - start >= 20000 && last - start < 2000000);
    CHECK(field(TOP "/cpu.stat", "user_usec ") > 0);
    CHECK(rmdir(TOP "/inner") == 0);
    CHECK(field(TOP "/cpu.stat", "usage_usec ") >= last);
}

static void as_user(void) {
    CHECK(setgroups(0, NULL) == 0);
    CHECK(setresgid(USER, USER, USER) == 0 && setresuid(USER, USER, USER) == 0);
}

static void delegation(void) {
    CHECK(mkdir(TOP "/user", 0755) == 0);
    pid_t outside = sleeper();
    CHECK(chown(TOP "/user", USER, USER) == 0);
    struct stat st;
    // The limit of a group belongs to whoever created the group.
    CHECK(stat(TOP "/user/pids.max", &st) < 0 || st.st_uid == 0);
    CHECK(stat(TOP "/user/cgroup.procs", &st) == 0 && st.st_uid == 0);
    CHECK(chown(TOP "/user/cgroup.procs", USER, USER) == 0);
    CHECK(stat(TOP "/user/cgroup.freeze", &st) == 0 && st.st_uid == 0);

    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(put(TOP "/user/cgroup.procs", "0") == 0);
        as_user();
        FAILS(mkdir(TOP "/denied", 0755), EACCES);
        FAILS(put(TOP "/user/cgroup.freeze", "0"), EACCES);
        CHECK(mkdir(TOP "/user/a", 0755) == 0 && mkdir(TOP "/user/b", 0755) == 0);
        CHECK(stat(TOP "/user/a/cgroup.freeze", &st) == 0 && st.st_uid == USER);
        CHECK(put(TOP "/user/a/cgroup.procs", "0") == 0);
        CHECK(put(TOP "/user/b/cgroup.procs", "0") == 0);
        // Moving in or out needs access to the common ancestor.
        FAILS(put_pid(TOP "/user/a", outside), EACCES);
        FAILS(put(TOP "/cgroup.procs", "0"), EACCES);
        CHECK(rmdir(TOP "/user/a") == 0);
        CHECK(close(ready[1]) == 0);
        pause();
    }
    close(ready[1]);
    char byte;
    CHECK(read(ready[0], &byte, 1) == 0);
    close(ready[0]);
    // A privileged writer has only the rights of the file's opener.
    int sockets[2];
    CHECK(pipe(sockets) == 0);
    pid_t helper = vfork();
    CHECK(helper >= 0);
    if (!helper)
        _exit(0);
    finish(helper);
    int fd;
    CHECK(setresuid(USER, USER, 0) == 0);
    fd = open(TOP "/user/b/cgroup.procs", O_WRONLY);
    CHECK(setresuid(0, 0, 0) == 0);
    CHECK(fd >= 0);
    char text[16];
    int n = snprintf(text, sizeof text, "%d", outside);
    FAILS(write(fd, text, n), EACCES);
    close(fd);
    close(sockets[0]);
    close(sockets[1]);
    stop(outside);
    stop(pid);
    CHECK(rmdir(TOP "/user/b") == 0 && rmdir(TOP "/user") == 0);
}

static void namespace(void) {
    CHECK(mkdir(MNT, 0755) == 0);
    CHECK(mkdir(TOP "/ns", 0755) == 0 && mkdir(TOP "/other", 0755) == 0);
    char before[64], after[64];
    ssize_t n = readlink("/proc/self/ns/cgroup", before, sizeof before - 1);
    CHECK(n > 0);
    before[n] = 0;
    // The link leads to an object whose inode number identifies it.
    struct stat old, st;
    CHECK(stat("/proc/self/ns/cgroup", &old) == 0 && S_ISREG(old.st_mode));
    CHECK(strtoul(strchr(before, '[') + 1, NULL, 10) == old.st_ino);
    int fd = open("/proc/self/ns/cgroup", O_RDONLY);
    struct statfs fs;
    CHECK(fd >= 0 && fstatfs(fd, &fs) == 0 && fs.f_type == 0x6e736673);
    CHECK(syncfs(fd) == 0 && close(fd) == 0);
    FAILS(linkat(AT_FDCWD, "/proc/self/ns/cgroup", AT_FDCWD, "/tmp/link",
                 AT_SYMLINK_FOLLOW), EXDEV);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(put(TOP "/ns/cgroup.procs", "0") == 0);
        CHECK(unshare(CLONE_NEWCGROUP | CLONE_NEWNS) == 0);
        n = readlink("/proc/self/ns/cgroup", after, sizeof after - 1);
        CHECK(n > 0);
        after[n] = 0;
        CHECK(strcmp(before, after));
        CHECK(stat("/proc/self/ns/cgroup", &st) == 0);
        CHECK(st.st_dev == old.st_dev && st.st_ino != old.st_ino);
        CHECK(!strcmp(get("/proc/self/cgroup"), "0::/\n"));
        CHECK(!strcmp(get(path("/proc/%d/cgroup", getppid())), "0::/../..\n"));
        // The hierarchy above the namespace is out of reach.
        FAILS(put(TOP "/other/cgroup.procs", "0"), ENOENT);
        CHECK(mkdir(TOP "/ns/child", 0755) == 0);
        CHECK(mount("cgroup2", MNT, "cgroup2",
                    MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RELATIME, NULL) == 0);
        CHECK(stat(MNT "/child", &st) == 0 && stat(MNT "/other", &st) < 0);
        CHECK(statfs(MNT, &fs) == 0 && fs.f_type == 0x63677270);
        CHECK(put(MNT "/child/cgroup.procs", "0") == 0);
        CHECK(!strcmp(get("/proc/self/cgroup"), "0::/child\n"));
        CHECK(mount(NULL, MNT, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY
                    | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) == 0);
        FAILS(put(MNT "/cgroup.procs", "0"), EROFS);
        FAILS(mkdir(MNT "/new", 0755), EROFS);
        CHECK(atoi(get(MNT "/child/cgroup.procs")) == getpid());
        _exit(0);
    }
    finish(pid);
    CHECK(rmdir(TOP "/ns/child") == 0 && rmdir(TOP "/ns") == 0 && rmdir(TOP "/other") == 0);

    // A user namespace alone gives no view of the boot hierarchy.
    pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        as_user();
        CHECK(unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0);
        FAILS(mount("cgroup2", MNT, "cgroup2", 0, NULL), EPERM);
        CHECK(unshare(CLONE_NEWCGROUP) == 0);
        CHECK(mount("cgroup2", MNT, "cgroup2", 0, NULL) == 0);
        _exit(0);
    }
    finish(pid);
    CHECK(rmdir(MNT) == 0);
}

struct insn { uint8_t code, regs; int16_t off; int32_t imm; };
#define OP(code, dst, src, off, imm) { code, (src) << 4 | (dst), off, imm }
enum { PROG_LOAD = 5, PROG_ATTACH = 8, PROG_DETACH = 9, GET_FD_BY_ID = 13, QUERY = 16 };

static long bpf(int command, uint32_t *attr, size_t words) {
    return syscall(SYS_bpf, command, attr, words * 4);
}

static int load(const struct insn *insns, size_t count) {
    static const char license[] = "MIT";
    uint32_t attr[32] = { 15, count };
    memcpy(attr + 2, &(uint64_t){ (uintptr_t)insns }, 8);
    memcpy(attr + 4, &(uint64_t){ (uintptr_t)license }, 8);
    return bpf(PROG_LOAD, attr, 32);
}
#define LOAD(insns) load(insns, sizeof insns / sizeof *insns)

static int attach(int command, int group, int filter, uint32_t flags, int old) {
    uint32_t attr[8] = { group, filter, 6, flags, old };
    return bpf(command, attr, 8);
}

static int query(int group, uint32_t *ids, uint32_t room) {
    uint32_t attr[16] = { group, 6 };
    memcpy(attr + 4, &(uint64_t){ (uintptr_t)ids }, 8);
    attr[6] = room;
    CHECK(bpf(QUERY, attr, 16) == 0);
    CHECK(attr[3] == (attr[6] ? 2 : 0));
    return attr[6];
}

static void try_open(const char *name, int flags, int error) {
    int fd = open(name, flags);
    if (error) {
        CHECK(fd < 0 && errno == error);
    } else {
        CHECK(fd >= 0);
        close(fd);
    }
}

static void devices(void) {
    // Like runc: character device 1:3 for reading, all of 1:5, nothing else.
    static const struct insn filter[] = {
        OP(0x61, 2, 1, 0, 0),           // r2 = access_type
        OP(0x54, 2, 0, 0, 0xffff),      // w2 &= 0xffff
        OP(0x61, 3, 1, 0, 0),           // r3 = access_type
        OP(0x74, 3, 0, 0, 16),          // w3 >>= 16
        OP(0x61, 4, 1, 4, 0),           // r4 = major
        OP(0x61, 5, 1, 8, 0),           // r5 = minor
        OP(0x55, 2, 0, 7, 2),           // not a character device
        OP(0xbc, 1, 3, 0, 0),           // w1 = w3
        OP(0x54, 1, 0, 0, 2),           // w1 &= read
        OP(0x5d, 1, 3, 4, 0),           // other access
        OP(0x55, 4, 0, 3, 1),
        OP(0x55, 5, 0, 2, 3),
        OP(0xb4, 0, 0, 0, 1),
        OP(0x95, 0, 0, 0, 0),
        OP(0x55, 2, 0, 4, 2),
        OP(0x55, 4, 0, 3, 1),
        OP(0x55, 5, 0, 2, 5),
        OP(0xb4, 0, 0, 0, 1),
        OP(0x95, 0, 0, 0, 0),
        OP(0xb4, 0, 0, 0, 0),
        OP(0x95, 0, 0, 0, 0),
    };
    static const struct insn allow[] = { OP(0xb7, 0, 0, 0, 1), OP(0x95, 0, 0, 0, 0) };
    static const struct insn bad[][3] = {
        { OP(0x95, 0, 0, 0, 0) },                               // r0 is not set
        { OP(0xb7, 0, 0, 0, 1), OP(0xb7, 2, 0, 0, 1) },         // runs off the end
        { OP(0xb7, 0, 0, 0, 1), OP(0x05, 0, 0, -2, 0) },        // loop
        { OP(0x61, 0, 1, 12, 0), OP(0x95, 0, 0, 0, 0) },        // outside the context
        { OP(0x61, 0, 2, 0, 0), OP(0x95, 0, 0, 0, 0) },         // wild pointer
        { OP(0xbf, 0, 1, 0, 0), OP(0x95, 0, 0, 0, 0) },         // leaks a pointer
        { OP(0x85, 0, 0, 0, 1), OP(0x95, 0, 0, 0, 0) },         // helper call
        { OP(0xb7, 0, 0, 0, 1), OP(0x95, 0, 0, 0, 0), OP(0x95, 0, 0, 0, 0) },
    };
    static const int lengths[] = { 1, 2, 2, 2, 2, 2, 2, 3 };
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; i++)
        FAILS(load(bad[i], lengths[i]), EINVAL);

    CHECK(mkdir(TOP "/dev", 0755) == 0);
    int group = open(TOP "/dev", O_RDONLY | O_DIRECTORY);
    int parent = open(TOP, O_RDONLY | O_DIRECTORY);
    int fd = LOAD(filter), all = LOAD(allow);
    CHECK(group >= 0 && parent >= 0 && fd >= 0 && all >= 0);
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
    int null = open("/dev/null", O_RDWR);
    FAILS(attach(PROG_ATTACH, null, fd, 2, 0), EBADF);
    FAILS(attach(PROG_ATTACH, group, null, 2, 0), EINVAL);
    FAILS(attach(PROG_ATTACH, group, fd, 0, 0), EINVAL);
    FAILS(attach(PROG_ATTACH, group, fd, 6, all), ENOENT);
    CHECK(attach(PROG_ATTACH, group, fd, 2, 0) == 0);
    FAILS(attach(PROG_ATTACH, group, fd, 2, 0), EINVAL);
    uint32_t ids[4] = { 0 };
    CHECK(query(group, ids, 4) == 1 && ids[0]);
    CHECK(query(parent, ids + 1, 1) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        try_open("/dev/zero", O_RDWR, 0);
        CHECK(put(TOP "/dev/cgroup.procs", "0") == 0);
        try_open("/dev/null", O_RDONLY, 0);
        try_open("/dev/null", O_WRONLY, EPERM);
        try_open("/dev/null", O_RDWR, EPERM);
        try_open("/dev/zero", O_RDWR, 0);
        try_open("/dev/urandom", O_RDONLY, EPERM);
        // Open descriptors and ordinary files are not affected.
        CHECK(write(null, "x", 1) == 1);
        try_open("/busybox", O_RDONLY, 0);
        // A permissive filter below does not override the group above.
        CHECK(mkdir(TOP "/dev/sub", 0755) == 0);
        int sub = open(TOP "/dev/sub", O_RDONLY | O_DIRECTORY);
        CHECK(sub >= 0 && attach(PROG_ATTACH, sub, all, 2, 0) == 0);
        CHECK(put(TOP "/dev/sub/cgroup.procs", "0") == 0);
        try_open("/dev/urandom", O_RDONLY, EPERM);
        // Replace the filter by ID as runc does for an update.
        int old = bpf(GET_FD_BY_ID, (uint32_t[3]){ ids[0] }, 3);
        CHECK(old >= 0);
        CHECK(close(all) == 0 && (all = LOAD(allow)) >= 0);
        CHECK(attach(PROG_ATTACH, group, all, 6, old) == 0);
        try_open("/dev/urandom", O_RDONLY, 0);
        FAILS(attach(PROG_DETACH, group, old, 0, 0), ENOENT);
        CHECK(attach(PROG_DETACH, group, all, 0, 0) == 0);
        CHECK(query(group, NULL, 0) == 0);
        as_user();
        FAILS(LOAD(allow), EPERM);
        _exit(0);
    }
    finish(pid);
    // The program goes away with its last user.
    close(fd);
    FAILS(bpf(GET_FD_BY_ID, (uint32_t[3]){ ids[0] }, 3), ENOENT);
    close(all);
    close(null);
    close(group);
    close(parent);
    CHECK(rmdir(TOP "/dev/sub") == 0 && rmdir(TOP "/dev") == 0);
}

int main(void) {
    alarm(60);
    ticks = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(ticks != MAP_FAILED);
    struct { const char *name; void (*run)(void); } tests[] = {
        { "hierarchy", hierarchy }, { "limits", limits }, { "freezing", freezing },
        { "freezing queued processes", freezing_queued },
        { "killing", killing }, { "cpu time", cpu_time }, { "delegation", delegation },
        { "namespace", namespace }, { "devices", devices },
    };
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        tests[i].run();
        printf("cgroup: %s passed\n", tests[i].name);
        fflush(stdout);
    }
    CHECK(rmdir(TOP) == 0);
    puts("cgroup: all tests passed");
}
