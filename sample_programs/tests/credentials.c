// Run as root. All permanent ID transitions happen in a forked child.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "credentials test failed at line %d (%s), errno=%d\n", \
            __LINE__, #expr, errno); return 1; \
} } while (0)
#define DENIED(expr, code) CHECK((expr) == -1 && errno == (code))

static int inspect(pid_t target, int can_read_args, int can_read_exe) {
    char path[64], buf[128];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", target);
    if (can_read_args) {
        CHECK(access(path, R_OK) == 0);
        int fd = open(path, O_RDONLY);
        CHECK(fd >= 0 && read(fd, buf, sizeof(buf)) > 0 && close(fd) == 0);
    } else {
        DENIED(access(path, R_OK), EACCES);
        DENIED(open(path, O_RDONLY), EACCES);
    }
    snprintf(path, sizeof(path), "/proc/%d/exe", target);
    if (can_read_exe) {
        CHECK(readlink(path, buf, sizeof(buf)) > 0);
        CHECK(close(open(path, O_RDONLY)) == 0);
    } else {
        DENIED(readlink(path, buf, sizeof(buf)), EACCES);
        DENIED(open(path, O_RDONLY), EACCES);
    }
    const char *private_files[] = {"auxv", "io"};
    for (size_t i = 0; i < sizeof(private_files) / sizeof(private_files[0]); i++) {
        snprintf(path, sizeof(path), "/proc/%d/%s", target, private_files[i]);
        if (can_read_exe) {
            int fd = open(path, O_RDONLY);
            CHECK(fd >= 0 && read(fd, buf, sizeof(buf)) > 0 && close(fd) == 0);
        } else {
            DENIED(open(path, O_RDONLY), EACCES);
        }
    }
    snprintf(path, sizeof(path), "/proc/%d/maps", target);
    DENIED(open(path, O_RDONLY), EACCES);
    snprintf(path, sizeof(path), "/proc/%d/fd", target);
    DENIED(open(path, O_RDONLY | O_DIRECTORY), EACCES);
    return 0;
}

static int inspect_as_user(pid_t target, int args, int exe) {
    pid_t reader = fork();
    CHECK(reader >= 0);
    if (!reader) {
        CHECK(setresgid(1000, 1000, 1000) == 0);
        CHECK(setresuid(1000, 1000, 1000) == 0);
        _exit(inspect(target, args, exe));
    }
    int status;
    CHECK(waitpid(reader, &status, 0) == reader && status == 0);
    return 0;
}

static int proc_access(void) {
    CHECK(prctl(PR_GET_DUMPABLE) == 1);
    DENIED(prctl(PR_SET_DUMPABLE, 2L), EINVAL);
    for (int allowed = 1; allowed >= 0; --allowed) {
        CHECK(prctl(PR_SET_DUMPABLE, (long)allowed) == 0);
        CHECK(prctl(PR_GET_DUMPABLE) == allowed);
        char buf[128];
        CHECK(readlink("/proc/self/exe", buf, sizeof(buf)) > 0);
        // Keep the child alive until both the parent and a sibling have read it.
        int gate[2];
        CHECK(pipe(gate) == 0);
        pid_t target = fork();
        CHECK(target >= 0);
        if (!target) {
            close(gate[1]);
            _exit(prctl(PR_GET_DUMPABLE) != allowed || read(gate[0], buf, 1) != 0);
        }
        close(gate[0]);
        CHECK(inspect(target, 1, allowed) == 0);
        CHECK(inspect_as_user(target, 1, allowed) == 0);
        close(gate[1]);
        int status;
        CHECK(waitpid(target, &status, 0) == target && status == 0);
    }
    return 0;
}

static int after_exec(void) {
    uid_t r, e, s;
    gid_t groups[2];
    CHECK(getresuid(&r, &e, &s) == 0 && r == 1000 && e == r && s == r);
    CHECK(getresgid(&r, &e, &s) == 0 && r == 1000 && e == r && s == r);
    CHECK(getgroups(2, groups) == 2 && groups[0] == 100 && groups[1] == 123);
    CHECK(getauxval(AT_UID) == 1000 && getauxval(AT_EUID) == 1000);
    CHECK(getauxval(AT_GID) == 1000 && getauxval(AT_EGID) == 1000);
    // The procfs snapshot must now describe the new unprivileged image.
    int fd = open("/proc/self/auxv", O_RDONLY);
    unsigned long pair[2];
    int seen = 0;
    CHECK(fd >= 0);
    do {
        CHECK(read(fd, pair, sizeof(pair)) == sizeof(pair));
        if (pair[0] == AT_EUID) {
            CHECK(pair[1] == 1000);
            seen++;
        }
    } while (pair[0] != AT_NULL);
    CHECK(close(fd) == 0 && seen == 1);
    DENIED(setuid(0), EPERM);
    DENIED(setgid(0), EPERM);
    return proc_access();
}

static int child(void) {
    uid_t r, e, s;
    gid_t groups[] = {123, 100};
    CHECK(setgroups(2, groups) == 0 && getgroups(0, NULL) == 2);
    DENIED(getgroups(1, groups), EINVAL);
    DENIED(syscall(SYS_getgroups, 2, NULL), EFAULT);
    DENIED(syscall(SYS_setgroups, 65537, NULL), EINVAL);
    CHECK(setregid(-1, 1000) == 0 && getgid() == 0 && getegid() == 1000);
    CHECK(prctl(PR_GET_DUMPABLE) == 0);
    // A matching effective ID cannot hide a different real or saved ID.
    pid_t mixed = fork();
    CHECK(mixed >= 0);
    if (!mixed) {
        CHECK(setuid(1000) == 0);
        CHECK(prctl(PR_SET_DUMPABLE, 1L) == 0);
        _exit(inspect_as_user(getpid(), 1, 0));
    }
    int status;
    CHECK(waitpid(mixed, &status, 0) == mixed && status == 0);
    CHECK(setresgid(1000, 1000, 1000) == 0);
    CHECK(setresuid(-1, 1000, -1) == 0);
    CHECK(getresuid(&r, &e, &s) == 0 && r == 0 && e == 1000 && s == 0);
    CHECK(prctl(PR_SET_DUMPABLE, 1L) == 0);
    CHECK(inspect_as_user(getpid(), 0, 0) == 0);
    CHECK(access("private", R_OK) == 0);
    DENIED(faccessat(AT_FDCWD, "private", R_OK, AT_EACCESS), EACCES);
    DENIED(open("private", O_RDONLY), EACCES);
    DENIED(setresuid(1000, 7, -1), EPERM);
    CHECK(getuid() == 0 && geteuid() == 1000);
    CHECK(setreuid(-1, 0) == 0 && geteuid() == 0);
    CHECK(setuid(1000) == 0);
    CHECK(prctl(PR_GET_DUMPABLE) == 0);
    DENIED(setgroups(0, NULL), EPERM);
    DENIED(setresuid(0, 0, 0), EPERM);
    DENIED(setregid(0, 0), EPERM);
    DENIED(kill(getppid(), 0), EPERM);
    DENIED(kill(1, 0), EPERM);
    DENIED(syscall(SYS_tkill, getppid(), 0), EPERM);
    DENIED(syscall(SYS_tgkill, getppid(), getppid(), 0), EPERM);
    CHECK(kill(getpid(), 0) == 0);
    // A mkdir -p walk can cross an existing root-owned parent (mode 0755).
    DENIED(mkdir("shared/", 0755), EEXIST);
    DENIED(mkdirat(AT_FDCWD, "private", 0755), EEXIST);
    DENIED(mkdir("missing", 0755), EACCES);
    DENIED(mkdir("hidden/.", 0755), EACCES);
    DENIED(mkdir("hidden/missing", 0755), EACCES);
    DENIED(chdir("hidden"), EACCES);
    DENIED(open("/proc/1/fd", O_RDONLY | O_DIRECTORY), EACCES);
    DENIED(access("hidden/../shared", F_OK), EACCES);
    DENIED(open("private", O_CREAT | O_TRUNC | O_WRONLY, 0600), EACCES);
    DENIED(chmod("private", 0777), EPERM);
    DENIED(chown("private", 1000, 1000), EPERM);
    DENIED(open("new", O_CREAT | O_WRONLY, 0600), EACCES);
    DENIED(open("/dev/ttyS0", O_RDONLY), EACCES);
    DENIED(open("/proc/1/maps", O_RDONLY), EACCES);
    DENIED(access("/proc/1/maps", R_OK), EACCES);
    DENIED(open("/proc/1/cmdline", O_RDONLY), EACCES);
    char linkbuf[64];
    DENIED(readlink("/proc/1/exe", linkbuf, sizeof(linkbuf)), EACCES);
    DENIED(open("/proc/1/cwd", O_RDONLY | O_DIRECTORY), EACCES);
    CHECK(close(open("/proc/1/status", O_RDONLY)) == 0);
    struct stat procst;
    CHECK(stat("/proc/self", &procst) == 0 && procst.st_uid == geteuid() && procst.st_gid == getegid());
    CHECK(close(open("/proc/self/maps", O_RDONLY)) == 0);
    DENIED(link("private", "shared/link"), EPERM);
    DENIED(linkat(AT_FDCWD, "private", AT_FDCWD, "shared/link", 0), EPERM);
    DENIED(unlink("sticky/root"), EPERM);
    DENIED(rename("sticky/root", "sticky/moved"), EPERM);
    DENIED(execl("group", "group", (char *)NULL), EACCES);
    int fd = open("group", O_RDONLY);
    CHECK(fd >= 0);
    CHECK(mmap(NULL, 4096, PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED && errno == EACCES);
    CHECK(close(fd) == 0);
    DENIED(open("group", O_WRONLY), EACCES);
    umask(0027);
    fd = open("shared/file", O_RDWR | O_CREAT | O_EXCL, 0666);
    struct stat st;
    CHECK(fd >= 0 && fstat(fd, &st) == 0);
    DENIED(linkat(fd, "", AT_FDCWD, "shared/link", AT_EMPTY_PATH), ENOENT);
    CHECK(!linkat(AT_FDCWD, "shared/file", AT_FDCWD, "shared/link", 0));
    CHECK(!unlink("shared/link"));
    CHECK(st.st_uid == 1000 && st.st_gid == 100 && (st.st_mode & 0777) == 0640);
    DENIED(fchown(fd, 0, -1), EPERM);
    DENIED(fchown(fd, -1, 0), EPERM);
    CHECK(fchown(fd, -1, 123) == 0 && fchmod(fd, 0040) == 0);
    DENIED(open("shared/file", O_RDONLY), EACCES); // owner class wins
    CHECK(write(fd, "x", 1) == 1 && close(fd) == 0);
    CHECK(mkdir("shared/dir", 0777) == 0 && stat("shared/dir", &st) == 0);
    CHECK(st.st_gid == 100 && (st.st_mode & 07777) == 02750);
    CHECK(rmdir("shared/dir") == 0);
    CHECK(unlink("shared/file") == 0);
    DENIED(socket(AF_INET, SOCK_RAW, IPPROTO_TCP), EPERM);
    int echo = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    CHECK(echo >= 0);
    int one = 1;
    DENIED(setsockopt(echo, IPPROTO_IP, IP_HDRINCL, &one, sizeof one), EPERM);
    CHECK(close(echo) == 0);
    echo = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    CHECK(echo >= 0 && close(echo) == 0);
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(sock >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(80)};
    DENIED(bind(sock, (struct sockaddr *)&addr, sizeof addr), EACCES);
    close(sock);
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(master >= 0 && unlockpt(master) == 0);
    char *slave = ptsname(master);
    CHECK(slave && stat(slave, &st) == 0 && st.st_uid == 1000);
    fd = open(slave, O_RDWR | O_NOCTTY);
    CHECK(fd >= 0 && close(fd) == 0 && close(master) == 0);
    fd = open("/bin/credentials_test", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    char *args[] = {"credentials_test", "exec", NULL};
    fexecve(fd, args, environ);
    CHECK(0);
    return 1;
}

// The kernel starts its own copy with UID 0, although /sys is read-only.
static int trusted_helper(void) {
    char text[512] = "";
    int out[2], status;
    CHECK(pipe(out) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        if (setgroups(0, NULL) || setresgid(1000, 1000, 1000)) _exit(99);
        if (setresuid(1000, 1000, 1000) || dup2(out[1], 2) != 2) _exit(99);
        execl("/sys/neoos/sudo", "sudo", "-n", "true", NULL);
        _exit(99);
    }
    close(out[1]);
    ssize_t n, len = 0;
    while ((n = read(out[0], text + len, sizeof text - 1 - len)) > 0) len += n;
    CHECK(close(out[0]) == 0 && waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) != 99);
    CHECK(!strstr(text, "trusted helper unavailable"));
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "exec")) return after_exec();
    CHECK(geteuid() == 0);
    DENIED(syscall(0x7fffffffL), ENOSYS);
    if (trusted_helper()) return 1;
    char dir[] = "/tmp/credentials-XXXXXX";
    CHECK(mkdtemp(dir) && chmod(dir, 0755) == 0 && chdir(dir) == 0);
    int saved_dir = open(".", O_RDONLY | O_DIRECTORY);
    char cwd[128];
    CHECK(saved_dir >= 0 && chdir("/") == 0 && fchdir(saved_dir) == 0);
    CHECK(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, dir));
    CHECK(close(saved_dir) == 0);
    CHECK(mkdir("hidden", 0700) == 0 && mkdir("shared", 0700) == 0);
    CHECK(chown("shared", 0, 100) == 0 && chmod("shared", 02770) == 0);
    CHECK(mkdir("sticky", 0700) == 0 && chmod("sticky", 01777) == 0);
    CHECK(close(open("sticky/root", O_CREAT | O_WRONLY, 0600)) == 0);
    CHECK(close(open("private", O_CREAT | O_WRONLY, 0600)) == 0);
    CHECK(close(open("group", O_CREAT | O_WRONLY, 0640)) == 0);
    CHECK(chown("group", 0, 100) == 0);
    // Timestamps have one-second resolution. Both calls must advance ctime
    // without touching mtime, and chmod must keep the sticky bit.
    struct stat before, after;
    CHECK(stat("sticky", &before) == 0 && sleep(1) == 0);
    CHECK(chmod("sticky", 01777) == 0 && stat("sticky", &after) == 0);
    CHECK((after.st_mode & 07777) == 01777 && after.st_ctime > before.st_ctime);
    CHECK(after.st_mtime == before.st_mtime && sleep(1) == 0);
    CHECK(chown("sticky", 0, 0) == 0 && stat("sticky", &before) == 0);
    CHECK(before.st_ctime > after.st_ctime && before.st_mtime == after.st_mtime);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) _exit(child());
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(getuid() == 0 && geteuid() == 0 && getegid() == 0);
    CHECK(unlink("sticky/root") == 0 && rmdir("sticky") == 0);
    CHECK(unlink("group") == 0 && unlink("private") == 0);
    CHECK(rmdir("shared") == 0 && rmdir("hidden") == 0);
    CHECK(chdir("/") == 0 && rmdir(dir) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("credentials test PASSED");
    return 0;
}
