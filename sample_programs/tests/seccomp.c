// Classic BPF installation, validation, inheritance, precedence and enforcement.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "seccomp line %d (%s), errno=%d\n", __LINE__, #x, errno); \
    _exit(1); \
} } while (0)
#define DENIED(x, err) CHECK((x) == -1 && errno == (err))
#define ALLOW 0x7fff0000u
#define KILL_PROCESS 0x80000000u
#define ERROR(e) (0x50000u | (e))

struct insn {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};

struct prog {
    uint16_t len;
    struct insn *filter;
};

static int install(struct insn *insns, int count) {
    struct prog p = {count, insns};
    return syscall(SYS_seccomp, 1, 0, &p);
}

static void verify(void) {
    CHECK(prctl(PR_GET_SECCOMP) == 2);
    DENIED(syscall(SYS_getpid), EPERM);
    DENIED(syscall(SYS_gettid), EACCES);
    CHECK(syscall(SYS_getppid) >= 0);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "exec")) {
        verify();
        return 0;
    }
    struct insn deny_pid[] = {
        {0x20, 0, 0, 4},                  // seccomp_data.arch
        {0x15, 1, 0, 0xc000003e},
        {0x06, 0, 0, KILL_PROCESS},
        {0x20, 0, 0, 0},                  // seccomp_data.nr
        {0x15, 0, 1, SYS_getpid},
        {0x06, 0, 0, ERROR(EPERM)},
        {0x06, 0, 0, ALLOW},
    };
    struct insn deny_tid[] = {
        {0x20, 0, 0, 0},
        {0x15, 0, 1, SYS_gettid},
        {0x06, 0, 0, ERROR(EACCES)},
        {0x06, 0, 0, ALLOW},
    };
    struct insn bad[] = {{0x05, 0, 0, 1}, {0x06, 0, 0, ALLOW}};
    CHECK(!setgid(1000) && !setuid(1000));
    DENIED(install(deny_pid, 7), EACCES);
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    DENIED(install(bad, 2), EINVAL);
    bad[0] = (struct insn){0x20, 0, 0, 64};
    DENIED(install(bad, 2), EINVAL);
    CHECK(!install(deny_pid, 7));
    deny_pid[5].k = ALLOW;                // copy-in must be immutable
    DENIED(syscall(SYS_getpid), EPERM);
    CHECK(syscall(SYS_gettid) > 0);
    struct prog second = {4, deny_tid};
    CHECK(!prctl(PR_SET_SECCOMP, 2, &second));
    verify();
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        verify();
        execl("/proc/self/exe", argv[0], "exec", (char *)NULL);
        _exit(2);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        int flags = MAP_PRIVATE | MAP_ANONYMOUS;
        void *p = mmap(NULL, 4096, PROT_READ, flags, -1, 0);
        CHECK(p != MAP_FAILED);
        struct insn deny_vm[] = {
            {0x20, 0, 0, 0},
            {0x15, 1, 0, SYS_mmap},
            {0x15, 0, 1, SYS_munmap},
            {0x06, 0, 0, ERROR(EPERM)},
            {0x06, 0, 0, ALLOW},
        };
        CHECK(!install(deny_vm, sizeof deny_vm / sizeof *deny_vm));
        DENIED(syscall(SYS_mmap, NULL, 4096, PROT_READ, flags, -1, 0), EPERM);
        DENIED(munmap(p, 4096), EPERM);
        CHECK(*(volatile unsigned char *)p == 0);
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && !status);
    int pair[2];
    CHECK(!pipe(pair) && write(pair[1], "a", 1) == 1);
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        struct insn deny_io[] = {
            {0x20, 0, 0, 0},
            {0x15, 1, 0, SYS_read},
            {0x15, 0, 1, SYS_write},
            {0x06, 0, 0, ERROR(EPERM)},
            {0x06, 0, 0, ALLOW},
        };
        CHECK(!install(deny_io, sizeof deny_io / sizeof *deny_io));
        char byte = 'b';
        DENIED(read(pair[0], &byte, 1), EPERM);
        DENIED(write(pair[1], &byte, 1), EPERM);
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && !status);
    char bytes[2];
    CHECK(!close(pair[1]) && read(pair[0], bytes, 2) == 1 && bytes[0] == 'a');
    CHECK(!close(pair[0]));
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        struct insn deny_ids[] = {
            {0x20, 0, 0, 0},
            {0x15, 3, 0, SYS_getppid},
            {0x15, 2, 0, SYS_getpgrp},
            {0x15, 1, 0, SYS_getpgid},
            {0x15, 0, 1, SYS_getsid},
            {0x06, 0, 0, ERROR(EPERM)},
            {0x06, 0, 0, ALLOW},
        };
        CHECK(!install(deny_ids, sizeof deny_ids / sizeof *deny_ids));
        DENIED(syscall(SYS_getppid), EPERM);
        DENIED(syscall(SYS_getpgrp), EPERM);
        DENIED(syscall(SYS_getpgid, 0L), EPERM);
        DENIED(syscall(SYS_getsid, 0L), EPERM);
        struct insn die[] = {{0x06, 0, 0, KILL_PROCESS}};
        CHECK(!install(die, 1));
        syscall(SYS_getppid);
        _exit(2);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    puts("seccomp filters PASSED");
    return 0;
}
