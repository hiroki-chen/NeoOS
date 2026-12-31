// Exercise changes to process IDs while another CPU is making fast syscalls.
#define _GNU_SOURCE
#include <assert.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static struct {
    atomic_int step;
    pid_t orphan;
} *shared;

static void reap(pid_t child) {
    int status;
    assert(waitpid(child, &status, 0) == child && status == 0);
}

static void adoption(void) {
    pid_t owner = getpid();
    assert(!prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L));
    pid_t middle = fork();
    assert(middle >= 0);
    if (!middle) {
        alarm(5);
        pid_t parent = getpid();
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            alarm(5);
            assert(syscall(SYS_getppid) == parent);
            atomic_store(&shared->step, 1);
            // No blocking syscall or parent-death signal to refresh the snapshot.
            while (atomic_load(&shared->step) == 1) {
                long pid = syscall(SYS_getppid);
                assert(pid == parent || pid == owner);
            }
            assert(syscall(SYS_getppid) == owner);
            _exit(0);
        }
        shared->orphan = child;
        while (!atomic_load(&shared->step)) sched_yield();
        _exit(0);
    }
    reap(middle);
    atomic_store(&shared->step, 2);
    reap(shared->orphan);
}

static void groups(void) {
    pid_t group = getpgrp();
    pid_t sid = getsid(0);
    atomic_store(&shared->step, 0);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        alarm(5);
        pid_t me = getpid();
        for (int i = 0; i < 32; ++i) {
            pid_t expected = i % 2 ? me : group;
            assert(syscall(SYS_getpgrp) == expected);
            assert(syscall(SYS_getpgid, 0L) == expected);
            atomic_store(&shared->step, 2 * i + 1);
            while (atomic_load(&shared->step) == 2 * i + 1)
                syscall(SYS_getpgrp);
        }
        assert(getpgid(0) == group && getsid(0) == sid);
        assert(setsid() == me);
        assert(getsid(0) == me && getpgid(0) == me && getpgrp() == me);
        assert(getpgid(getppid()) == group && getsid(getppid()) == sid);
        _exit(0);
    }
    for (int i = 0; i < 32; ++i) {
        while (atomic_load(&shared->step) != 2 * i + 1) sched_yield();
        assert(!setpgid(child, i % 2 ? group : child));
        atomic_store(&shared->step, 2 * i + 2);
    }
    reap(child);
}

int main(void) {
    alarm(15);
    shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(shared != MAP_FAILED);
    atomic_init(&shared->step, 0);
    adoption();
    groups();
    assert(!munmap(shared, sizeof *shared));
    puts("fast process IDs PASSED");
    return 0;
}
