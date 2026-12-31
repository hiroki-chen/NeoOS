// Compare raw syscall throughput across processes and within one process.
#define _GNU_SOURCE
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef unsigned long long u64;
enum { MAX_WORKERS = 4, WARM_NS = 40000000, RUN_NS = 500000000, BATCH = 128 };

struct stats {
    u64 turns, contended, wait_ns, held_ns;
};

static struct stats snapshot(int report) {
    FILE *f = fopen("/proc/self/status", "r");
    assert(f);
    struct stats s = {0};
    char line[512];
    while (fgets(line, sizeof line, f)) {
        if (report && (!strncmp(line, "Seccomp", 7) ||
                       !strncmp(line, "Cpus_allowed_list", 17)))
            fputs(line, stdout);
        if (sscanf(line, "KernelTurns: %llu", &s.turns) && report)
            puts("Kernel Turn counters enabled");
        sscanf(line, "KernelTurnsContended: %llu", &s.contended);
        sscanf(line, "KernelTurnWaitNs: %llu", &s.wait_ns);
        sscanf(line, "KernelTurnHeldNs: %llu", &s.held_ns);
    }
    fclose(f);
    return s;
}

static u64 now(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (u64)t.tv_sec * 1000000000 + t.tv_nsec;
}

struct worker {
    _Alignas(128) u64 calls;
    struct stats delta;
    unsigned cpu;
};

static struct {
    atomic_int ready;
    _Atomic u64 start;
    struct worker workers[MAX_WORKERS];
} *group;
static int processes, nr;

static void *run(void *arg) {
    struct worker *w = arg;
    // All threads share the same counters. Read them once per process.
    int collect = processes || w == group->workers;
    assert(syscall(nr, 0L) >= 0);
    atomic_fetch_add(&group->ready, 1);
    u64 start;
    while (!(start = atomic_load(&group->start))) sched_yield();
    struct stats before = {0};
    if (collect) before = snapshot(0);
    while (now() < start)
        for (int i = 0; i < BATCH; ++i) syscall(nr, 0L);
    u64 calls = 0;
    while (now() < start + RUN_NS) {
        for (int i = 0; i < BATCH; ++i) syscall(nr, 0L);
        calls += BATCH;
    }
    w->calls = calls;
    if (collect) {
        struct stats after = snapshot(0);
        w->delta = (struct stats){
            after.turns - before.turns, after.contended - before.contended,
            after.wait_ns - before.wait_ns, after.held_ns - before.held_ns
        };
    }
    assert(!syscall(SYS_getcpu, &w->cpu, NULL, NULL));
    return NULL;
}

static void measure(const char *name, int n) {
    pthread_t threads[MAX_WORKERS];
    pid_t children[MAX_WORKERS];
    group = mmap(NULL, sizeof *group, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(group != MAP_FAILED);
    atomic_init(&group->ready, 0);
    atomic_init(&group->start, 0);
    for (int i = 0; i < n; ++i) {
        if (processes) {
            children[i] = fork();
            assert(children[i] >= 0);
            if (!children[i]) {
                run(&group->workers[i]);
                _exit(0);
            }
        } else {
            assert(!pthread_create(&threads[i], NULL, run, &group->workers[i]));
        }
    }
    while (atomic_load(&group->ready) != n) usleep(100);
    atomic_store(&group->start, now() + WARM_NS);
    u64 calls = 0;
    struct stats sum = {0};
    for (int i = 0; i < n; ++i) {
        if (processes) {
            int status;
            assert(waitpid(children[i], &status, 0) == children[i] && !status);
        } else {
            assert(!pthread_join(threads[i], NULL));
        }
        struct worker *w = &group->workers[i];
        calls += w->calls;
        sum.turns += w->delta.turns;
        sum.contended += w->delta.contended;
        sum.wait_ns += w->delta.wait_ns;
        sum.held_ns += w->delta.held_ns;
    }
    printf("%s,%c,%d,%.0f,", name, processes ? 'P' : 'T', n, calls * 1e9 / RUN_NS);
    if (sum.turns)
        printf("%llu,%.2f,%.2f,%.2f,", sum.turns, 100.0 * sum.contended / sum.turns,
               (double)sum.wait_ns / sum.turns, (double)sum.held_ns / sum.turns);
    else
        printf(",,,,");
    for (int i = 0; i < n; ++i) printf("%s%u", i ? "/" : "", group->workers[i].cpu);
    puts("");
    fflush(stdout);
    assert(!munmap(group, sizeof *group));
}

int main(void) {
    static const struct { int nr; const char *name; } tests[] = {
        {SYS_getpid, "getpid"}, {SYS_gettid, "gettid"}, {SYS_getppid, "getppid"},
        {SYS_getpgrp, "getpgrp"}, {SYS_getpgid, "getpgid"}, {SYS_getsid, "getsid"}
    };
    snapshot(1);
    puts("test,mode,n,ops_sec,turns,contended_pct,wait_ns,held_ns,cpus");
    fflush(stdout);
    for (unsigned i = 0; i < sizeof tests / sizeof *tests; ++i) {
        nr = tests[i].nr;
        for (int n = 1; n <= MAX_WORKERS; ++n)
            for (processes = 1; processes >= 0; --processes)
                measure(tests[i].name, n);
    }
    return 0;
}
