// Each round needs every CPU-bound worker to run before anyone can exit.
// With more workers than CPUs this requires involuntary preemption.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "fairness line %d: %s\n", __LINE__, #expr); _exit(1); \
} } while (0)

enum { ROUNDS = 8 };
static pthread_barrier_t start;
static atomic_uint epoch;
struct progress {
    _Alignas(64) atomic_uint seen;
};

static void ready(void) {
    int rc = pthread_barrier_wait(&start);
    CHECK(!rc || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *worker(void *arg) {
    struct progress *p = arg;
    ready();
    // No system calls, voluntary yields or blocking in this region.
    for (unsigned round = 1; round <= ROUNDS; ++round) {
        while (atomic_load(&epoch) != round)
            __asm__ volatile("pause");
        atomic_store(&p->seen, round);
    }
    return NULL;
}

int main(void) {
    cpu_set_t mask;
    CHECK(!sched_getaffinity(0, sizeof mask, &mask));
    int cpus = CPU_COUNT(&mask);
    CHECK(cpus > 0);
    int n = cpus + 2;
    static struct progress progress[CPU_SETSIZE + 2];
    static pthread_t threads[CPU_SETSIZE + 2];
    alarm(30);
    CHECK(!pthread_barrier_init(&start, NULL, n + 1));
    for (int i = 0; i < n; ++i)
        CHECK(!pthread_create(&threads[i], NULL, worker, &progress[i]));
    ready();
    struct timespec begin, end;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &begin));
    for (unsigned round = 1; round <= ROUNDS; ++round) {
        atomic_store(&epoch, round);
        for (int i = 0; i < n; ++i) {
            while (atomic_load(&progress[i].seen) != round)
                __asm__ volatile("pause");
        }
    }
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &end));
    for (int i = 0; i < n; ++i)
        CHECK(!pthread_join(threads[i], NULL));
    CHECK(!pthread_barrier_destroy(&start));
    long ms = (end.tv_sec - begin.tv_sec) * 1000 + (end.tv_nsec - begin.tv_nsec) / 1000000;
    printf("fairness PASSED: %d CPUs, %d workers, %d rounds in %ld ms\n", cpus, n, ROUNDS, ms);
    return 0;
}
