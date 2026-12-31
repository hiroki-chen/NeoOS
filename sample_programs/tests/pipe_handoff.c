// Pass one token around a process ring. Keep CPU queries and fork/exit
// outside the timed interval. There is no machine-specific latency limit.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "pipe_handoff line %d (%s)\n", __LINE__, #expr); _exit(1); \
} } while (0)

enum { MAX = 16, WARMUP = 32, ROUNDS = 300 };
struct placement {
    unsigned first, last;
};

static uint64_t now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void ring(int n) {
    int pipes[MAX][2], id = 0;
    struct placement *cpu = mmap(NULL, n * sizeof *cpu, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(cpu != MAP_FAILED);
    for (int i = 0; i < n; ++i)
        CHECK(!pipe(pipes[i]));
    for (int i = 1; i < n; ++i) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            id = i;
            break;
        }
    }
    int in = pipes[(id + n - 1) % n][0], out = pipes[id][1];
    for (int i = 0; i < n; ++i) {
        if (pipes[i][0] != in) CHECK(!close(pipes[i][0]));
        if (pipes[i][1] != out) CHECK(!close(pipes[i][1]));
    }
    CHECK(!syscall(SYS_getcpu, &cpu[id].first, NULL, NULL));
    uint64_t samples[ROUNDS];
    // One extra round keeps worker teardown out of the last sample.
    for (int i = -WARMUP; i <= ROUNDS; ++i) {
        int token = i;
        uint64_t start = id ? 0 : now();
        if (id) CHECK(read(in, &token, sizeof token) == sizeof token);
        CHECK(write(out, &token, sizeof token) == sizeof token);
        if (!id) {
            CHECK(read(in, &token, sizeof token) == sizeof token);
            if (i >= 0 && i < ROUNDS) samples[i] = now() - start;
        }
        CHECK(token == i);
    }
    CHECK(!syscall(SYS_getcpu, &cpu[id].last, NULL, NULL));
    CHECK(!close(in) && !close(out));
    if (id) _exit(0);
    for (int i = 1; i < n; ++i) {
        int status;
        CHECK(wait(&status) > 0 && WIFEXITED(status) && !WEXITSTATUS(status));
    }

    qsort(samples, ROUNDS, sizeof samples[0], compare);
    printf("%d processes, us/hop P50 %.2f P95 %.2f, CPUs", n,
           samples[ROUNDS / 2] / (1000.0 * n), samples[ROUNDS * 95 / 100 - 1] / (1000.0 * n));
    for (int i = 0; i < n; ++i) printf(" %u->%u", cpu[i].first, cpu[i].last);
    putchar('\n');
    fflush(stdout);
    CHECK(!munmap(cpu, n * sizeof *cpu));
}

int main(void) {
    alarm(45);
    int sizes[] = {2, 4, 5, 8, MAX};
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; ++i)
        ring(sizes[i]);
    return 0;
}
