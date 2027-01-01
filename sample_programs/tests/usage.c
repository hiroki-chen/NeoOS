// Regression tests for BusyBox time and first faults in a partial last page.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "usage line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)

static long micros(struct timeval t) {
    return t.tv_sec * 1000000L + t.tv_usec;
}
static long cpu_us(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t) != 0) return -1;
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

// GNU Wget probes the available clocks before timing a transfer.
static int clock_resolutions(void) {
    const clockid_t clocks[] = {
        CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID,
        CLOCK_THREAD_CPUTIME_ID, CLOCK_MONOTONIC_RAW, CLOCK_BOOTTIME,
        CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE,
    };
    for (size_t i = 0; i < sizeof(clocks) / sizeof(clocks[0]); i++) {
        clockid_t id = clocks[i];
        int coarse = id == CLOCK_REALTIME_COARSE || id == CLOCK_MONOTONIC_COARSE;
        struct timespec res = {-1, -1}, now;
        CHECK(clock_getres(id, &res) == 0);
        CHECK(res.tv_sec == 0 && res.tv_nsec == (coarse ? 10000000L : 1L));
        CHECK(clock_gettime(id, &now) == 0 && now.tv_nsec % res.tv_nsec == 0);
        CHECK(syscall(SYS_clock_getres, id, NULL) == 0);
    }
    CHECK(syscall(SYS_clock_getres, -1, NULL) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_clock_getres, CLOCK_REALTIME, (void *)1) == -1 && errno == EFAULT);
    return 0;
}

static int thread_policy(pthread_t thread) {
    struct sched_param param = {.sched_priority = -1};
    int policy = -1;
    CHECK(pthread_getschedparam(thread, &policy, &param) == 0);
    CHECK(policy == SCHED_OTHER && param.sched_priority == 0);
    return 0;
}

static void *query_policy(void *parent) {
    if (thread_policy(pthread_self()) || thread_policy(*(pthread_t *)parent))
        return parent;
    return NULL;
}

static int scheduling(void) {
    pthread_t main_thread = pthread_self(), worker;
    void *result;
    CHECK(!thread_policy(main_thread));
    CHECK(!pthread_create(&worker, NULL, query_policy, &main_thread));
    CHECK(!pthread_join(worker, &result) && !result);
    int words[] = {-1, 42};
    CHECK(syscall(SYS_sched_getscheduler, 0) == SCHED_OTHER);
    CHECK(syscall(SYS_sched_getparam, 0, words) == 0 && !words[0] && words[1] == 42);
    CHECK(syscall(SYS_sched_getparam, 0, NULL) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_sched_getparam, 0, (void *)-1) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_sched_getparam, -1, words) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_sched_getscheduler, -1) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_sched_getparam, INT32_MAX, words) == -1 && errno == ESRCH);
    CHECK(syscall(SYS_sched_getscheduler, INT32_MAX) == -1 && errno == ESRCH);
    return 0;
}

static int faults(void) {
    enum { pages = 16, size = pages * 4096 };
    volatile unsigned char *mem = mmap(NULL, size, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct rusage start, end;
    CHECK(mem != MAP_FAILED && getrusage(RUSAGE_SELF, &start) == 0);
    for (int i = 0; i < size; i += 4096) mem[i] = 1;
    CHECK(madvise((void *)mem, size, MADV_DONTNEED) == 0);
    for (int i = 0; i < size; i += 4096) CHECK(mem[i] == 0);
    CHECK(munmap((void *)mem, size) == 0);
    CHECK(usleep(20000) == 0 && getrusage(RUSAGE_SELF, &end) == 0);
    CHECK(end.ru_minflt - start.ru_minflt >= 2 * pages);
    CHECK(end.ru_maxrss >= size / 1024 && end.ru_maxrss >= start.ru_maxrss);
    CHECK(end.ru_nvcsw > start.ru_nvcsw);
    return 0;
}

// Mix resident and untouched pages in both a stack and a private mapping.
// Protection changes before first touch must survive a subsequent fork.
static int private_pages(void) {
    volatile unsigned char stack[128 * 1024];
    volatile unsigned char *p = mmap(NULL, 4 * 1024 * 1024, PROT_NONE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    CHECK(mprotect((void *)p, 4 * 1024 * 1024, PROT_READ | PROT_WRITE) == 0);
    stack[0] = 17;
    p[0] = 23;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (stack[0] != 17 || p[0] != 23 || p[3 * 1024 * 1024] != 0)
            _exit(1);
        stack[0] = 31;
        p[0] = 37;
        p[3 * 1024 * 1024] = 41;
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(stack[0] == 17 && p[0] == 23 && p[3 * 1024 * 1024] == 0);
    CHECK(munmap((void *)(p + 1), 1) == -1 && errno == EINVAL);
    CHECK(munmap((void *)p, 0) == -1 && errno == EINVAL);
    p[4096] = 53;
    p[8192] = 59;
    CHECK(munmap((void *)(p + 4096), 1) == 0);
    CHECK(mprotect((void *)(p + 4096), 4096, PROT_READ) == -1 && errno == ENOMEM);
    CHECK(p[0] == 23 && p[8192] == 59);
    CHECK(munmap((void *)p, 4 * 1024 * 1024) == 0);
    return 0;
}

int main(void) {
    CHECK(scheduling() == 0);
    CHECK(clock_resolutions() == 0);
    volatile unsigned char *p = mmap(NULL, 4097, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    // The last page is untouched until this access past the byte count.
    CHECK(p[8191] == 0);
    p[8191] = 42;
    CHECK(p[8191] == 42);
    struct rusage ru, children;
    struct tms before, after;
    // ping timestamps packets with CLOCK_MONOTONIC. Consecutive readings
    // should increase without having to wait for a 10 ms scheduler tick.
    struct timespec t, prev = {0};
    int fine = 0;
    for (int i = 0; i < 32; ++i) {
        CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
        CHECK(t.tv_sec > prev.tv_sec || (t.tv_sec == prev.tv_sec && t.tv_nsec >= prev.tv_nsec));
        if (t.tv_nsec % 10000000L != 0) fine = 1;
        prev = t;
    }
    CHECK(fine);
    struct timespec thread;
    CHECK(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &thread) == 0);
    CHECK(getrusage(RUSAGE_SELF, &ru) == 0);
    CHECK(getrusage(42, &ru) == -1 && errno == EINVAL);
    CHECK(times(&before) >= 0);
    long start = cpu_us();
    CHECK(start >= 0 && usleep(200000) == 0);
    CHECK(cpu_us() - start < 150000);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        if (faults()) _exit(1);
        volatile unsigned long acc = 1;
        long first = cpu_us();
        CHECK(first >= 0);
        do {
            for (int i = 0; i < 50000; i++) acc = 33 * acc + i;
        } while (cpu_us() - first < 30000);
        // A fast host may finish the first batch before an accounting
        // tick. Bound the retries so a broken system clock still fails.
        for (int batch = 0; batch < 256; ++batch) {
            for (int i = 0; i < 250; ++i) syscall(SYS_getpid);
            if (getrusage(RUSAGE_SELF, &ru) != 0) _exit(1);
            if (micros(ru.ru_stime) > 0) break;
        }
        _exit(0);
    }
    memset(&ru, 0xab, sizeof(ru));
    int status;
    CHECK(wait4(pid, &status, 0, &ru) == pid && status == 0);
    CHECK(micros(ru.ru_utime) > 0 && micros(ru.ru_stime) > 0);
    long sum = micros(ru.ru_utime) + micros(ru.ru_stime);
    CHECK(sum >= 29998 && sum < 3000000);
    CHECK(getrusage(RUSAGE_CHILDREN, &children) == 0);
    CHECK(micros(children.ru_utime) == micros(ru.ru_utime));
    CHECK(micros(children.ru_stime) == micros(ru.ru_stime));
    CHECK(ru.ru_minflt >= 32 && children.ru_minflt == ru.ru_minflt);
    CHECK(ru.ru_maxrss >= 64 && children.ru_maxrss == ru.ru_maxrss);
    CHECK(ru.ru_nvcsw > 0 && children.ru_nvcsw == ru.ru_nvcsw);
    CHECK(times(&after) >= 0 && after.tms_cutime + after.tms_cstime >= 2);
    CHECK(wait4(pid, &status, WNOHANG, &ru) == -1 && errno == ECHILD);
    CHECK(private_pages() == 0);
    printf("usage test PASSED (user %ld us, sys %ld us)\n",
           micros(children.ru_utime), micros(children.ru_stime));
    return 0;
}
