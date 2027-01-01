// Concurrent first faults, futex handoffs, stale TLB entries and stopping a busy peer.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "smp line %d (%s), errno %d\n", \
    __LINE__, #x, errno); _exit(1); } } while (0)

enum { PAGE = 4096, PAGES = 1024, N = 4, RW = PROT_READ | PROT_WRITE,
       ANON = MAP_ANONYMOUS | MAP_PRIVATE };
static volatile unsigned char *base;
static unsigned char expected[16 * PAGE];
static const unsigned char *file;
static atomic_int ready, go;
static unsigned cpus[N];
static int require_smp;
static int inherited;

static void wait_for(atomic_int *word, int value) {
    for (int i = 0; atomic_load(word) != value; i++) {
        // Remain in userspace on SMP. Allow a peer on the same CPU to run.
        if (i == 65536) {
            sched_yield();
            i = 0;
        }
        __asm__ volatile("pause");
    }
}

static void *touch(void *arg) {
    uintptr_t id = (uintptr_t)arg;
    unsigned node = 1;
    CHECK(syscall(SYS_getcpu, &cpus[id], &node, NULL) == 0 && node == 0);
    atomic_fetch_add(&ready, 1);
    wait_for(&go, 1);
    // Readers racing a file fault must see all the initialized bytes.
    CHECK(!memcmp(file, expected, sizeof expected));
    // Race to install the same PTE, then write distinct bytes. Publishing
    // an uninitialized page or replacing the winning PTE loses a write.
    for (int i = 0; i < PAGES; i++) {
        size_t off = i * PAGE + id;
        CHECK(base[off] == (inherited ? 0xa5 : 0));
        base[off] = id + 1;
    }
    return NULL;
}

static void faults(int flags) {
    pthread_t t[N];
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    // Cover both a read-only cached mapping and a private, writable copy.
    int fd = open("/busybox", O_RDONLY);
    CHECK(fd >= 0);
    size_t got = 0;
    while (got < sizeof expected) {
        ssize_t n = read(fd, expected + got, sizeof expected - got);
        CHECK(n > 0);
        got += n;
    }
    file = mmap(NULL, sizeof expected, flags == ANON ? PROT_READ : RW, MAP_PRIVATE, fd, 0);
    CHECK(file != MAP_FAILED && !close(fd));
    base = mmap(NULL, PAGES * PAGE, RW, flags, -1, 0);
    CHECK(base != MAP_FAILED);
    if (inherited) {
        for (int i = 0; i < PAGES; i++)
            memset((void *)(base + i * PAGE), 0xa5, N);
        pid_t child = fork();
        CHECK(child >= 0);
        if (child) {
            int status;
            CHECK(waitpid(child, &status, 0) == child && !status);
            for (int i = 0; i < PAGES; i++)
                for (int j = 0; j < N; j++) CHECK(base[i * PAGE + j] == 0xa5);
            CHECK(!munmap((void *)base, PAGES * PAGE));
            CHECK(!munmap((void *)file, sizeof expected));
            return;
        }
    }
    for (uintptr_t j = 0; j < N; j++)
        CHECK(!pthread_create(&t[j], NULL, touch, (void *)j));
    wait_for(&ready, N);
    atomic_store(&go, 1);
    for (int j = 0; j < N; j++) CHECK(!pthread_join(t[j], NULL));
    for (int i = 0; i < PAGES; i++)
        for (int j = 0; j < N; j++) CHECK(base[i * PAGE + j] == j + 1);
    if (require_smp)
        CHECK(cpus[0] != cpus[1] || cpus[0] != cpus[2] || cpus[0] != cpus[3]);
    if (inherited) _exit(0);
    printf("first faults, CPUs %u %u %u %u\n", cpus[0], cpus[1], cpus[2], cpus[3]);
    CHECK(!munmap((void *)base, PAGES * PAGE));
    CHECK(!munmap((void *)file, sizeof expected));
}

enum { WAIT = 0, WAKE = 1, WAIT_PRIVATE = 128, WAKE_PRIVATE = 129 };
static atomic_int token[N];
static pid_t group;

static void *relay(void *arg) {
    uintptr_t id = (uintptr_t)arg;
    atomic_int *mine = &token[id], *next = &token[(id + 1) % N];
    long tid = syscall(SYS_gettid);
    CHECK(tid > 0 && tid != group);
    for (int i = 0; i < 128; ++i) {
        // The wake can race both the comparison and the queue insertion.
        while (!atomic_exchange(mine, 0)) {
            long rc = syscall(SYS_futex, mine, WAIT_PRIVATE, 0, NULL);
            CHECK(rc == 0 || (rc == -1 && errno == EAGAIN));
        }
        CHECK(syscall(SYS_gettid) == tid && syscall(SYS_getpid) == group);
        CHECK(syscall(SYS_futex, mine, WAIT_PRIVATE, 1, NULL) == -1 && errno == EAGAIN);
        CHECK(!atomic_exchange(next, 1));
        long n = syscall(SYS_futex, next, WAKE_PRIVATE, 1);
        CHECK(n == 0 || n == 1);
    }
    return NULL;
}

static void handoffs(void) {
    pthread_t workers[N];
    group = getpid();
    atomic_store(&token[0], 1);
    for (uintptr_t i = 0; i < N; ++i)
        CHECK(!pthread_create(&workers[i], NULL, relay, (void *)i));
    for (int i = 0; i < N; ++i) {
        CHECK(!pthread_join(workers[i], NULL));
    }
    for (int i = 0; i < N; ++i) {
        CHECK(atomic_load(&token[i]) == (i == 0));
        CHECK(syscall(SYS_futex, &token[i], WAKE_PRIVATE, 1) == 0);
    }
}

// Keep both words unchanged. Every successful WAIT must correspond to
// one wake. Alternating words prevents a fast worker from consuming a
// sibling's wake while moving to the next round.
enum { WAITERS = 8, ROUNDS = 64 };
static atomic_int wave[2];

static void *wait_in_waves(void *unused) {
    (void)unused;
    for (int i = 0; i < ROUNDS; i++) {
        int op = i & 1 ? WAIT_PRIVATE : WAIT;
        CHECK(!syscall(SYS_futex, &wave[i & 1], op, 0, NULL));
    }
    return NULL;
}

static void contended_waits(void) {
    pthread_t workers[WAITERS];
    for (int i = 0; i < WAITERS; i++)
        CHECK(!pthread_create(&workers[i], NULL, wait_in_waves, NULL));
    for (int i = 0; i < ROUNDS; i++) {
        int remaining = WAITERS, count = i & 2 ? WAITERS : 1;
        int op = i & 1 ? WAKE_PRIVATE : WAKE;
        while (remaining) {
            long n = syscall(SYS_futex, &wave[i & 1], op, count);
            CHECK(n >= 0 && n <= count && n <= remaining);
            if (!n) sched_yield();
            remaining -= n;
        }
        CHECK(!syscall(SYS_futex, &wave[i & 1], op, WAITERS));
    }
    for (int i = 0; i < WAITERS; i++)
        CHECK(!pthread_join(workers[i], NULL));
}

// More distinct addresses than futex buckets. A hash collision must
// never let a wake consume a registration for a different address.
enum { WORDS = 24, WAIT_BITS = 137, WAKE_BITS = 138 };
static int words[2 * WORDS];

static void *park(void *addr) {
    atomic_fetch_add(&ready, 1);
    CHECK(!syscall(SYS_futex, addr, WAIT_BITS, 0, NULL, NULL, 1));
    return addr;
}

static void independent_queues(void) {
    pthread_t workers[WORDS];
    atomic_store(&ready, 0);
    for (int i = 0; i < WORDS; i++)
        CHECK(!pthread_create(&workers[i], NULL, park, &words[i]));
    wait_for(&ready, WORDS);
    for (int i = WORDS - 1; i >= 0; i--) {
        CHECK(syscall(SYS_futex, &words[WORDS + i], WAKE_PRIVATE, WORDS) == 0);
        CHECK(syscall(SYS_futex, &words[i], WAKE_BITS, WORDS, NULL, NULL, 2) == 0);
        long n;
        do {
            n = syscall(SYS_futex, &words[i], WAKE_PRIVATE, i % 2 ? 1 : WORDS);
            if (!n) sched_yield();
        } while (!n);
        CHECK(n == 1);
        void *result;
        CHECK(!pthread_join(workers[i], &result) && result == &words[i]);
        CHECK(syscall(SYS_futex, &words[i], WAKE_PRIVATE, 1) == 0);
    }
}

static atomic_int waker_tid, gate;
static volatile sig_atomic_t caught;

static void on_signal(int sig) {
    if (sig == SIGUSR1) caught = 1;
}

static void *waker(void *unused) {
    (void)unused;
    long tid = syscall(SYS_gettid);
    CHECK(syscall(SYS_futex, &gate, WAKE_PRIVATE, 1) == 0);
    atomic_store(&waker_tid, tid);
    // Keep switching between masked and ordinary wakes while a directed
    // signal races with new waiters. The high bit must be preserved.
    for (int i = 0; i < 64 || !caught;) {
        int op = i & 1 ? WAKE_BITS : WAKE_PRIVATE;
        long n = syscall(SYS_futex, &gate, op, 1, NULL, NULL, 1u << 31);
        CHECK(n == 0 || n == 1);
        i += n;
        CHECK(syscall(SYS_gettid) == tid);
    }
    return NULL;
}

static void wake_race(void) {
    pthread_t worker;
    CHECK(signal(SIGUSR1, on_signal) != SIG_ERR);
    CHECK(!pthread_create(&worker, NULL, waker, NULL));
    while (!atomic_load(&waker_tid)) sched_yield();
    for (int i = 0; i < 64; ++i) {
        if (i == 32) CHECK(!syscall(SYS_tgkill, group, atomic_load(&waker_tid), SIGUSR1));
        int op = i & 2 ? WAIT_BITS : WAIT_PRIVATE;
        CHECK(!syscall(SYS_futex, &gate, op, 0, NULL, NULL, 1u << 31));
    }
    CHECK(!pthread_join(worker, NULL) && caught);
}

static atomic_int interrupted;

static void *send_signal(void *unused) {
    (void)unused;
    // The first signal can arrive before the main thread starts WAIT.
    while (!atomic_load(&interrupted)) {
        CHECK(!syscall(SYS_tgkill, group, group, SIGUSR1));
        usleep(1000);
    }
    return NULL;
}

static void interrupt_wait(void) {
    pthread_t worker;
    caught = 0;
    CHECK(signal(SIGUSR1, on_signal) != SIG_ERR);
    CHECK(!pthread_create(&worker, NULL, send_signal, NULL));
    CHECK(syscall(SYS_futex, &gate, WAIT_PRIVATE, 0, NULL) == -1 && errno == EINTR);
    atomic_store(&interrupted, 1);
    CHECK(!pthread_join(worker, NULL) && caught);
    CHECK(!syscall(SYS_futex, &gate, WAKE_PRIVATE, 1));
}

static void *read_clock(void *arg) {
    struct timespec *ts = arg;
    for (int i = 0; i < 128; ++i) {
        CHECK(!syscall(SYS_clock_gettime, CLOCK_MONOTONIC, ts));
        CHECK(ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000L);
    }
    atomic_store(&ready, 1);
    wait_for(&go, 1);
    CHECK(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, ts) == -1 && errno == EFAULT);
    return NULL;
}

static void clock_protection(void) {
    pthread_t t;
    char *p = mmap(NULL, 2 * PAGE, RW, ANON, -1, 0);
    CHECK(p != MAP_FAILED);
    // A split timespec needs both pages checked by the full syscall.
    char *split = p + PAGE - sizeof(long);
    CHECK(!syscall(SYS_clock_gettime, CLOCK_MONOTONIC, split));
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    CHECK(!pthread_create(&t, NULL, read_clock, p + PAGE));
    wait_for(&ready, 1);
    CHECK(!mprotect(p + PAGE, PAGE, PROT_READ));
    atomic_store(&go, 1);
    CHECK(!pthread_join(t, NULL));
    CHECK(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, split) == -1 && errno == EFAULT);
    CHECK(!munmap(p, 2 * PAGE));
}

static void *reader(void *arg) {
    int rounds = *(int *)arg;
    for (int i = 1; i <= rounds; i++) {
        wait_for(&go, 2 * i - 1);
        CHECK(base[0] == 55);
        // Validate a resident word, then reuse its address after the
        // mapping has been removed or discarded on a different CPU.
        CHECK(syscall(SYS_futex, base, WAIT_PRIVATE, 0, NULL) == -1 && errno == EAGAIN);
        CHECK(syscall(SYS_futex, base, WAIT_BITS, 0, NULL, NULL, 1) == -1 && errno == EAGAIN);
        atomic_store(&ready, 2 * i - 1);
        wait_for(&go, 2 * i);
        CHECK(syscall(SYS_futex, base, WAIT_BITS, 55, NULL, NULL, 1) == -1 && errno == EAGAIN);
        CHECK(syscall(SYS_futex, base, WAIT_PRIVATE, 55, NULL) == -1 && errno == EAGAIN);
        CHECK(base[0] == 0);
        atomic_store(&ready, 2 * i);
    }
    return NULL;
}

static void remap(int rounds) {
    pthread_t t;
    atomic_store(&go, 0);
    atomic_store(&ready, 0);
    void *p = mmap(NULL, PAGE, RW, ANON, -1, 0);
    CHECK(p != MAP_FAILED);
    base = p;
    CHECK(!pthread_create(&t, NULL, reader, &rounds));
    for (int i = 1; i <= rounds; i++) {
        base[0] = 55;
        atomic_store(&go, 2 * i - 1);
        wait_for(&ready, 2 * i - 1);
        if (i % 3 == 0) {
            CHECK(!madvise(p, PAGE, MADV_DONTNEED));
        } else {
            if (i % 3 == 1) CHECK(!munmap(p, PAGE));
            CHECK(mmap(p, PAGE, RW, ANON | MAP_FIXED, -1, 0) == p);
        }
        atomic_store(&go, 2 * i);
        wait_for(&ready, 2 * i);
    }
    CHECK(!pthread_join(t, NULL));
    CHECK(!munmap(p, PAGE));
}

// The old endpoints stay alive via other descriptors. A successful
// weak upgrade alone cannot tell whether dup2 replaced the cached fd.
static void *pipe_peer(void *arg) {
    int *fd = arg;
    char byte = 'a';
    for (int i = 0; i < 32; ++i) {
        CHECK(write(fd[1], &byte, 1) == 1);
        CHECK(read(fd[0], &byte, 1) == 1 && byte == 'a');
    }
    atomic_store(&ready, 1);
    wait_for(&go, 1);
    byte = 'b';
    CHECK(write(fd[1], &byte, 1) == 1);
    CHECK(read(fd[0], &byte, 1) == 1 && byte == 'x');
    atomic_store(&ready, 2);
    wait_for(&go, 2);
    CHECK(read(fd[0], &byte, 1) == -1 && errno == EBADF);
    CHECK(write(fd[1], &byte, 1) == -1 && errno == EBADF);
    return NULL;
}

static void pipe_replacement(void) {
    int old[2], next[2], fd[2];
    CHECK(!pipe2(old, O_NONBLOCK) && !pipe2(next, O_NONBLOCK));
    CHECK(write(next[1], "x", 1) == 1);
    for (int i = 0; i < 2; ++i) CHECK((fd[i] = dup(old[i])) >= 0);
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    pthread_t worker;
    CHECK(!pthread_create(&worker, NULL, pipe_peer, fd));
    wait_for(&ready, 1);
    for (int i = 0; i < 2; ++i) CHECK(dup2(next[i], fd[i]) == fd[i]);
    atomic_store(&go, 1);
    wait_for(&ready, 2);
    CHECK(!close(fd[0]) && !close(fd[1]));
    atomic_store(&go, 2);
    CHECK(!pthread_join(worker, NULL));
    char byte;
    CHECK(read(old[0], &byte, 1) == -1 && errno == EAGAIN);
    CHECK(read(next[0], &byte, 1) == 1 && byte == 'b');
    for (int i = 0; i < 2; ++i) CHECK(!close(old[i]) && !close(next[i]));
}

// Keep all results live until every worker has finished. Anonymous
// inserts race slow file validation for the very same address hint.
enum { MAPS = 32 };
static unsigned char *placements[N][MAPS];
static int mapped_fd;

static void *place_mappings(void *arg) {
    uintptr_t id = (uintptr_t)arg;
    atomic_fetch_add(&ready, 1);
    wait_for(&go, 1);
    for (int i = 0; i < MAPS; ++i) {
        int from_file = id == 0;
        unsigned char *p = mmap((void *)(uintptr_t)0x80000000, PAGE, RW,
                                from_file ? MAP_PRIVATE : ANON,
                                from_file ? mapped_fd : -1, 0);
        CHECK(p != MAP_FAILED);
        placements[id][i] = p;
    }
    return NULL;
}

static void concurrent_mappings(void) {
    pthread_t workers[N];
    mapped_fd = open("/busybox", O_RDONLY);
    CHECK(mapped_fd >= 0);
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    for (uintptr_t i = 0; i < N; ++i)
        CHECK(!pthread_create(&workers[i], NULL, place_mappings, (void *)i));
    wait_for(&ready, N);
    atomic_store(&go, 1);
    for (int i = 0; i < N; ++i) CHECK(!pthread_join(workers[i], NULL));
    CHECK(!close(mapped_fd));
    for (int i = 0; i < N * MAPS; ++i) {
        unsigned char *p = placements[i / MAPS][i % MAPS];
        for (int j = 0; j < i; ++j)
            CHECK(p != placements[j / MAPS][j % MAPS]);
        if (i < MAPS) CHECK(!memcmp(p, expected, 16));
        else CHECK(!*p);
        *p = i + 1;
    }
    for (int i = 0; i < N * MAPS; ++i) {
        unsigned char *p = placements[i / MAPS][i % MAPS];
        CHECK(*p == i + 1 && !munmap(p, PAGE));
    }
}

// Race reuse of a just-released range against another CPU claiming it.
// Either allocation can win. Both must remain visible and disjoint.
enum { CLAIMS = 256 };
static unsigned char *candidate, *claimed;

static void *claim_address(void *unused) {
    (void)unused;
    for (int i = 1; i <= CLAIMS; ++i) {
        wait_for(&go, i);
        claimed = mmap(candidate, PAGE, RW, ANON | MAP_FIXED_NOREPLACE, -1, 0);
        CHECK(claimed == candidate || (claimed == MAP_FAILED && errno == EEXIST));
        if (claimed != MAP_FAILED) *claimed = 0xa5;
        atomic_store(&ready, i);
    }
    return NULL;
}

static void reuse_race(void) {
    pthread_t worker;
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    CHECK(!pthread_create(&worker, NULL, claim_address, NULL));
    for (int i = 1; i <= CLAIMS; ++i) {
        for (int j = 0; j < 3; ++j) {
            candidate = mmap(NULL, PAGE, RW, ANON, -1, 0);
            CHECK(candidate != MAP_FAILED && !munmap(candidate, PAGE));
        }
        atomic_store(&go, i);
        unsigned char *p = mmap(NULL, PAGE, RW, ANON, -1, 0);
        CHECK(p != MAP_FAILED);
        wait_for(&ready, i);
        CHECK((claimed == MAP_FAILED) == (p == candidate));
        CHECK(!*p);
        *p = 0x5a;
        if (claimed != MAP_FAILED) {
            CHECK(*claimed == 0xa5 && !munmap(claimed, PAGE));
        }
        CHECK(*p == 0x5a && !munmap(p, PAGE));
    }
    CHECK(!pthread_join(worker, NULL));
}

static void *fault_neighbor(void *unused) {
    (void)unused;
    atomic_store(&ready, 1);
    wait_for(&go, 1);
    for (int i = 0; i < PAGES; ++i) {
        CHECK(!base[i * PAGE]);
        base[i * PAGE] = 73;
    }
    return NULL;
}

// Repeatedly split and merge the end of a mapping while another CPU
// faults in its first part. The two ranges never share an address.
static void untouched_tail(void) {
    size_t len = PAGES * PAGE;
    unsigned char *p = mmap(NULL, 2 * len, RW, ANON, -1, 0);
    CHECK(p != MAP_FAILED);
    base = p;
    atomic_store(&go, 0);
    atomic_store(&ready, 0);
    pthread_t worker;
    CHECK(!pthread_create(&worker, NULL, fault_neighbor, NULL));
    wait_for(&ready, 1);
    atomic_store(&go, 1);
    for (int i = 0; i < 128; ++i) {
        CHECK(!munmap(p + len, len));
        CHECK(mmap(p + len, len, RW, ANON, -1, 0) == p + len);
    }
    CHECK(!pthread_join(worker, NULL));
    for (int i = 0; i < PAGES; ++i) CHECK(p[i * PAGE] == 73);
    CHECK(!munmap(p, 2 * len));
    CHECK(mmap(p, 2 * len, RW, ANON, -1, 0) == p);
    for (int i = 0; i < PAGES; ++i) CHECK(!p[i * PAGE]);
    CHECK(!munmap(p, 2 * len));
}

static void *writer(void *unused) {
    (void)unused;
    base[0] = 1;
    atomic_store(&ready, 1);
    wait_for(&go, 1);
    base[0] = 2;
    _exit(2);
}

static void protect(void) {
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        pthread_t t;
        base = mmap(NULL, PAGE, RW, ANON, -1, 0);
        CHECK(base != MAP_FAILED);
        CHECK(!pthread_create(&t, NULL, writer, NULL));
        wait_for(&ready, 1);
        CHECK(!mprotect((void *)base, PAGE, PROT_READ));
        atomic_store(&go, 1);
        // A fatal write fault in a sibling must also stop this busy CPU.
        for (;;) __asm__ volatile("pause");
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
}

struct child { pid_t pid; int result, error, status, release; atomic_int asleep; };

static void *reap(void *arg) {
    struct child *c = arg;
    atomic_store(&c->asleep, 1);
    c->result = waitpid(c->pid, &c->status, 0);
    c->error = errno;
    return NULL;
}

static void start(struct child *c, pthread_t *thread, int code) {
    int pipes[2];
    char byte;
    CHECK(!pipe2(pipes, O_CLOEXEC));
    *c = (struct child){ .pid = fork(), .release = pipes[1] };
    CHECK(c->pid >= 0);
    if (!c->pid) {
        close(pipes[1]);
        _exit(read(pipes[0], &byte, 1) == 1 ? code : 99);
    }
    CHECK(!close(pipes[0]) && !pthread_create(thread, NULL, reap, c));
}

static void finish(struct child *c, pthread_t thread, int code) {
    CHECK(write(c->release, "x", 1) == 1 && !pthread_join(thread, NULL) && !close(c->release));
    CHECK(c->result == c->pid && WIFEXITED(c->status) && WEXITSTATUS(c->status) == code);
}

// The exit of one child must not consume the wakeup of a thread that waits
// for another one. The first thread waits across all of the other exits.
static void waiting_parents(void) {
    for (int round = 0; round < 40; ++round) {
        struct child c[N + 1];
        pthread_t t[N + 1], second;
        for (int i = 0; i <= N; ++i) start(&c[i], &t[i], i + 1);
        struct child same = { .pid = c[0].pid };
        CHECK(!pthread_create(&second, NULL, reap, &same));
        for (int i = 0; i <= N; ++i) wait_for(&c[i].asleep, 1);
        wait_for(&same.asleep, 1);
        usleep(round % 4 * 500);
        for (int i = N; i; --i) finish(&c[i], t[i], i + 1);
        // Only one of two threads can reap the same child.
        CHECK(write(c[0].release, "x", 1) == 1 && !close(c[0].release));
        CHECK(!pthread_join(t[0], NULL) && !pthread_join(second, NULL));
        struct child *won = c[0].result == c[0].pid ? &c[0] : &same;
        struct child *lost = won == &same ? &c[0] : &same;
        CHECK(won->result == c[0].pid && WEXITSTATUS(won->status) == 1);
        CHECK(lost->result == -1 && lost->error == ECHILD);
    }
}

int main(int argc, char **argv) {
    alarm(40);
    require_smp = argc == 2 && !strcmp(argv[1], "--require-smp");
    CHECK(!syscall(SYS_getcpu, NULL, NULL, NULL));
    CHECK(syscall(SYS_getcpu, (void *)1, NULL, NULL) == -1 && errno == EFAULT);
    faults(ANON);
    faults(MAP_SHARED | MAP_ANONYMOUS);
    inherited = 1;
    faults(ANON);
    inherited = 0;
    handoffs();
    contended_waits();
    independent_queues();
    wake_race();
    interrupt_wait();
    clock_protection();
    remap(24);
    pipe_replacement();
    concurrent_mappings();
    reuse_race();
    untouched_tail();
    protect();
    waiting_parents();
    puts("smp test PASSED");
    return 0;
}
