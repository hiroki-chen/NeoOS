// Anonymous shared pages must survive the first writer unmapping or exiting.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "shared mmap line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)

enum { PAGE = 4096, SIZE = 176128, RW = PROT_READ | PROT_WRITE,
       SHARED = MAP_SHARED | MAP_ANONYMOUS };

static int shared_in_maps(unsigned char *p) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return 0;
    char line[512], mode[5];
    unsigned long start, end;
    int found = 0;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%lx-%lx %4s", &start, &end, mode) == 3 &&
            start == (unsigned long)p && end == start + SIZE && !strcmp(mode, "rw-s"))
            found = 1;
    }
    fclose(maps);
    return found;
}

static int share_across_fork(void) {
    unsigned char *p = mmap(NULL, SIZE, RW, SHARED, -1, 0);
    CHECK(p != MAP_FAILED && shared_in_maps(p));
    CHECK(p[0] == 0 && p[SIZE - 1] == 0);
    p[0] = 11;
    p[SIZE - 1] = 12;
    CHECK(mprotect(p + PAGE, PAGE, PROT_READ) == 0);
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(ready[1]);
        char c;
        if (read(ready[0], &c, 1) != 1 || p[0] != 21 || p[SIZE - 1] != 12 ||
            p[PAGE] != 0 || p[2 * PAGE] != 22 || p[3 * PAGE] != 0) _exit(1);
        if (mprotect(p + PAGE, PAGE, RW) != 0) _exit(2);
        p[0] = 31;
        p[PAGE] = 32;
        p[3 * PAGE] = 33;
        if (munmap(p + 3 * PAGE, PAGE) != 0) _exit(3);
        p[SIZE - 1] = 34;
        _exit(0);
    }
    close(ready[0]);
    p[0] = 21;
    p[2 * PAGE] = 22;
    // No child PTE yet. Replacing this page must preserve the original
    // bytes in the child and give the parent a fresh zeroed mapping.
    CHECK(mmap(p + 2 * PAGE, PAGE, RW, SHARED | MAP_FIXED, -1, 0) == p + 2 * PAGE);
    CHECK(p[2 * PAGE] == 0);
    p[2 * PAGE] = 42;
    CHECK(write(ready[1], "x", 1) == 1);
    close(ready[1]);
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(p[0] == 31 && p[PAGE] == 32 && p[2 * PAGE] == 42);
    CHECK(p[3 * PAGE] == 33 && p[SIZE - 1] == 34);
    CHECK(msync(p, SIZE, MS_SYNC | MS_INVALIDATE) == 0 && p[3 * PAGE] == 33);
    // The first child made its copy of this VMA writable. The parent and
    // the next child must still have read-only access to the shared frame.
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        *(volatile unsigned char *)(p + PAGE) = 13;
        _exit(1);
    }
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV && p[PAGE] == 32);
    CHECK(munmap(p, SIZE) == 0);
    return 0;
}

// Both workers fault pages that the parent has never touched. The parent
// first reads them after both workers have exited.
static int shared_counters(void) {
    unsigned char *p = mmap(NULL, SIZE, RW, SHARED, -1, 0);
    CHECK(p != MAP_FAILED);
    pid_t workers[2];
    for (int i = 0; i < 2; ++i) {
        workers[i] = fork();
        CHECK(workers[i] >= 0);
        if (!workers[i]) {
            for (int j = 0; j < SIZE; j += PAGE)
                atomic_fetch_add((atomic_uint *)(p + j), 1u << i);
            _exit(0);
        }
    }
    for (int i = 0; i < 2; ++i) {
        int status;
        CHECK(waitpid(workers[i], &status, 0) == workers[i] && status == 0);
    }
    for (int j = 0; j < SIZE; j += PAGE)
        CHECK(atomic_load((atomic_uint *)(p + j)) == 3);
    CHECK(munmap(p, SIZE) == 0);
    return 0;
}

int main(void) {
    CHECK(mmap(NULL, 0, RW, SHARED, -1, 0) == MAP_FAILED && errno == EINVAL);
    CHECK(share_across_fork() == 0);
    CHECK(shared_counters() == 0);
    volatile unsigned char *w = mmap(NULL, PAGE, PROT_WRITE, SHARED, -1, 0);
    CHECK(w != MAP_FAILED);
    *w = 7;
    CHECK(mprotect((void *)w, PAGE, PROT_READ) == 0 && *w == 7);
    CHECK(munmap((void *)w, PAGE) == 0);
    for (int i = 0; i < 32; ++i) {
        unsigned char *p = mmap(NULL, SIZE - 1, PROT_NONE, SHARED, -1, 0);
        CHECK(p != MAP_FAILED && mprotect(p, SIZE, RW) == 0);
        for (int j = PAGE - 1; j < SIZE; j += PAGE) {
            CHECK(p[j] == 0);
            p[j] = 0xa5;
        }
        CHECK(munmap(p + PAGE, SIZE - 2 * PAGE) == 0);
        CHECK(p[PAGE - 1] == 0xa5 && p[SIZE - 1] == 0xa5);
        CHECK(munmap(p, SIZE) == 0);
    }
    puts("shared mmap test PASSED");
    return 0;
}
