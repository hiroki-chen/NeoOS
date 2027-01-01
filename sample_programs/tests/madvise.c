// jemalloc checks that discarded private pages read back as zero.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "madvise line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))
enum { P = 4096, RW = PROT_READ | PROT_WRITE };

// Use a full page from an existing binary so a clean APFS extent can be
// shared by both mappings and by the child before it requests write access.
static int file_pages(void) {
    int fd = open("/busybox", O_RDONLY);
    CHECK(fd >= 0);
    unsigned char *a = mmap(NULL, 3 * P, PROT_READ, MAP_PRIVATE, fd, 0);
    unsigned char *b = mmap(NULL, 3 * P, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(a != MAP_FAILED && b != MAP_FAILED && !close(fd));
    unsigned char orig = a[P];
    CHECK(b[P] == orig && !mprotect(a, P, PROT_NONE));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (mprotect(a, 2 * P, RW)) _exit(1);
        a[P] ^= 0xff;
        if (b[P] != orig || a[P] == orig) _exit(2);
        if (madvise(a, 2 * P, MADV_DONTNEED) || a[P] != orig) _exit(3);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    CHECK(a[P] == orig && b[P] == orig);
    CHECK(!mprotect(a, 3 * P, RW));
    a[P] ^= 0xff;
    CHECK(b[P] == orig && a[P] != orig && a[0] == b[0]);
    CHECK(!mprotect(a, 3 * P, PROT_READ));
    CHECK(!madvise(a, 3 * P, MADV_DONTNEED) && a[P] == orig);
    CHECK(!munmap(a, 3 * P) && !munmap(b, 3 * P));
    return 0;
}

// Leave entire page tables untouched. Values in later slots of a leaf
// table must survive fork even when the first slot is empty.
static int sparse_fork(void) {
    const size_t n = 32 * 1024 * 1024;
    const int anon = MAP_PRIVATE | MAP_ANONYMOUS;
    unsigned char *p = mmap(NULL, n, RW, anon, -1, 0);
    CHECK(p != MAP_FAILED);
    p[P] = 17;
    p[n / 2] = 29;
    p[n - P] = 41;
    CHECK(!mprotect(p + n - P, P, PROT_NONE));
    pid_t child = fork();
    CHECK(child >= 0);
    int status;
    if (!child) {
        pid_t grandchild = fork();
        if (grandchild < 0) _exit(1);
        if (!grandchild) {
            if (mprotect(p + n - P, P, RW) || p[n - P] != 41) _exit(2);
            p[n - P] = 63;
            if (madvise(p + P, P, MADV_DONTNEED) || p[P]) _exit(3);
            if (mmap(p + n / 2, P, RW, anon | MAP_FIXED, -1, 0) != p + n / 2 ||
                p[n / 2]) _exit(4);
            _exit(0);
        }
        if (waitpid(grandchild, &status, 0) != grandchild || status) _exit(5);
        if (mprotect(p + n - P, P, RW) || p[n - P] != 41 || p[P] != 17 ||
            p[n / 2] != 29) _exit(6);
        p[P] = 73;
        _exit(0);
    }
    p[n / 2] = 11;
    CHECK(waitpid(child, &status, 0) == child && !status);
    CHECK(!mprotect(p + n - P, P, RW));
    CHECK(p[P] == 17 && p[n / 2] == 11 && p[n - P] == 41);
    CHECK(!munmap(p, n));
    return 0;
}

int main(void) {
    CHECK(!sparse_fork());
    CHECK(file_pages() == 0);
    unsigned char *p = mmap(NULL, 5 * P, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    memset(p, 0x5a, 4 * P);
    CHECK(!madvise(p, 0, MADV_DONTNEED));
    ERROR(madvise(p + 1, P, MADV_DONTNEED), EINVAL);
    ERROR(madvise(p, P, -1), EINVAL);
    CHECK(!mprotect(p + P, P, PROT_READ));
    CHECK(!madvise(p + P, P + 1, MADV_DONTNEED));
    CHECK(p[P - 1] == 0x5a && p[3 * P] == 0x5a);
    for (int i = P; i < 3 * P; i++) CHECK(!p[i]);
    CHECK(!mprotect(p + P, P, RW));
    p[P] = 37;
    unsigned char *shared = mmap(NULL, P, RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED);
    shared[0] = 21;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (madvise(p, 5 * P, MADV_DONTNEED) || p[P] || p[4 * P]) _exit(1);
        if (shared[0] != 21 || madvise(shared, P, MADV_DONTNEED) || shared[0] != 21) _exit(2);
        shared[0] = 22;
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status && p[P] == 37 && shared[0] == 22);
    CHECK(!munmap(shared, P) && !munmap(p + 2 * P, P));
    ERROR(madvise(p, 5 * P, MADV_DONTNEED), ENOMEM);
    CHECK(!p[0] && !p[3 * P] && !munmap(p, 5 * P));

    char path[] = "madvise-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && !unlink(path) && write(fd, "A", 1) == 1);
    p = mmap(NULL, P, RW, MAP_PRIVATE, fd, 0);
    shared = mmap(NULL, P, RW, MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED && shared != MAP_FAILED);
    p[0] = 'B';
    CHECK(!madvise(p, P, MADV_DONTNEED) && p[0] == 'A');
    shared[0] = 'C';
    CHECK(!madvise(shared, P, MADV_DONTNEED) && shared[0] == 'C');
    CHECK(!msync(shared, P, MS_SYNC) && !madvise(p, P, MADV_DONTNEED) && p[0] == 'C');
    CHECK(!munmap(p, P) && !munmap(shared, P) && !close(fd));
    puts("madvise test PASSED");
    return 0;
}
