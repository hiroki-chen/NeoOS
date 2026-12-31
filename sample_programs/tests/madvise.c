// jemalloc checks that discarded private pages read back as zero.
#define _GNU_SOURCE
#include <errno.h>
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

int main(void) {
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
