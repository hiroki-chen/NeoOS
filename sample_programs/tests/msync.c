// Exercise x86-64 file mapping writeback from a writable directory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "msync line %d: %s, errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))

enum { P = 4096, SIZE = 3 * P + 7, RW = PROT_READ | PROT_WRITE };

static int byte_at(int fd, off_t off) {
    unsigned char b;
    return pread(fd, &b, 1, off) == 1 ? b : -1;
}

int main(void) {
    char path[] = "msync-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && ftruncate(fd, SIZE) == 0);
    int ro = open(path, O_RDONLY);
    CHECK(ro >= 0);
    unsigned char *p = mmap(NULL, 3 * P, RW, MAP_SHARED, fd, P);
    CHECK(p != MAP_FAILED);
    CHECK(msync(p, 0, MS_SYNC) == 0);
    ERROR(msync(p + 1, P, MS_SYNC), EINVAL);
    ERROR(msync(p, P, 8), EINVAL);
    ERROR(msync(p, P, MS_SYNC | MS_ASYNC), EINVAL);
    ERROR(msync(p, (size_t)-1, MS_SYNC), ENOMEM);
    CHECK(mmap(NULL, P, PROT_READ, MAP_SHARED, fd, 1) == MAP_FAILED && errno == EINVAL);

    p[2] = 'a';
    p[P] = 'b';
    p[2 * P + 6] = 'c';
    p[2 * P + 7] = 'd';
    CHECK(msync(p, 1, MS_SYNC) == 0);
    CHECK(byte_at(fd, P + 2) == 'a' && byte_at(fd, 2 * P) == 0);
    // A second store must re-dirty the same translation.
    p[2] = 'e';
    CHECK(msync(p, P, MS_ASYNC) == 0 && msync(p, P, MS_SYNC) == 0);
    CHECK(byte_at(fd, P + 2) == 'e');
    CHECK(mprotect(p + P, P, PROT_READ) == 0);
    CHECK(msync(p, 2 * P + 1, MS_SYNC) == 0);
    CHECK(byte_at(fd, 2 * P) == 'b' && byte_at(fd, 3 * P + 6) == 'c');
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == SIZE);
    CHECK(pwrite(fd, "f", 1, P + 2) == 1);
    CHECK(msync(p, P, MS_SYNC | MS_INVALIDATE) == 0);
    CHECK(p[2] == 'f');

    unsigned char *q = mmap(NULL, P, RW, MAP_PRIVATE, ro, P);
    CHECK(q != MAP_FAILED);
    q[2] = 'g';
    CHECK(msync(q, P, MS_SYNC | MS_INVALIDATE) == 0);
    CHECK(byte_at(fd, P + 2) == 'f' && q[2] == 'g');
    CHECK(munmap(q, P) == 0);
    q = mmap(NULL, P, PROT_READ, MAP_SHARED, ro, P);
    CHECK(q != MAP_FAILED && q[2] == 'f');
    ERROR(mprotect(q, P, RW), EACCES);
    CHECK(pwrite(fd, "h", 1, P + 2) == 1);
    CHECK(msync(q, P, MS_INVALIDATE) == 0 && q[2] == 'h');
    CHECK(p[2] == 'h');
    p[2] = 'j';
    CHECK(msync(p, P, MS_SYNC | MS_INVALIDATE) == 0 && q[2] == 'j');
    // An invalidate on a clean alias must leave unsynced bytes intact.
    p[2] = 'k';
    CHECK(msync(q, P, MS_INVALIDATE) == 0 && p[2] == 'k');
    CHECK(msync(p, P, MS_SYNC) == 0 && byte_at(fd, P + 2) == 'k');
    CHECK(munmap(q, P) == 0);

    // A linker can close its output fd before committing a shared
    // mapping. Unmapping across a hole must still publish both ends.
    q = mmap(NULL, 3 * P, RW, MAP_SHARED, fd, 0);
    CHECK(q != MAP_FAILED && !munmap(q + P, P));
    q[0] = 'm';
    q[2 * P] = 'n';
    unsigned char *r = mmap(NULL, P, RW, MAP_SHARED, fd, 3 * P);
    CHECK(r != MAP_FAILED);
    r[6] = 'r';
    CHECK(!close(fd));
    CHECK(mmap(r, P, RW, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == r);
    CHECK(!r[6] && byte_at(ro, SIZE - 1) == 'r' && !munmap(r, P));
    CHECK(!munmap(q, 3 * P) && byte_at(ro, 0) == 'm' && byte_at(ro, 2 * P) == 'n');
    CHECK(munmap(p + P, P) == 0);
    ERROR(msync(p, 3 * P, MS_SYNC), ENOMEM);
    p[2 * P + 6] = 'i';
    CHECK(msync(p + 2 * P, P, MS_SYNC) == 0);
    CHECK(byte_at(ro, SIZE - 1) == 'i');
    CHECK(munmap(p, P) == 0 && munmap(p + 2 * P, P) == 0);
    ERROR(truncate(path, -1), EINVAL);
    ERROR(truncate(".", 0), EISDIR);
    CHECK(truncate(path, 2 * P) == 0 && fstat(ro, &st) == 0 && st.st_size == 2 * P);
    CHECK(truncate(path, SIZE) == 0 && byte_at(ro, SIZE - 1) == 0);
    CHECK(syncfs(ro) == 0);
    CHECK(close(ro) == 0 && unlink(path) == 0);
    ERROR(syncfs(ro), EBADF);
    ERROR(truncate(path, 0), ENOENT);
    q = mmap(NULL, P, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(q != MAP_FAILED && msync(q, P, 0) == 0 && munmap(q, P) == 0);
    puts("msync test PASSED");
    return 0;
}
