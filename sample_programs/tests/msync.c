// Exercise x86-64 file mapping writeback from a writable directory.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "msync line %d: %s, errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))

enum { P = 4096, SIZE = 3 * P + 7, RW = PROT_READ | PROT_WRITE };

static int byte_at(int fd, off_t off) {
    unsigned char b;
    return pread(fd, &b, 1, off) == 1 ? b : -1;
}

// Databases such as bbolt write with pwrite and read through a mapping.
static int coherence(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600), other = open(path, O_RDWR), status;
    char a[P], b[2 * P], buf[P];
    memset(a, 'a', P);
    memset(b, 'b', 2 * P);
    CHECK(fd >= 0 && other >= 0);
    for (int i = 0; i < 4; ++i)
        CHECK(pwrite(fd, a, P, i * P) == P);
    volatile char *m = mmap(NULL, 64 * P, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED && m[0] == 'a' && m[P] == 'a' && m[2 * P] == 'a' && !m[8 * P]);
    CHECK(pwrite(fd, b, P, 0) == P && m[0] == 'b' && m[P - 1] == 'b');
    CHECK(pwrite(other, b, 3, P + 5) == 3);
    CHECK(m[P + 4] == 'a' && m[P + 5] == 'b' && m[P + 7] == 'b' && m[P + 8] == 'a');
    CHECK(pwrite(fd, b, 2 * P, 2 * P - 1) == 2 * P && m[2 * P - 2] == 'a' && m[2 * P - 1] == 'b');
    CHECK(m[3 * P] == 'b' && m[4 * P - 2] == 'b' && m[4 * P - 1] == 'a');
    // Grow the file over pages that were mapped beyond its end.
    CHECK(!ftruncate(fd, 16 * P) && !m[8 * P]);
    CHECK(pwrite(fd, a, P, 8 * P) == P && m[8 * P] == 'a');
    // The source of a write can be a page of the same file.
    volatile char *cold = mmap(NULL, 16 * P, PROT_READ, MAP_SHARED, other, 0);
    CHECK(cold != MAP_FAILED);
    CHECK(pwrite(fd, (char *)cold + 8 * P, P, 9 * P) == P && m[9 * P] == 'a' && cold[9 * P] == 'a');

    // Stores are visible to reads, other mappings and other processes.
    char *w = mmap(NULL, 16 * P, RW, MAP_SHARED, fd, 0);
    CHECK(w != MAP_FAILED);
    w[3 * P] = 'w';
    CHECK(m[3 * P] == 'w' && byte_at(other, 3 * P) == 'w');
    CHECK(pwrite(other, "q", 1, 3 * P + 1) == 1 && w[3 * P] == 'w' && w[3 * P + 1] == 'q');
    CHECK(pread(fd, buf, 4, 3 * P - 1) == 4 && !memcmp(buf, "bwqb", 4));
    char *private = mmap(NULL, 16 * P, PROT_READ, MAP_PRIVATE, other, 0);
    CHECK(private != MAP_FAILED && private[3 * P] == 'w');
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        // Exit without msync or munmap.
        w[4 * P] = 'c';
        _exit(w[3 * P] != 'w' || pwrite(other, "k", 1, 5 * P) != 1);
    }
    CHECK(waitpid(child, &status, 0) == child && !status);
    CHECK(m[4 * P] == 'c' && byte_at(fd, 4 * P) == 'c' && m[5 * P] == 'k');

    // Truncation clears mapped data, including a partial last page.
    w[16 * P - 1] = 'z';
    CHECK(!ftruncate(fd, 3 * P + 1) && !ftruncate(other, 16 * P));
    CHECK(m[3 * P] == 'w' && !m[3 * P + 1] && !m[8 * P] && !w[16 * P - 1]);
    CHECK(byte_at(fd, 3 * P + 1) == 0 && byte_at(fd, 16 * P - 1) == 0);
    w[7 * P] = 'e';
    CHECK(!munmap(w, 16 * P) && !munmap((char *)m, 64 * P) && !munmap((char *)cold, 16 * P));
    CHECK(!munmap(private, 16 * P) && byte_at(fd, 7 * P) == 'e' && byte_at(fd, 4 * P) == 0);

    // The stores of a process outlive it and all of its mappings.
    for (int exec = 0; exec < 2; ++exec) {
        child = fork();
        CHECK(child >= 0);
        if (!child) {
            w = mmap(NULL, 16 * P, RW, MAP_SHARED, fd, 0);
            if (w == MAP_FAILED)
                _exit(1);
            w[(10 + exec) * P] = 'x';
            if (exec) {
                execl("/proc/self/exe", "msync_test", "exit", NULL);
                _exit(1);
            }
            _exit(0);
        }
        CHECK(waitpid(child, &status, 0) == child && !status);
        CHECK(byte_at(other, (10 + exec) * P) == 'x');
    }
    CHECK(!close(fd) && !close(other) && !unlink(path));
    return 0;
}

// Once pwrite returns, neither an old nor a new mapping may show older
// data, even if the first access to the page overlaps with the write.
static int racing_faults(const char *path) {
    enum { ROUNDS = 20000, READERS = 3 };
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600), status;
    volatile int *done = mmap(NULL, P, RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int value = 0;
    CHECK(fd >= 0 && done != MAP_FAILED && !ftruncate(fd, 2 * P));
    for (int i = 0; i < READERS; ++i) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (child)
            continue;
        while (*done < ROUNDS) {
            int before = *done;
            volatile int *m = mmap(NULL, 2 * P, PROT_READ, MAP_SHARED, fd, 0);
            if (m == MAP_FAILED || m[P / 4] < before)
                _exit(1);
            before = *done;
            if (m[P / 4] < before || munmap((int *)m, 2 * P))
                _exit(2);
        }
        _exit(0);
    }
    for (value = 1; value <= ROUNDS; ++value) {
        CHECK(pwrite(fd, &value, sizeof(value), P) == sizeof(value));
        *done = value;
    }
    for (int i = 0; i < READERS; ++i)
        CHECK(wait(&status) > 0 && !status);
    CHECK(!munmap((int *)done, P) && !close(fd) && !unlink(path));
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1)
        return 0;
    if (coherence("msync-coherence") || racing_faults("msync-race"))
        return 1;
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
    // Reads see stores that are still waiting for writeback.
    CHECK(byte_at(fd, P + 2) == 'a' && byte_at(fd, 2 * P) == 'b');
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
