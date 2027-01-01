// Exercise all four insertion cases between guard pages in our own reservation.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "VMA line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
enum { P = 4096, RW = PROT_READ | PROT_WRITE, ANON = MAP_ANONYMOUS | MAP_PRIVATE };

static int mapping(unsigned char *addr, int pages, const char *mode, int offset) {
    // fopen may map a buffer into the very hole being checked.
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return 0;
    static char buf[16384];
    size_t used = 0;
    ssize_t n;
    while ((n = read(fd, buf + used, sizeof(buf) - 1 - used)) > 0)
        used += n;
    close(fd);
    if (n < 0 || used == sizeof(buf) - 1) return 0;
    buf[used] = 0;
    char *next, perms[5];
    unsigned long start, end, off, last = 0;
    int found = 0;
    for (char *line = strtok_r(buf, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
        if (sscanf(line, "%lx-%lx %4s %lx", &start, &end, perms, &off) != 4 ||
            start < last || start >= end) {
            found = 0;
            break;
        }
        last = end;
        if (start == (unsigned long)addr && end == start + pages * P &&
            !strcmp(perms, mode) && off == (unsigned long)offset)
            found = 1;
    }
    return found;
}

static int fill(unsigned char *p, int fd) {
    int flags = MAP_FIXED | (fd < 0 ? ANON : MAP_PRIVATE);
    // Isolated, extend left neighbor, isolated, extend right neighbor, bridge.
    const int order[] = {0, 1, 4, 3, 2};
    for (int i = 0; i < 5; ++i) {
        int n = order[i];
        int off = fd < 0 ? 0 : (n + 1) * P;
        CHECK(mmap(p + n * P, P, RW, flags, fd, off) == p + n * P);
        if (i == 1) CHECK(mapping(p, 2, "rw-p", fd < 0 ? 0 : P));
        if (i == 3) CHECK(mapping(p + 3 * P, 2, "rw-p", fd < 0 ? 0 : 4 * P));
    }
    CHECK(mapping(p, 5, "rw-p", fd < 0 ? 0 : P));
    // Fault after merging so an incorrect base or file end cannot be hidden.
    for (int i = 0; i < 5; ++i) CHECK(p[i * P] == (fd < 0 ? 0 : 'a' + i));
    return 0;
}

// Rejoin previously split VMAs. An old untouched interval on either side
// must never cover a page populated in another piece after the split.
static int reuse(void) {
    unsigned char *base = mmap(NULL, 9 * P, PROT_NONE, ANON, -1, 0);
    CHECK(base != MAP_FAILED);
    unsigned char *p = base + P;
    CHECK(!mprotect(p, 7 * P, RW));
    CHECK(!mprotect(p + 2 * P, 3 * P, PROT_READ));
    CHECK(!mprotect(p + 3 * P, P, RW));
    p[3 * P] = 0x5a;
    CHECK(!mprotect(p, 7 * P, RW));
    CHECK(mapping(p, 7, "rw-p", 0));

    // Drop and restore untouched edges, leaving the dirty center alone.
    CHECK(!munmap(p, 2 * P) && !munmap(p + 5 * P, 2 * P));
    CHECK(mmap(p, 2 * P, RW, ANON, -1, 0) == p);
    CHECK(mmap(p + 5 * P, 2 * P, RW, ANON, -1, 0) == p + 5 * P);
    CHECK(!mprotect(p + 3 * P, P, PROT_NONE));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (mprotect(p, 7 * P, RW) || p[3 * P] != 0x5a) _exit(1);
        if (madvise(p, 7 * P, MADV_DONTNEED) || p[3 * P]) _exit(2);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    CHECK(!mprotect(p, 7 * P, RW) && p[3 * P] == 0x5a);
    CHECK(!munmap(p, 7 * P));
    CHECK(mmap(p, 7 * P, RW, ANON, -1, 0) == p);
    for (int i = 0; i < 7; ++i) CHECK(!p[i * P]);
    CHECK(!munmap(base, 9 * P));
    return 0;
}

// Cross the pending range limit, then fork without touching the last
// mappings. The child and parent must each see the complete snapshot.
static int lazy_private(void) {
    unsigned char *p[19];
    for (int i = 0; i < 3; ++i) {
        unsigned char *q = mmap(NULL, P, RW, ANON, -1, 0);
        CHECK(q != MAP_FAILED && !munmap(q, P));
    }
    for (int i = 0; i < 19; ++i) {
        p[i] = mmap(NULL, 2 * P + 1, RW, ANON, -1, 0);
        CHECK(p[i] != MAP_FAILED);
        for (int j = 0; j < i; ++j) CHECK(p[i] != p[j]);
    }
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        for (int i = 0; i < 19; ++i) {
            if (p[i][3 * P - 1]) _exit(1);
            p[i][3 * P - 1] = i + 1;
        }
        for (int i = 0; i < 19; ++i)
            if (p[i][3 * P - 1] != i + 1) _exit(2);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && !status);
    for (int i = 0; i < 19; ++i) {
        CHECK(!p[i][3 * P - 1] && !munmap(p[i], 2 * P + 1));
    }

    unsigned char *q = mmap(NULL, 3 * P, RW, ANON, -1, 0);
    CHECK(q != MAP_FAILED && !munmap(q + P, P));
    CHECK(mmap(q + P, P, PROT_NONE, ANON | MAP_FIXED_NOREPLACE, -1, 0) == q + P);
    CHECK(mapping(q + P, 1, "---p", 0));
    CHECK(!mprotect(q + P, P, RW));
    q[0] = 1;
    q[2 * P] = 2;
    CHECK(!q[P] && !munmap(q, 3 * P));
    return 0;
}

int main(void) {
    CHECK(!lazy_private());
    CHECK(!reuse());
    unsigned char *base = mmap(NULL, 7 * P, PROT_NONE, ANON, -1, 0);
    CHECK(base != MAP_FAILED);
    unsigned char *p = base + P;
    CHECK(fill(p, -1) == 0);
    p[0] = 7;
    p[4 * P] = 9;
    CHECK(mprotect(p + P, 3 * P, PROT_READ) == 0);
    CHECK(mapping(p + P, 3, "r--p", 0));
    CHECK(mprotect(p + P, 3 * P, RW) == 0 && mapping(p, 5, "rw-p", 0));
    CHECK(munmap(p + 2 * P, P) == 0);
    CHECK(mapping(p, 2, "rw-p", 0) && mapping(p + 3 * P, 2, "rw-p", 0));
    CHECK(mprotect(p, 5 * P, RW) == -1 && errno == ENOMEM);
    // A free hint can fill the hole. A collision must preserve the old page.
    CHECK(mmap(p + 2 * P + 1, P, RW, ANON, -1, 0) == p + 2 * P);
    unsigned char *other = mmap(p, P, RW, ANON, -1, 0);
    CHECK(other != MAP_FAILED && other != p && p[0] == 7);
    CHECK(munmap(other, P) == 0);
    CHECK(mmap(p, P, RW, ANON | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED && errno == EEXIST);
    CHECK(mmap(p, P, RW, MAP_PRIVATE | MAP_FIXED, -1, 0) == MAP_FAILED && errno == EBADF);
    CHECK(mapping(p, 5, "rw-p", 0) && p[0] == 7 && p[4 * P] == 9);

    char path[] = "vma-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && ftruncate(fd, 6 * P) == 0);
    int ro = open(path, O_RDONLY);
    CHECK(ro >= 0 && unlink(path) == 0);
    for (int i = 0; i < 5; ++i)
        CHECK(pwrite(fd, "abcde" + i, 1, (i + 1) * P) == 1);
    CHECK(fill(p, fd) == 0);
    CHECK(munmap(p + 2 * P, P) == 0);
    CHECK(mmap(p + 2 * P, P, RW, MAP_PRIVATE, fd, P) == p + 2 * P);
    CHECK(p[2 * P] == 'a');
    p[2 * P] = 'z';
    CHECK(p[0] == 'a');
    CHECK(mmap(p + 2 * P, P, RW, MAP_PRIVATE | MAP_FIXED, fd, P) == p + 2 * P);
    CHECK(mapping(p + 2 * P, 1, "rw-p", P) && p[2 * P] == 'a');
    CHECK(mapping(p + 3 * P, 2, "rw-p", 4 * P));
    // Same inode and current protection, but different future write access.
    CHECK(mmap(p, P, PROT_READ, MAP_SHARED | MAP_FIXED, fd, P) == p);
    CHECK(mmap(p + P, P, PROT_READ, MAP_SHARED | MAP_FIXED, ro, 2 * P) == p + P);
    CHECK(mapping(p, 1, "r--s", P) && mapping(p + P, 1, "r--s", 2 * P));
    CHECK(mprotect(p + P, P, RW) == -1 && errno == EACCES);
    CHECK(mprotect(p, P, RW) == 0);
    CHECK(close(ro) == 0 && close(fd) == 0);
    CHECK(munmap(base, 7 * P) == 0);
    puts("VMA test PASSED");
    return 0;
}
