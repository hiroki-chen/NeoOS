// Use the Linux ABI directly, including on musl versions without struct statx.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "statx line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))
#define QUERY(...) syscall(SYS_statx, __VA_ARGS__)
enum { BASIC = 0x7ff, BIRTH = 0x800, MOUNT = 0x1000, WANT = BASIC | BIRTH | MOUNT };

struct timestamp { int64_t sec; uint32_t nsec, reserved; };
struct result {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, spare;
    uint64_t ino, size, blocks, attributes_mask;
    struct timestamp atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t mount_id, reserved[13];
};
_Static_assert(sizeof(struct result) == 256, "statx size");

int main(void) {
    struct result x;
    struct stat st;
    char path[] = "statx-XXXXXX", link[32];
    int dir = open(".", O_DIRECTORY | O_RDONLY);
    int fd = mkstemp(path);
    CHECK(dir >= 0 && fd >= 0);
    snprintf(link, sizeof link, "%s-link", path);
    CHECK(!symlink(path, link) && write(fd, "data", 4) == 4 && !fstat(fd, &st));
    memset(&x, 0xff, sizeof x);
    CHECK(!QUERY(dir, link, AT_NO_AUTOMOUNT | AT_STATX_FORCE_SYNC, WANT, &x));
    CHECK((x.mask & BASIC) == BASIC && x.ino == st.st_ino && x.mode == st.st_mode);
    CHECK(x.uid == st.st_uid && x.gid == st.st_gid && x.nlink == st.st_nlink);
    CHECK(x.size == 4 && x.blocks == (uint64_t)st.st_blocks && x.blksize == st.st_blksize);
    CHECK(x.mtime.sec == st.st_mtim.tv_sec && x.mtime.nsec == st.st_mtim.tv_nsec);
    CHECK(x.ctime.sec == st.st_ctim.tv_sec && x.atime.sec == st.st_atim.tv_sec);
    CHECK(!x.spare && !x.mtime.reserved && !x.reserved[12]);
    if (x.mask & BIRTH) CHECK(x.btime.sec > 0 && x.btime.nsec < 1000000000);
    CHECK(!QUERY(dir, link, AT_SYMLINK_NOFOLLOW, BASIC, &x));
    CHECK(S_ISLNK(x.mode) && x.size == strlen(path));
    CHECK(!unlink(link) && !unlink(path));
    CHECK(!QUERY(fd, "", AT_EMPTY_PATH, WANT, &x) && x.ino == st.st_ino && x.size == 4);
    CHECK(!QUERY(fd, NULL, AT_EMPTY_PATH, BASIC, &x) && x.ino == st.st_ino);
    CHECK(!QUERY(AT_FDCWD, "", AT_EMPTY_PATH, 0, &x) && S_ISDIR(x.mode));
    CHECK(!QUERY(-1, "/dev/null", AT_STATX_DONT_SYNC, WANT, &x));
    CHECK(S_ISCHR(x.mode) && x.rdev_major == 1 && x.rdev_minor == 3);
    CHECK((x.mask & MOUNT) && !(x.mask & BIRTH) && !x.btime.sec);
    FILE *mounts = fopen("/proc/self/mountinfo", "r");
    CHECK(mounts);
    char line[512], point[128];
    unsigned long id;
    int found = 0;
    while (fgets(line, sizeof line, mounts))
        if (sscanf(line, "%lu %*u %*s %*s %127s", &id, point) == 2 &&
            !strcmp(point, "/dev") && id == x.mount_id) found = 1;
    CHECK(found && !fclose(mounts));
    ERROR(QUERY(fd, "", 0, BASIC, &x), ENOENT);
    ERROR(QUERY(fd, ".", 0, BASIC, &x), ENOTDIR);
    ERROR(QUERY(-1, "", AT_EMPTY_PATH, BASIC, &x), EBADF);
    ERROR(QUERY(dir, ".", AT_STATX_SYNC_TYPE, BASIC, &x), EINVAL);
    ERROR(QUERY(dir, ".", 1, BASIC, &x), EINVAL);
    ERROR(QUERY(dir, ".", 0, 0x80000000u, &x), EINVAL);
    ERROR(QUERY(dir, NULL, 0, BASIC, &x), EFAULT);
    ERROR(QUERY(dir, ".", 0, BASIC, NULL), EFAULT);
    char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED && !QUERY(dir, ".", 0, BASIC, p + 4093));
    memcpy(&x, p + 4093, sizeof x);
    CHECK(S_ISDIR(x.mode) && !mprotect(p + 4096, 4096, PROT_READ));
    ERROR(QUERY(dir, ".", 0, BASIC, p + 4093), EFAULT);
    CHECK(!munmap(p, 8192) && !close(fd) && !close(dir));
    puts("statx test PASSED");
    return 0;
}
