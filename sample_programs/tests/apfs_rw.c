// Exercise cross-page writes on the journaled NeoOS root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>
#include <utime.h>

#define CHECK(expr)                                                         \
  do {                                                                      \
    if (!(expr)) {                                                          \
      printf("APFS failed line %d, errno %d\n", __LINE__, errno);           \
      return 1;                                                             \
    }                                                                       \
  } while (0)

static int test_linkat(void) {
  char path[] = "/.linkat-XXXXXX";
  CHECK(mkdtemp(path));
  int a = open(path, O_DIRECTORY | O_RDONLY);
  CHECK(a >= 0 && !mkdirat(a, "sub", 0700));
  int b = openat(a, "sub", O_DIRECTORY | O_RDONLY);
  int fd = openat(a, "file", O_CREAT | O_EXCL | O_RDWR, 0600);
  CHECK(b >= 0 && fd >= 0 && write(fd, "abc", 3) == 3);
  struct stat st, other;
  CHECK(!linkat(a, "file", b, "alias", 0));
  CHECK(!fstat(fd, &st) && st.st_nlink == 2);
  CHECK(!fstatat(b, "alias", &other, 0) && other.st_ino == st.st_ino);
  CHECK(linkat(a, "file", b, "alias", 0) == -1 && errno == EEXIST);
  CHECK(linkat(a, "file", b, "bad", AT_SYMLINK_NOFOLLOW) == -1 && errno == EINVAL);
  CHECK(linkat(-1, "file", b, "bad", 0) == -1 && errno == EBADF);
  CHECK(linkat(a, "file", fd, "bad", 0) == -1 && errno == ENOTDIR);
  CHECK(linkat(a, "sub", b, "bad", 0) == -1 && errno == EPERM);
  CHECK(linkat(a, "file", b, "", 0) == -1 && errno == ENOENT);
  CHECK(linkat(fd, "", b, "bad", 0) == -1 && errno == ENOENT);
  CHECK(linkat(-1, "/dev/null", b, "bad", 0) == -1 && errno == EXDEV);
  CHECK(!linkat(fd, "", b, "by-fd", AT_EMPTY_PATH));
  CHECK(!symlinkat("file", a, "sym"));
  CHECK(!linkat(a, "sym", b, "copy", 0));
  CHECK(!fstatat(b, "copy", &other, AT_SYMLINK_NOFOLLOW));
  CHECK(S_ISLNK(other.st_mode) && other.st_nlink == 2);
  CHECK(!linkat(a, "sym", b, "follow", AT_SYMLINK_FOLLOW));
  CHECK(!fstatat(b, "follow", &other, AT_SYMLINK_NOFOLLOW));
  CHECK(other.st_ino == st.st_ino && other.st_nlink == 4);
  CHECK(!unlinkat(a, "sym", 0) && !unlinkat(b, "copy", 0));
  CHECK(!unlinkat(a, "file", 0) && !unlinkat(b, "alias", 0));
  CHECK(!unlinkat(b, "by-fd", 0) && !unlinkat(b, "follow", 0));
  CHECK(linkat(fd, "", b, "gone", AT_EMPTY_PATH) == -1 && errno == ENOENT);
  CHECK(!close(fd) && !close(b) && !unlinkat(a, "sub", AT_REMOVEDIR));
  CHECK(!close(a) && !rmdir(path));
  return 0;
}

int main(int argc, char **argv) {
  puts("APFS musl syscall test running");
  const char *path = "/.neoos-apfs-test";
  if (argc == 2 && !strcmp(argv[1], "--verify")) {
    int saved = open(path, O_RDONLY);
    CHECK(saved >= 0);
    struct stat st;
    CHECK(fstat(saved, &st) == 0);
    CHECK(st.st_mtim.tv_sec == 2345 && st.st_mtim.tv_nsec == 987654321);
    CHECK(lseek(saved, 0, SEEK_END) == 4097);
    char tail[5];
    CHECK(pread(saved, tail, sizeof(tail), 4092) == 5);
    CHECK(!memcmp(tail, "\0hZok", 5));
    CHECK(close(saved) == 0);
    puts("APFS reboot test PASSED");
    return 0;
  }
  CHECK(!test_linkat());
  int fd = openat(AT_FDCWD, path, O_CREAT | O_TRUNC | O_RDWR, 0600);
  CHECK(fd >= 0);

  // Leave a hole and straddle the first 4 KiB boundary.
  CHECK(lseek(fd, 4093, SEEK_SET) == 4093);
  CHECK(write(fd, "hello!", 6) == 6);
  char buf[16] = {0};
  CHECK(pread(fd, buf, sizeof(buf), 4092) == 7);
  CHECK(memcmp(buf, "\0hello!", 7) == 0);
  CHECK(lseek(fd, 0, SEEK_CUR) == 4099);
  CHECK(pwrite(fd, "Z", 1, 4094) == 1);
  CHECK(lseek(fd, 0, SEEK_CUR) == 4099);
  // The source page must fault in during the write, before the kernel
  // can take the same inode's data and journal locks.
  char *mapping = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
  CHECK(mapping != MAP_FAILED);
  CHECK(pwrite(fd, mapping + 4093, 2, 4097) == 2);
  CHECK(munmap(mapping, 4096) == 0);
  CHECK(pread(fd, buf, 2, 4097) == 2 && !memcmp(buf, "hZ", 2));
  CHECK(ftruncate(fd, 4095) == 0);
  CHECK(fsync(fd) == 0);
  CHECK(close(fd) == 0);

  fd = open(path, O_RDWR | O_APPEND | O_DSYNC);
  CHECK(fd >= 0 && (fcntl(fd, F_GETFL) & O_SYNC) == O_DSYNC);
  CHECK(write(fd, "ok", 2) == 2);
  CHECK(lseek(fd, -4, SEEK_END) == 4093);
  CHECK(read(fd, buf, sizeof(buf)) == 4);
  CHECK(memcmp(buf, "hZok", 4) == 0);
  CHECK(close(fd) == 0);
  fd = open(path, O_RDWR | O_SYNC | O_DIRECT);
  CHECK(fd >= 0 && (fcntl(fd, F_GETFL) & (O_SYNC | O_DIRECT)) == (O_SYNC | O_DIRECT));
  CHECK(pwrite(fd, "ok", 2, 4095) == 2);
  CHECK(pread(fd, buf, 4, 4093) == 4 && !memcmp(buf, "hZok", 4));
  CHECK(fcntl(fd, F_SETFL, 0) == 0);
  CHECK((fcntl(fd, F_GETFL) & (O_SYNC | O_DIRECT)) == O_SYNC);
  struct stat st;
  CHECK(futimens(fd, NULL) == 0);
  CHECK(syscall(SYS_utimensat, fd, NULL, (void *)1, 0) == -1 && errno == EFAULT);
  struct utimbuf seconds = {111, 222};
  CHECK(syscall(SYS_utime, path, &seconds) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_atime == 111 && st.st_mtime == 222);
  struct timeval micro[2] = {{333, 123}, {444, 456}};
  CHECK(syscall(SYS_utimes, path, micro) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_atim.tv_nsec == 123000);
  micro[1].tv_usec = 789;
  CHECK(syscall(SYS_futimesat, AT_FDCWD, path, micro) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_mtim.tv_nsec == 789000);
  struct timespec times[2] = {{1234, 456789}, {0, UTIME_OMIT}};
  CHECK(utimensat(AT_FDCWD, path, times, AT_SYMLINK_NOFOLLOW) == 0);
  CHECK(fstat(fd, &st) == 0 && st.st_mtime == 444);
  times[0].tv_nsec = UTIME_OMIT;
  times[1] = (struct timespec){2345, 1000000000};
  CHECK(futimens(fd, times) == -1 && errno == EINVAL);
  times[1].tv_nsec = 987654321;
  CHECK(futimens(fd, times) == 0);
  CHECK(fstat(fd, &st) == 0);
  CHECK(st.st_atim.tv_sec == 1234 && st.st_atim.tv_nsec == 456789);
  CHECK(fdatasync(fd) == 0);
  CHECK(close(fd) == 0);
  puts("APFS musl syscall test PASSED");
  return 0;
}
