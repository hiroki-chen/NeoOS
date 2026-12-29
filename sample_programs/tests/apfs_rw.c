// Exercise cross-page writes on the journaled NeoOS root.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(expr)                                                         \
  do {                                                                      \
    if (!(expr)) {                                                          \
      printf("APFS failed line %d, errno %d\n", __LINE__, errno);           \
      return 1;                                                             \
    }                                                                       \
  } while (0)

int main(int argc, char **argv) {
  puts("APFS musl syscall test running");
  const char *path = "/.neoos-apfs-test";
  if (argc == 2 && !strcmp(argv[1], "--verify")) {
    int saved = open(path, O_RDONLY);
    CHECK(saved >= 0);
    CHECK(lseek(saved, 0, SEEK_END) == 4097);
    char tail[5];
    CHECK(pread(saved, tail, sizeof(tail), 4092) == 5);
    CHECK(!memcmp(tail, "\0hZok", 5));
    CHECK(close(saved) == 0);
    puts("APFS reboot test PASSED");
    return 0;
  }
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
  CHECK(ftruncate(fd, 4095) == 0);
  CHECK(fsync(fd) == 0);
  CHECK(close(fd) == 0);

  fd = open(path, O_RDWR | O_APPEND);
  CHECK(fd >= 0);
  CHECK(write(fd, "ok", 2) == 2);
  CHECK(lseek(fd, -4, SEEK_END) == 4093);
  CHECK(read(fd, buf, sizeof(buf)) == 4);
  CHECK(memcmp(buf, "hZok", 4) == 0);
  CHECK(close(fd) == 0);
  puts("APFS musl syscall test PASSED");
  return 0;
}
