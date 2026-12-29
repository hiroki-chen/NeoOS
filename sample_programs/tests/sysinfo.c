// Exercise the Linux interfaces used by BusyBox free and df on NeoOS.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#define CHECK(expr)                                                        \
  do {                                                                     \
    if (!(expr)) {                                                         \
      printf("sysinfo failed at line %d, errno %d\n", __LINE__, errno);   \
      return 1;                                                            \
    }                                                                      \
  } while (0)

// Isolate a pathname on its own file-backed page. Its first read can
// fault inside openat, so the caller must already have released the VM lock.
static const char mounts[4096] __attribute__((aligned(4096))) = "/proc/mounts";

static int read_proc(const char *path, char *buf, size_t size) {
  int fd = openat(AT_FDCWD, path, O_RDONLY);
  CHECK(fd >= 0);
  size_t used = 0;
  for (;;) {
    CHECK(used + 7 < size);
    ssize_t n = read(fd, buf + used, 7);
    CHECK(n >= 0);
    if (!n)
      break;
    used += n;
  }
  buf[used] = 0;
  CHECK(close(fd) == 0);
  return 0;
}

int main(void) {
  char text[2048];
  CHECK(read_proc(mounts, text, sizeof(text)) == 0);
  CHECK(strstr(text, " / ") && strstr(text, " /proc "));
  CHECK(read_proc("/proc/self/mounts", text, sizeof(text)) == 0);
  CHECK(strstr(text, " / "));

  struct sysinfo ram;
  CHECK(sysinfo(&ram) == 0);
  CHECK(ram.mem_unit && ram.totalram && ram.freeram <= ram.totalram);
  CHECK(read_proc("/proc/meminfo", text, sizeof(text)) == 0);
  unsigned long kb = 0;
  CHECK(sscanf(text, "MemTotal: %lu kB", &kb) == 1);
  CHECK(kb == ram.totalram * ram.mem_unit / 1024);
  CHECK(strstr(text, "MemFree:") && strstr(text, "MemAvailable:"));

  struct statfs path, fd;
  CHECK(statfs("/", &path) == 0);
  CHECK(path.f_bsize && path.f_blocks && path.f_bfree <= path.f_blocks);
  CHECK(path.f_bavail <= path.f_bfree);
  int root = open("/", O_RDONLY | O_DIRECTORY);
  CHECK(root >= 0 && fstatfs(root, &fd) == 0);
  CHECK(fd.f_blocks == path.f_blocks && fd.f_bsize == path.f_bsize);
  CHECK(fd.f_type == path.f_type && close(root) == 0);
  CHECK(fstatfs(-1, &fd) == -1 && errno == EBADF);
  // Neither the pathname nor the output record fits on a single page.
  static const char split[8192] __attribute__((aligned(4096))) = {[4095] = '/'};
  static char output[8192] __attribute__((aligned(4096)));
  CHECK(syscall(SYS_statfs, split + 4095, output + 4095) == 0);
  memcpy(&fd, output + 4095, sizeof(fd));
  CHECK(fd.f_type == path.f_type && fd.f_blocks == path.f_blocks);
  memset(output, 'a', 4096);
  CHECK(syscall(SYS_statfs, output, &fd) == -1 && errno == ENAMETOOLONG);
  CHECK(syscall(SYS_statfs, "/", (void *)-1) == -1 && errno == EFAULT);
  puts("sysinfo and statfs PASSED");
  return 0;
}
