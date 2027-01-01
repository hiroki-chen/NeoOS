// Exercise the Linux interfaces used by BusyBox free and df on NeoOS.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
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

#ifndef PR_GET_AUXV
#define PR_GET_AUXV 0x41555856
#endif

static int check_auxv(void) {
  unsigned long words[128];
  char file[sizeof(words)];
  long len = prctl(PR_GET_AUXV, NULL, 0UL, 0UL, 0UL);
  CHECK(len >= 32 && (size_t)len < sizeof(words) && len % 16 == 0);
  CHECK(prctl(PR_GET_AUXV, words, sizeof(words), 0UL, 0UL) == len);
  CHECK(read_proc("/proc/self/auxv", file, sizeof(file)) == 0);
  CHECK(memcmp(file, words, len) == 0);
  int fd = open("/proc/self/auxv", O_RDONLY);
  CHECK(fd >= 0 && read(fd, file, sizeof(file)) == len);
  CHECK(read(fd, file, 1) == 0 && close(fd) == 0);
  size_t n = len / sizeof(words[0]);
  CHECK(words[n - 2] == AT_NULL && words[n - 1] == 0);
  int page = 0, ticks = 0, execfn = 0, random = 0;
  for (size_t i = 0; i + 2 < n; i += 2) {
    CHECK(words[i] != AT_NULL);
    unsigned long value = words[i + 1];
    if (words[i] == AT_PAGESZ) page = value == 4096;
    if (words[i] == AT_CLKTCK) ticks = value == 100;
    if (words[i] == AT_EXECFN) execfn = value && value == getauxval(AT_EXECFN);
    if (words[i] == AT_RANDOM) random = value && value == getauxval(AT_RANDOM);
  }
  CHECK(page && ticks && execfn && random);
  memset(file, 0x55, sizeof(file));
  CHECK(prctl(PR_GET_AUXV, file, 13UL, 0UL, 0UL) == len);
  CHECK(!memcmp(file, words, 13) && file[13] == 0x55);
  CHECK(prctl(PR_GET_AUXV, (void *)-1, 1UL, 0UL, 0UL) == -1 && errno == EFAULT);
  CHECK(prctl(PR_GET_AUXV, words, sizeof(words), 1UL, 0UL) == -1 && errno == EINVAL);
  pid_t pid = fork();
  CHECK(pid >= 0);
  if (!pid) {
    _exit(prctl(PR_GET_AUXV, file, sizeof(file), 0UL, 0UL) != len ||
          memcmp(file, words, len) != 0);
  }
  int status;
  CHECK(waitpid(pid, &status, 0) == pid && status == 0);
  return 0;
}

static int check_journal(int mounted) {
  const char *path = "/sys/neoos/apfs-journal";
  struct statfs info, by_fd, sys;
  if (!mounted) {
    CHECK(statfs(path, &info) == -1 && errno == ENOENT);
    return 0;
  }
  CHECK(statfs(path, &info) == 0 && statfs("/sys", &sys) == 0);
  CHECK(info.f_type != sys.f_type && (info.f_flags & ST_RDONLY));
  CHECK(info.f_bsize == 512 && info.f_frsize == 512);
  CHECK(info.f_blocks == (1UL << 30) / 512 - 2);
  CHECK(info.f_bavail <= info.f_bfree && info.f_bfree <= info.f_blocks);
  int fd = open(path, O_RDONLY | O_DIRECTORY);
  CHECK(fd >= 0 && fstatfs(fd, &by_fd) == 0 && close(fd) == 0);
  CHECK(by_fd.f_type == info.f_type && by_fd.f_blocks == info.f_blocks);
  CHECK(by_fd.f_bsize == info.f_bsize && by_fd.f_flags == info.f_flags);
  return 0;
}

// A lazily resolved link must keep its inode number until close, and
// another open using the same descriptor must point at the new file.
static int check_fd_links(void) {
  int fd = open("/dev/null", O_RDONLY);
  CHECK(fd >= 0);
  char path[64], target[64];
  snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
  struct stat first, again;
  CHECK(lstat(path, &first) == 0 && S_ISLNK(first.st_mode));
  CHECK(lstat(path, &again) == 0 && first.st_ino == again.st_ino);
  CHECK(readlink(path, target, sizeof target) == 9 && !memcmp(target, "/dev/null", 9));
  CHECK(close(fd) == 0);
  CHECK(lstat(path, &again) == -1 && errno == ENOENT);
  CHECK(open("/dev/zero", O_RDONLY) == fd);
  CHECK(readlink(path, target, sizeof target) == 9 && !memcmp(target, "/dev/zero", 9));
  CHECK(close(fd) == 0);
  return 0;
}

static int check_proc(const char *arg0) {
  char text[4096], path[96], expected[96];
  struct stat st;
  CHECK(lstat("/proc/self", &st) == 0 && S_ISLNK(st.st_mode));
  ssize_t n = readlink("/proc/self", text, sizeof(text) - 1);
  CHECK(n > 0);
  text[n] = 0;
  CHECK(atoi(text) == getpid());
  CHECK(getcwd(path, sizeof(path)));
  CHECK(syscall(SYS_getcwd, text, sizeof(text)) == (long)strlen(path) + 1);
  CHECK(!strcmp(text, path));
  n = readlink("/proc/self/cwd", text, sizeof(text) - 1);
  CHECK(n > 0);
  text[n] = 0;
  CHECK(!strcmp(text, path));
  CHECK(readlink("/proc/self/exe", text, sizeof(text)) > 0);
  CHECK(read_proc("/proc/self/cmdline", text, sizeof(text)) == 0);
  CHECK(!strcmp(text, arg0));
  snprintf(path, sizeof(path), "/proc/%d/status", getpid());
  CHECK(read_proc(path, text, sizeof(text)) == 0);
  snprintf(expected, sizeof(expected), "\nPid:\t%d\nPPid:\t%d\n", getpid(), getppid());
  CHECK(strstr(text, expected) && strstr(text, "State:\tR"));
  CHECK(strstr(text, "VmSize:") && strstr(text, "VmRSS:") && strstr(text, "Threads:\t1\n"));
  CHECK(read_proc("/proc/self/stat", text, sizeof(text)) == 0);
  CHECK(atoi(text) == getpid());
  char *fields = strrchr(text, ')');
  CHECK(fields && !strncmp(fields, ") R ", 4) && atoi(fields + 4) == getppid());
  int count = 2;
  for (char *f = strtok(fields + 1, " \n"); f; f = strtok(NULL, " \n"))
    ++count;
  CHECK(count == 52);
  CHECK(read_proc("/proc/self/statm", text, sizeof(text)) == 0);
  unsigned long size, resident;
  CHECK(sscanf(text, "%lu %lu", &size, &resident) == 2);
  CHECK(resident > 0 && resident <= size);
  CHECK(read_proc("/proc/self/maps", text, sizeof(text)) == 0);
  unsigned long start, end, offset, ino;
  unsigned major, minor;
  char perms[5];
  CHECK(sscanf(text, "%lx-%lx %4s %lx %x:%x %lu", &start, &end, perms,
               &offset, &major, &minor, &ino) == 7);
  CHECK(start < end && !(start % 4096) && !(end % 4096) && ino);
  CHECK(strstr(text, "[stack]") && strstr(text, "r-xp"));

  // An open snapshot must survive reaping, while a new lookup must fail.
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child)
    _exit(0);
  snprintf(path, sizeof(path), "/proc/%d/status", child);
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0 && waitpid(child, NULL, 0) == child);
  CHECK(access(path, F_OK) == -1 && errno == ENOENT);
  n = read(fd, text, sizeof(text) - 1);
  CHECK(n > 0 && close(fd) == 0);
  text[n] = 0;
  snprintf(expected, sizeof(expected), "\nPid:\t%d\n", child);
  CHECK(strstr(text, expected));
  return 0;
}

int main(int argc, char **argv) {
  CHECK(check_auxv() == 0);
  CHECK(argc > 0 && check_proc(argv[0]) == 0);
  CHECK(check_fd_links() == 0);
  char text[2048];
  CHECK(read_proc(mounts, text, sizeof(text)) == 0);
  CHECK(strstr(text, " / ") && strstr(text, " /proc "));
  const char *journal = "apfs-journal /sys/neoos/apfs-journal apfs-journal ro 0 0\n";
  int mounted = strstr(text, journal) != NULL;
  CHECK(check_journal(mounted) == 0);
  CHECK(read_proc("/proc/self/mounts", text, sizeof(text)) == 0);
  CHECK(strstr(text, " / "));
  CHECK((strstr(text, journal) != NULL) == mounted);
  CHECK(read_proc("/proc/self/mountinfo", text, sizeof(text)) == 0);
  CHECK(strstr(text, " / /proc ro - proc proc ro\n"));
  const char *journal_info = " / /sys/neoos/apfs-journal ro - apfs-journal apfs-journal ro\n";
  CHECK((strstr(text, journal_info) != NULL) == mounted);
  CHECK(read_proc("/proc/filesystems", text, sizeof(text)) == 0);
  CHECK((strstr(text, "nodev\tapfs-journal\n") != NULL) == mounted);
  CHECK(read_proc("/proc/uptime", text, sizeof(text)) == 0);
  CHECK(strchr(text, '.') && strchr(text, ' '));
  CHECK(read_proc("/proc/stat", text, sizeof(text)) == 0);
  CHECK(!strncmp(text, "cpu ", 4) && strstr(text, "\ncpu0 "));
  CHECK(read_proc("/proc/diskstats", text, sizeof(text)) == 0);
  unsigned long reads, sectors, writes, written;
  CHECK(sscanf(text, "8 0 sda %lu 0 %lu 0 %lu 0 %lu 0", &reads, &sectors,
               &writes, &written) == 4);
  CHECK(reads && sectors >= reads && written >= writes);
  CHECK(read_proc("/proc/self/io", text, sizeof(text)) == 0);
  unsigned long read_bytes, write_bytes;
  CHECK(sscanf(text, "read_bytes: %lu\nwrite_bytes: %lu", &read_bytes, &write_bytes) == 2);
  CHECK(read_bytes % 512 == 0 && write_bytes % 512 == 0);
  CHECK(read_proc("/sys/class/net/lo/statistics/rx_bytes", text, sizeof(text)) == 0);
  CHECK(strspn(text, "0123456789") > 0 && strchr(text, '\n'));
  CHECK(read_proc("/sys/class/net/lo/mtu", text, sizeof(text)) == 0);
  CHECK(atoi(text) == 65535);

  struct sysinfo ram;
  CHECK(sysinfo(&ram) == 0);
  CHECK(ram.mem_unit && ram.totalram && ram.freeram <= ram.totalram);
  CHECK(read_proc("/proc/meminfo", text, sizeof(text)) == 0);
  unsigned long kb = 0;
  CHECK(sscanf(text, "MemTotal: %lu kB", &kb) == 1);
  CHECK(kb == ram.totalram * ram.mem_unit / 1024);
  CHECK(strstr(text, "MemFree:") && strstr(text, "MemAvailable:"));
  CHECK(strstr(text, "AnonPages:") && strstr(text, "Mapped:"));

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
