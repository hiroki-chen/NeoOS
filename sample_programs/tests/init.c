// Check reparenting and reaping for both live and already-exited grandchildren.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr)                                                        \
  do {                                                                     \
    if (!(expr)) {                                                         \
      printf("init failed at line %d, errno %d: %s\n", __LINE__, errno,    \
             #expr);                                                       \
      return 1;                                                            \
    }                                                                      \
  } while (0)

static int adoption(int zombie) {
  int report[2], gate[2], status;
  CHECK(pipe(report) == 0 && pipe(gate) == 0);
  pid_t parent = fork();
  CHECK(parent >= 0);
  if (!parent) {
    close(report[0]);
    pid_t child = fork();
    if (child < 0)
      _exit(1);
    if (!child) {
      if (!zombie) {
        char byte;
        close(gate[1]);
        if (read(gate[0], &byte, 1) != 1)
          _exit(1);
        pid_t adopted_by = getppid();
        write(report[1], &adopted_by, sizeof(adopted_by));
      }
      _exit(0);
    }
    write(report[1], &child, sizeof(child));
    if (zombie) {
      // EOF means the grandchild closed its files. Leave it unwaited.
      close(gate[1]);
      char byte;
      if (read(gate[0], &byte, 1) != 0)
        _exit(1);
      kill(getpid(), SIGKILL);
    }
    _exit(0);
  }
  close(report[1]);
  close(gate[0]);
  if (zombie)
    close(gate[1]);
  pid_t child;
  CHECK(read(report[0], &child, sizeof(child)) == sizeof(child));
  CHECK(waitpid(parent, &status, 0) == parent);
  CHECK(zombie ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL : status == 0);
  if (!zombie) {
    CHECK(write(gate[1], "x", 1) == 1);
    close(gate[1]);
    pid_t adopted_by;
    CHECK(read(report[0], &adopted_by, sizeof(adopted_by)) == sizeof(adopted_by));
    CHECK(adopted_by == 1);
  }
  close(report[0]);
  CHECK(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);
  for (int i = 0; i < 200 && kill(child, 0) == 0; ++i)
    usleep(10000);
  CHECK(kill(child, 0) == -1 && errno == ESRCH);
  char path[48];
  snprintf(path, sizeof(path), "/proc/%d", child);
  struct stat st;
  CHECK(stat(path, &st) == -1 && errno == ENOENT);
  return 0;
}

int main(void) {
  CHECK(kill(1, 0) == 0);
  CHECK(adoption(0) == 0);
  CHECK(adoption(1) == 0);
  puts("init test PASSED");
  return 0;
}
