#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do {                                                     \
  if (!(expr)) {                                                             \
    fprintf(stderr, "exec failed at line %d, errno %d: %s\n", __LINE__,     \
            errno, #expr);                                                   \
    return 1;                                                                \
  }                                                                          \
} while (0)

enum { FLAGS = 4096, MAX_STRING = 128 * 1024, BUDGET = 1024 * 1024 };
static char large[MAX_STRING + 1];
static char *flags[FLAGS + 3];

static int cloexec_test(char *path) {
  // CPython opens scripts with fopen and then marks the descriptor non-inheritable.
  FILE *file = fopen(path, "rb");
  CHECK(file);
  int fd = fileno(file), copy = dup(fd);
  CHECK(copy >= 0 && fcntl(fd, F_GETFD) == 0);
  CHECK(ioctl(fd, FIOCLEX, NULL) == 0);
  CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC && fcntl(copy, F_GETFD) == 0);
  CHECK(fcntl(copy, F_SETFD, FD_CLOEXEC) == 0);
  CHECK(ioctl(copy, FIONCLEX, NULL) == 0 && fcntl(copy, F_GETFD) == 0);
  CHECK(ioctl(-1, FIOCLEX, NULL) == -1 && errno == EBADF);

  char closed[16], kept[16];
  snprintf(closed, sizeof closed, "%d", fd);
  snprintf(kept, sizeof kept, "%d", copy);
  char *args[] = {path, "--cloexec", closed, kept, NULL};
  pid_t child;
  int status;
  CHECK(posix_spawn(&child, path, NULL, NULL, args, environ) == 0);
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  CHECK(fclose(file) == 0 && close(copy) == 0);
  return 0;
}

int main(int argc, char **argv, char **envp) {
  if (argc == 4 && !strcmp(argv[1], "--cloexec")) {
    CHECK(fcntl(atoi(argv[2]), F_GETFD) == -1 && errno == EBADF);
    CHECK(fcntl(atoi(argv[3]), F_GETFD) == 0);
    return 0;
  }
  if (argc > 1 && !strcmp(argv[1], "--cc1")) {
    CHECK(argc == FLAGS + 2 && argv[argc] == NULL);
    errno = 0;
    CHECK(getauxval(AT_BASE) == 0 && errno == 0);
    const char *filename = (void *)getauxval(AT_EXECFN);
    CHECK(filename && !strcmp(filename, argv[0]));
    for (int i = 0; i < FLAGS; ++i)
      CHECK(!strcmp(argv[i + 2], i % 2 ? "-DVALUE=42" : "-Iinclude"));
    CHECK(getenv("MAKEFLAGS") && strlen(getenv("MAKEFLAGS")) == 32768);
    CHECK(getauxval(AT_PAGESZ) == 4096 && getauxval(AT_RANDOM));
    return 0;
  }
  if (argc > 1 && !strcmp(argv[1], "--limit")) {
    CHECK(argc == 9 && !argv[argc] && envp[0] && !envp[1]);
    for (int i = 2; i < argc; ++i)
      CHECK(strlen(argv[i]) == MAX_STRING - 1 && argv[i][MAX_STRING - 2] == 'x');
    CHECK(!strncmp(envp[0], "LAST=", 5) && getauxval(AT_RANDOM));
    CHECK(strlen(envp[0]) + 1 + 10 * sizeof(char *) + 7 * MAX_STRING +
          strlen(argv[0]) + 1 + sizeof("--limit") == BUDGET);
    return 0;
  }

  CHECK(cloexec_test(argv[0]) == 0);

  // Like xgcc, pass many options to execv and inherit a large environment.
  memset(large, 'x', 32768);
  CHECK(setenv("MAKEFLAGS", large, 1) == 0);
  flags[0] = argv[0];
  flags[1] = "--cc1";
  for (int i = 0; i < FLAGS; ++i)
    flags[i + 2] = i % 2 ? "-DVALUE=42" : "-Iinclude";
  int status;
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    execv(argv[0], flags);
    perror("execv");
    _exit(1);
  }
  CHECK(waitpid(child, &status, 0) == child && status == 0);

  // Invalid pointers must fail as bad addresses, not length violations.
  char *bad[] = {argv[0], (char *)-1, NULL};
  CHECK(execve(argv[0], bad, environ) == -1 && errno == EFAULT);
  CHECK(syscall(SYS_execve, argv[0], flags, -1L) == -1 && errno == EFAULT);

  // Reject an overlong string, then reuse this process for another exec.
  memset(large, 'x', MAX_STRING);
  char *args[] = {argv[0], "--limit", large, large, large, large,
                  large, large, large, NULL};
  char *env[] = {NULL, NULL};
  CHECK(execve(argv[0], args, env) == -1 && errno == E2BIG);
  large[MAX_STRING - 1] = 0;

  // Cross the shared argv + envp budget by exactly one byte. The same
  // argument vector must work at the limit through the vfork path.
  size_t left = BUDGET - 10 * sizeof(char *) - 7 * MAX_STRING -
                strlen(argv[0]) - 1 - sizeof("--limit");
  env[0] = malloc(left + 1);
  CHECK(env[0]);
  memset(env[0], 'y', left);
  memcpy(env[0], "LAST=", 5);
  env[0][left] = 0;
  CHECK(execve(argv[0], args, env) == -1 && errno == E2BIG);
  env[0][left - 1] = 0;
  CHECK(posix_spawn(&child, argv[0], NULL, NULL, args, env) == 0);
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  free(env[0]);
  puts("exec test PASSED");
  return 0;
}
