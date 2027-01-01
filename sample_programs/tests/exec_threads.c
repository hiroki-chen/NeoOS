// Exercise exec from both the leader and a worker, including a departed leader.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "exec_threads line %d (%s), errno %d\n", \
    __LINE__, #x, errno); _exit(1); } } while (0)

enum { LEADER, WORKER, LAST_WORKER };
static char *program;
static int mode, pipefd[2], word;
static atomic_int reader_tid, waiter_tid, runnable_tid;

static void *reader(void *unused) {
    (void)unused;
    char c;
    reader_tid = syscall(SYS_gettid);
    CHECK(read(pipefd[0], &c, 1) == 1 && c == 'x');
    return NULL;
}

static void *waiter(void *unused) {
    (void)unused;
    waiter_tid = syscall(SYS_gettid);
    syscall(SYS_futex, &word, 0, 0, NULL, NULL, 0); // FUTEX_WAIT
    _exit(2);
}

static void *runnable(void *unused) {
    (void)unused;
    runnable_tid = syscall(SYS_gettid);
    while (sched_yield() == 0) {}
    _exit(6);
}

static void *replace(void *unused) {
    (void)unused;
    int pid = getpid(), tid = syscall(SYS_gettid);
    CHECK((tid == pid) == (mode == LEADER));
    if (mode != LAST_WORKER)
        while (!reader_tid || !waiter_tid || !runnable_tid) usleep(1000);
    usleep(20000);
    // A signal for the caller survives its TID change. One for a peer must
    // disappear even if that peer was the leader whose TID we take over.
    CHECK(!syscall(SYS_tgkill, pid, tid, SIGUSR1));
    if (mode != LAST_WORKER)
        CHECK(!syscall(SYS_tgkill, pid, waiter_tid, SIGUSR2));
    char args[96];
    snprintf(args, sizeof args, "%d %d %d %d %d %d", pid, tid, reader_tid,
             waiter_tid, runnable_tid, pipefd[0]);
    execl(program, program, args, (char *)NULL);
    perror("thread exec");
    _exit(3);
}

static void check_image(const char *args) {
    int pid, old[4], fd;
    CHECK(sscanf(args, "%d %d %d %d %d %d", &pid, &old[0], &old[1],
                 &old[2], &old[3], &fd) == 6);
    CHECK(getpid() == pid && syscall(SYS_gettid) == pid);
    CHECK(!syscall(SYS_tgkill, pid, pid, 0));
    for (int i = 0; i < 4; ++i)
        if (old[i] && old[i] != pid)
            CHECK(syscall(SYS_tgkill, pid, old[i], 0) == -1 && errno == ESRCH);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    CHECK(syscall(SYS_futex, &word, 1, 10, NULL, NULL, 0) == 0); // FUTEX_WAKE
    FILE *status = fopen("/proc/self/status", "r");
    CHECK(status);
    char line[256];
    unsigned long long pending = 0;
    int count = 0;
    while (fgets(line, sizeof line, status)) {
        sscanf(line, "Threads: %d", &count);
        sscanf(line, "SigPnd: %llx", &pending);
    }
    CHECK(!fclose(status) && count == 1);
    CHECK((pending & (1ULL << (SIGUSR1 - 1))) && !(pending & (1ULL << (SIGUSR2 - 1))));
}

static void run(void) {
    pthread_t worker;
    CHECK(!pipe2(pipefd, O_CLOEXEC));
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    sigaddset(&blocked, SIGUSR2);
    CHECK(!sigprocmask(SIG_BLOCK, &blocked, NULL));
    if (mode == LAST_WORKER) {
        CHECK(!pthread_create(&worker, NULL, replace, NULL));
        syscall(SYS_exit, 0);
        _exit(4);
    }
    CHECK(!pthread_create(&worker, NULL, reader, NULL));
    while (!reader_tid) usleep(1000);
    // A late loader error must leave the peer and CLOEXEC descriptors intact.
    char path[] = "bad-elf-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    CHECK(write(fd, "\177ELF", 4) == 4 && !fchmod(fd, 0755) && !close(fd));
    CHECK(execl(path, path, (char *)NULL) == -1 && errno == ENOEXEC);
    CHECK(!unlink(path) && write(pipefd[1], "x", 1) == 1 && !pthread_join(worker, NULL));
    reader_tid = 0;
    CHECK(!pthread_create(&worker, NULL, reader, NULL));
    CHECK(!pthread_create(&worker, NULL, runnable, NULL));
    if (mode == LEADER) {
        CHECK(!pthread_create(&worker, NULL, waiter, NULL));
        replace(NULL);
    }
    CHECK(!pthread_create(&worker, NULL, replace, NULL));
    waiter(NULL);
}

int main(int argc, char **argv) {
    if (argc == 2) {
        check_image(argv[1]);
        return 0;
    }
    program = argv[0];
    for (mode = LEADER; mode <= LAST_WORKER; ++mode) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) {
            alarm(15);
            run();
            _exit(5);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child && status == 0);
    }
    puts("exec_threads test PASSED");
    return 0;
}
