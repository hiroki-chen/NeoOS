// A launcher can request a signal between fork and exec. The lifetime being
// watched is that of the thread that forked, even in a multithreaded parent.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "pdeathsig line %d (%s), errno %d\n", __LINE__, #x, errno); \
    _exit(1); \
} } while (0)

static int setting(void) {
    int value = -1;
    CHECK(!prctl(PR_GET_PDEATHSIG, &value, 0L, 0L, 0L));
    return value;
}

static volatile sig_atomic_t sender;

static void notified(int signo, siginfo_t *info, void *context) {
    (void)context;
    if (signo == SIGUSR1) sender = info->si_pid;
}

static void watch(int ready, int result) {
    alarm(5);
    pid_t parent = getppid();
    struct sigaction action = {.sa_sigaction = notified, .sa_flags = SA_SIGINFO};
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(!sigprocmask(SIG_BLOCK, &mask, NULL));
    CHECK(!sigaction(SIGUSR1, &action, NULL));
    CHECK(setting() == SIGUSR1);
    CHECK(write(ready, "r", 1) == 1);
    sigemptyset(&mask);
    while (!sender) sigsuspend(&mask);
    CHECK(sender == parent);
    CHECK(write(result, "s", 1) == 1);
    _exit(0);
}

static char *program;
static int result[2];
static pid_t child;

static void *launch(void *unused) {
    (void)unused;
    int ready[2];
    CHECK(!pipe(ready));
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(ready[0]);
        CHECK(!setting());
        CHECK(!prctl(PR_SET_PDEATHSIG, (long)SIGUSR1, 0L, 0L, 0L));
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", ready[1]);
        snprintf(b, sizeof b, "%d", result[1]);
        execl(program, program, a, b, (char *)NULL);
        _exit(2);
    }
    close(ready[1]);
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1 && byte == 'r');
    close(ready[0]);
    return NULL;
}

static void reap(pid_t pid) {
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
}

static int subreaper(void) {
    int enabled = -1;
    CHECK(!prctl(PR_GET_CHILD_SUBREAPER, &enabled, 0L, 0L, 0L));
    return enabled;
}

static void adoption(void) {
    pid_t owner = getpid();
    CHECK(!subreaper());
    CHECK(!prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L) && subreaper());
    int gate[2], ids[2];
    CHECK(!pipe(gate) && !pipe(ids));
    pid_t middle = fork();
    CHECK(middle >= 0);
    if (!middle) {
        CHECK(!subreaper());
        CHECK(!close(gate[1]));
        pid_t orphan = fork();
        CHECK(orphan >= 0);
        if (!orphan) {
            char byte;
            CHECK(read(gate[0], &byte, 1) == 0 && getppid() == owner);
            _exit(0);
        }
        CHECK(write(ids[1], &orphan, sizeof(orphan)) == sizeof(orphan));
        _exit(0);
    }
    reap(middle);
    pid_t adopted;
    CHECK(!close(ids[1]) && read(ids[0], &adopted, sizeof(adopted)) == sizeof(adopted));
    CHECK(!close(ids[0]) && !close(gate[0]) && !close(gate[1]));
    reap(adopted);
    CHECK(!prctl(PR_SET_CHILD_SUBREAPER, 0L, 0L, 0L, 0L) && !subreaper());
}

int main(int argc, char **argv) {
    if (argc == 3) watch(atoi(argv[1]), atoi(argv[2]));
    program = argv[0];
    alarm(15);
    adoption();
    CHECK(!prctl(PR_SET_PDEATHSIG, (long)SIGTERM, 0L, 0L, 0L));
    CHECK(prctl(PR_SET_PDEATHSIG, 65L, 0L, 0L, 0L) == -1 && errno == EINVAL);
    CHECK(prctl(PR_GET_PDEATHSIG, NULL, 0L, 0L, 0L) == -1 && errno == EFAULT);
    CHECK(setting() == SIGTERM);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        CHECK(!setting());
        if (!geteuid()) {
            CHECK(!prctl(PR_SET_PDEATHSIG, (long)SIGTERM, 0L, 0L, 0L));
            CHECK(!setuid(1000) && !setting());
        }
        _exit(0);
    }
    reap(pid);
    CHECK(!prctl(PR_SET_PDEATHSIG, 0L, 0L, 0L, 0L) && !setting());
    for (int worker = 0; worker < 2; ++worker) {
        CHECK(!pipe(result));
        if (worker) {
            pthread_t thread;
            CHECK(!pthread_create(&thread, NULL, launch, NULL));
            CHECK(!pthread_join(thread, NULL));
            reap(child);
        } else {
            pid = fork();
            CHECK(pid >= 0);
            if (!pid) {
                launch(NULL);
                _exit(0);
            }
            reap(pid);
        }
        close(result[1]);
        char byte;
        CHECK(read(result[0], &byte, 1) == 1 && byte == 's');
        close(result[0]);
    }
    puts("parent death signal test PASSED");
    return 0;
}
