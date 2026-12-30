// ITIMER_REAL lifetime, cancellation, and interruption of blocked UDP reads.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "alarm line %d (%s), errno %d\n", \
    __LINE__, #test, errno); return 1; } } while (0)

static volatile sig_atomic_t count;

static void received(int sig) {
    if (sig == SIGALRM) ++count;
}

int main(int argc, char **argv) {
    struct itimerval left;
    if (argc > 1) {
        CHECK(getitimer(ITIMER_REAL, &left) == 0 && timerisset(&left.it_value));
        CHECK(alarm(0) > 0);
        return 0;
    }
    struct sigaction sa = { .sa_handler = received };
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
    CHECK(syscall(SYS_alarm, 5) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(getitimer(ITIMER_REAL, &left) == 0 && !timerisset(&left.it_value));
        CHECK(alarm(5) == 0);
        execl(argv[0], argv[0], "exec", (char *)NULL);
        return 1;
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    struct itimerval invalid = { .it_value = { 0, 1000000 } };
    CHECK(setitimer(ITIMER_REAL, &invalid, NULL) == -1 && errno == EINVAL);
    CHECK(alarm(0) > 0);
    CHECK(getitimer(ITIMER_REAL, &left) == 0 && !timerisset(&left.it_value));

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    char buf[4];
    struct itimerval periodic = { .it_interval = { 0, 100000 }, .it_value = { 0, 100000 } };
    CHECK(setitimer(ITIMER_REAL, &periodic, NULL) == 0);
    for (int i = 0; i < 2; ++i) {
        CHECK(recv(fd, buf, sizeof(buf), 0) == -1 && errno == EINTR);
        CHECK(count >= i + 1);
    }
    struct itimerval disarm = {0};
    CHECK(setitimer(ITIMER_REAL, &disarm, &left) == 0 && left.it_interval.tv_usec == 100000);
    sig_atomic_t before = count;
    CHECK(usleep(150000) == 0 && count == before);
    CHECK(close(fd) == 0);
    puts("alarm test PASSED");
    return 0;
}
