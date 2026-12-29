// Interactive SIGINT regression test for the NeoOS console.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t count;
static volatile sig_atomic_t last_code;

static void on_interrupt(int sig, siginfo_t *info, void *context) {
    (void)context;
    if (sig == SIGINT && info->si_signo == SIGINT) {
        last_code = info->si_code;
        ++count;
    }
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "SIGINT test failed at line %d (%s), errno=%d\n", \
            __LINE__, #expr, errno); return 1; \
} } while (0)

int main(void) {
    struct sigaction sa = { .sa_sigaction = on_interrupt, .sa_flags = SA_SIGINFO };
    struct sigaction old;
    sigset_t mask;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    CHECK(tcgetpgrp(STDIN_FILENO) == getpgrp());
    CHECK(sigaction(SIGINT, &sa, NULL) == 0);
    CHECK(sigaction(SIGINT, NULL, &old) == 0 && old.sa_sigaction == on_interrupt);
    CHECK(sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
    CHECK(kill(getpid(), SIGINT) == 0 && kill(getpid(), SIGINT) == 0);
    CHECK(count == 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &mask, NULL) == 0);
    CHECK(count == 1 && last_code == SI_USER);
    CHECK(signal(SIGINT, SIG_IGN) != SIG_ERR);
    CHECK(kill(getpid(), SIGINT) == 0 && count == 1);
    CHECK(sigaction(SIGINT, &sa, NULL) == 0);
    puts("Press Ctrl+C to interrupt read");
    fflush(stdout);
    char byte;
    CHECK(read(STDIN_FILENO, &byte, 1) == -1 && errno == EINTR);
    CHECK(count == 2 && last_code == SI_KERNEL);
    puts("SIGINT test PASSED");
    return 0;
}
