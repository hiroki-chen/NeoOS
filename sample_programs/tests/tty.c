// Run in the foreground. Type a key only at the two prompts below.
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t resized;

static void winch(int signo) {
    (void)signo;
    resized++;
}

static long ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "TTY failed at %d (%s), errno=%d\n", __LINE__, #expr, errno); \
    goto restore; \
} } while (0)

int main(void) {
    struct termios saved, t;
    struct winsize size, changed;
    struct pollfd input = { .fd = 0, .events = POLLIN };
    char buf[16];
    int result = 1;
    if (tcgetattr(0, &saved) || ioctl(0, TIOCGWINSZ, &size)) return 1;
    changed = size;
    changed.ws_col++;
    CHECK(signal(SIGWINCH, winch) != SIG_ERR);
    CHECK(ioctl(0, TIOCSWINSZ, &changed) == 0);
    usleep(80000);
    CHECK(resized == 1);
    t = saved;
    t.c_lflag &= ~(ICANON | ECHO);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 0;
    CHECK(tcsetattr(0, TCSAFLUSH, &t) == 0);
    CHECK(read(0, buf, sizeof buf) == 0 && poll(&input, 1, 0) == 0);
    t.c_cc[VTIME] = 2;
    CHECK(tcsetattr(0, TCSANOW, &t) == 0);
    long start = ms();
    CHECK(read(0, buf, sizeof buf) == 0 && ms() - start >= 180);
    t.c_cc[VMIN] = 3;
    CHECK(tcsetattr(0, TCSANOW, &t) == 0);
    puts("Type x and pause");
    fflush(stdout);
    start = ms();
    CHECK(read(0, buf, sizeof buf) == 1 && buf[0] == 'x' && ms() - start >= 180);
    t.c_cc[VTIME] = 0;
    CHECK(tcsetattr(0, TCSANOW, &t) == 0);
    puts("Type xyz without Enter");
    fflush(stdout);
    CHECK(read(0, buf, sizeof buf) == 3 && buf[0] == 'x' && buf[1] == 'y' && buf[2] == 'z');
    result = 0;
restore:
    if (tcsetattr(0, TCSAFLUSH, &saved) || ioctl(0, TIOCSWINSZ, &size)) return 1;
    if (!result) puts("TTY test PASSED");
    return result;
}
