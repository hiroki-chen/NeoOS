// Reads update the access time only if it predates the last modification or
// is a day old. Concurrent readers must not undo other metadata changes.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    printf("atime failed at line %d (%s), errno=%d\n", __LINE__, #expr, errno); \
    return 1; \
} } while (0)
#define DAY 86400

static struct timespec atime_of(int fd) {
    struct stat st;
    if (fstat(fd, &st)) abort();
    return st.st_atim;
}

static int set_times(int fd, time_t atime, time_t mtime) {
    struct timespec times[2] = {{atime, 7}, {mtime, 0}};
    return futimens(fd, times);
}

static int check_reads(int fd) {
    char c;
    time_t now = time(NULL);
    // Older than the modification time.
    CHECK(!set_times(fd, now - 100, now - 50));
    CHECK(atime_of(fd).tv_sec == now - 100);
    CHECK(pread(fd, &c, 1, 0) == 1);
    struct timespec first = atime_of(fd);
    CHECK(first.tv_sec >= now && first.tv_sec <= now + 5);
    usleep(20000);
    CHECK(pread(fd, &c, 1, 0) == 1);
    struct timespec second = atime_of(fd);
    CHECK(first.tv_sec == second.tv_sec && first.tv_nsec == second.tv_nsec);
    // Recent enough, including for a read at the end of the file.
    CHECK(!set_times(fd, now - 100, now - 200));
    CHECK(pread(fd, &c, 1, 0) == 1 && pread(fd, &c, 1, 100) == 0);
    CHECK(atime_of(fd).tv_sec == now - 100 && atime_of(fd).tv_nsec == 7);
    // A day old.
    CHECK(!set_times(fd, now - DAY - 10, now - 2 * DAY));
    CHECK(pread(fd, &c, 1, 0) == 1);
    CHECK(atime_of(fd).tv_sec >= now);
    // A write makes the next read count again.
    CHECK(!set_times(fd, now - 100, now - 200));
    CHECK(pwrite(fd, "b", 1, 0) == 1);
    CHECK(atime_of(fd).tv_sec == now - 100);
    CHECK(pread(fd, &c, 1, 0) == 1 && c == 'b');
    CHECK(atime_of(fd).tv_sec >= now);
    return 0;
}

static int check_races(int fd) {
    pid_t readers[4];
    for (int i = 0; i < 4; ++i) {
        readers[i] = fork();
        CHECK(readers[i] >= 0);
        for (char c; !readers[i];)
            if (pread(fd, &c, 1, 0) != 1) _exit(1);
    }
    time_t now = time(NULL);
    for (int i = 0; i < 2000; ++i) {
        struct stat st;
        mode_t mode = i % 2 ? 0600 : 0640;
        // Each round leaves the access time due for an update.
        CHECK(!set_times(fd, now - 100, now - 50) && !fchmod(fd, mode));
        CHECK(!fstat(fd, &st) && (st.st_mode & 0777) == mode);
        CHECK(st.st_mtim.tv_sec == now - 50);
        CHECK(st.st_atim.tv_sec == now - 100 || st.st_atim.tv_sec >= now);
    }
    for (int i = 0; i < 4; ++i) {
        int status;
        CHECK(!kill(readers[i], SIGKILL));
        CHECK(waitpid(readers[i], &status, 0) == readers[i]);
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    }
    char c;
    CHECK(pread(fd, &c, 1, 0) == 1 && atime_of(fd).tv_sec >= now);
    return 0;
}

int main(void) {
    char path[] = "/tmp/atime-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && write(fd, "a", 1) == 1);
    if (check_reads(fd) || check_races(fd)) return 1;
    CHECK(!unlink(path));
    if (check_reads(fd) || check_races(fd)) return 1;
    CHECK(!close(fd));
    puts("atime PASSED");
    return 0;
}
