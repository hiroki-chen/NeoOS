// Whole-file locks belong to the open file description, including across fork.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "flock line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))

static int records(void) {
    char path[] = "record-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    int other = open(path, O_RDONLY);
    CHECK(other >= 0 && !unlink(path));
    struct flock lock = {.l_type = F_WRLCK, .l_start = 10, .l_len = 20};
    ERROR(fcntl(other, F_SETLK, &lock), EBADF);
    CHECK(!fcntl(fd, F_SETLK, &lock));
    CHECK(!fcntl(fd, F_GETLK, &lock) && lock.l_type == F_UNLCK);
    // Unlock [15,20), splitting the original lock into two ranges.
    lock = (struct flock){.l_type = F_UNLCK, .l_start = 20, .l_len = -5};
    CHECK(!fcntl(fd, F_SETLK, &lock));
    int ready[2], status;
    CHECK(!pipe(ready));
    pid_t parent = getpid(), child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(ready[0]);
        // The inherited description can take a separate whole-file lock.
        if (flock(fd, LOCK_EX | LOCK_NB)) _exit(1);
        struct flock query = {.l_type = F_RDLCK, .l_start = 11, .l_len = 1};
        if (fcntl(fd, F_GETLK, &query) || query.l_type != F_WRLCK ||
            query.l_pid != parent || query.l_start != 10 || query.l_len != 5) _exit(2);
        query = (struct flock){.l_type = F_WRLCK, .l_start = 15, .l_len = 5};
        if (fcntl(fd, F_SETLK, &query)) _exit(3);
        query.l_len = 0;
        if (fcntl(fd, F_SETLK, &query) != -1 || errno != EAGAIN) _exit(4);
        if (write(ready[1], "r", 1) != 1 || fcntl(fd, F_SETLKW, &query)) _exit(5);
        _exit(0);
    }
    close(ready[1]);
    char c;
    CHECK(read(ready[0], &c, 1) == 1);
    close(ready[0]);
    usleep(30000);
    CHECK(waitpid(child, &status, WNOHANG) == 0);
    // Closing another open releases all of the parent's POSIX locks.
    CHECK(!close(other));
    CHECK(waitpid(child, &status, 0) == child && !status);
    lock = (struct flock){.l_type = F_WRLCK};
    CHECK(!fcntl(fd, F_GETLK, &lock) && lock.l_type == F_UNLCK);
    CHECK(!close(fd));
    return 0;
}

int main(void) {
    char path[] = "flock-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    int alias = dup(fd);
    CHECK(alias >= 0 && !flock(fd, LOCK_EX | LOCK_NB));
    CHECK(!flock(alias, LOCK_EX | LOCK_NB));
    CHECK(!close(fd));
    ERROR(flock(fd, LOCK_UN), EBADF);
    ERROR(flock(alias, LOCK_EX | LOCK_SH), EINVAL);
    int other = open(path, O_RDONLY);
    CHECK(other >= 0 && !unlink(path));
    ERROR(flock(other, LOCK_SH | LOCK_NB), EWOULDBLOCK);
    CHECK(!flock(alias, LOCK_SH) && !flock(other, LOCK_SH | LOCK_NB));
    ERROR(flock(other, LOCK_EX | LOCK_NB), EWOULDBLOCK);
    // The failed upgrade released the previous shared lock.
    CHECK(!flock(alias, LOCK_EX | LOCK_NB));
    int ready[2], status;
    CHECK(!pipe(ready));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(ready[0]);
        if (flock(alias, LOCK_EX | LOCK_NB) || close(alias)) _exit(1);
        if (flock(other, LOCK_EX | LOCK_NB) != -1 || errno != EWOULDBLOCK) _exit(2);
        if (write(ready[1], "x", 1) != 1 || flock(other, LOCK_EX)) _exit(3);
        _exit(0);
    }
    close(ready[1]);
    char c;
    CHECK(read(ready[0], &c, 1) == 1);
    close(ready[0]);
    usleep(30000);
    CHECK(waitpid(child, &status, WNOHANG) == 0);
    CHECK(!close(alias)); // Last close releases the lock and unblocks the child.
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(!flock(other, LOCK_UN) && !flock(other, LOCK_UN | LOCK_NB));
    CHECK(!close(other));
    CHECK(!records());
    puts("flock test PASSED");
    return 0;
}
