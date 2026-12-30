// Linux open-file write lifetime hints (F_GET_FILE_RW_HINT / F_SET_FILE_RW_HINT).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "write hint line %d (%s), errno %d\n", \
    __LINE__, #x, errno); return 1; } } while (0)
#define ERROR(call, e) CHECK((call) == -1 && errno == (e))

static uint64_t get_hint(int fd) {
    uint64_t value = UINT64_MAX;
    return fcntl(fd, F_GET_FILE_RW_HINT, &value) == 0 ? value : UINT64_MAX;
}

int main(void) {
    char path[] = "/tmp/hint-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && get_hint(fd) == 0);
    int alias = dup(fd), other = open(path, O_RDWR);
    CHECK(alias >= 0 && other >= 0);
    for (uint64_t h = 0; h <= 5; ++h) {
        CHECK(fcntl(fd, F_SET_FILE_RW_HINT, &h) == 0);
        CHECK(get_hint(alias) == h && get_hint(other) == 0);
    }
    uint64_t bad = 6;
    ERROR(fcntl(alias, F_SET_FILE_RW_HINT, &bad), EINVAL);
    bad = UINT64_C(1) << 32;
    ERROR(fcntl(fd, F_SET_FILE_RW_HINT, &bad), EINVAL);
    ERROR(fcntl(fd, F_SET_FILE_RW_HINT, (void *)0), EFAULT);
    ERROR(fcntl(fd, F_GET_FILE_RW_HINT, (void *)UINTPTR_MAX), EFAULT);
    CHECK(get_hint(fd) == 5);

    // Exercise an unaligned, initially untouched uint64_t spanning two pages.
    char *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED && fcntl(fd, F_GET_FILE_RW_HINT, p + 4093) == 0);
    uint64_t value;
    memcpy(&value, p + 4093, sizeof(value));
    CHECK(value == 5);
    value = 3;
    memcpy(p + 4093, &value, sizeof(value));
    CHECK(mprotect(p + 4096, 4096, PROT_READ) == 0);
    ERROR(fcntl(fd, F_GET_FILE_RW_HINT, p + 4093), EFAULT);
    CHECK(fcntl(alias, F_SET_FILE_RW_HINT, p + 4093) == 0 && get_hint(fd) == 3);
    CHECK(munmap(p, 8192) == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        uint64_t h = 2;
        if (get_hint(fd) != 3 || fcntl(fd, F_SET_FILE_RW_HINT, &h) < 0) _exit(1);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(close(fd) == 0 && get_hint(alias) == 2 && get_hint(other) == 0);
    ERROR(fcntl(fd, F_SET_FILE_RW_HINT, &value), EBADF);
    fd = open(path, O_RDWR);
    CHECK(fd >= 0 && get_hint(fd) == 0);
    value = 0;
    CHECK(fcntl(alias, F_SET_FILE_RW_HINT, &value) == 0 && get_hint(alias) == 0);
    CHECK(close(fd) == 0 && close(alias) == 0 && close(other) == 0);
    CHECK(unlink(path) == 0);
    puts("write hint test PASSED");
    return 0;
}
