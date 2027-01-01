// Linux capability ABI and the privilege transitions used by bubblewrap.
// No libcap headers are needed for the static musl build.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "capabilities line %d (%s), errno=%d\n", __LINE__, #x, errno); \
    _exit(1); \
} } while (0)
#define DENIED(x, err) CHECK((x) == -1 && errno == (err))
#define V1 0x19980330u
#define V2 0x20071026u
#define V3 0x20080522u
#define BIT(n) (1u << (n))
#define GET(h, d) syscall(SYS_capget, (h), (d))
#define SET(h, d) syscall(SYS_capset, (h), (d))
#define CONTROL(opt, a, b) prctl((opt), (long)(a), (long)(b), 0L, 0L)

struct header { uint32_t version; int pid; };
struct data { uint32_t effective, permitted, inheritable; };
static struct header self = {V3, 0};
static const char *program;

static void abi(void) {
    struct header h = {0, 0};
    struct data caps[2], check[2];
    CHECK(GET(&h, NULL) == 0 && h.version == V3);
    h.version = 0;
    DENIED(GET(&h, caps), EINVAL);
    CHECK(h.version == V3);
    h.version = 0;
    DENIED(SET(&h, caps), EINVAL);
    CHECK(h.version == V3);
    DENIED(GET(NULL, caps), EFAULT);
    DENIED(SET(&h, NULL), EFAULT);
    DENIED(GET(&h, (void *)1), EFAULT);
    h.pid = -1;
    DENIED(GET(&h, caps), EINVAL);
    DENIED(SET(&h, caps), EPERM);
    h.pid = 0x7fffffff;
    DENIED(GET(&h, caps), ESRCH);
    h.pid = syscall(SYS_gettid);
    CHECK(!GET(&h, caps) && !SET(&h, caps));
    h.version = V2;
    CHECK(!GET(&h, check) && !memcmp(caps, check, sizeof(caps)));
    h.version = V1;
    memset(check, 0xa5, sizeof(check));
    CHECK(!GET(&h, check) && !memcmp(caps, check, sizeof(*caps)));
    CHECK(check[1].effective == 0xa5a5a5a5u);
    char *mem = mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(mem != MAP_FAILED);
    CHECK(!GET(&self, mem + 4093) && !memcmp(caps, mem + 4093, sizeof(caps)));
    CHECK(!SET(&self, mem + 4093));
    CHECK(!munmap(mem + 4096, 4096));
    DENIED(GET(&self, mem + 4084), EFAULT);
    DENIED(SET(&self, mem + 4084), EFAULT);
    CHECK(!GET(&h, mem + 4084));
    CHECK(!munmap(mem, 4096));
    DENIED(CONTROL(PR_CAPBSET_READ, 64, 0), EINVAL);
    DENIED(CONTROL(PR_SET_NO_NEW_PRIVS, 0, 0), EINVAL);
    DENIED(CONTROL(PR_SET_NO_NEW_PRIVS, 1, 1), EINVAL);
    DENIED(CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1), EINVAL);
}

static void *worker(void *unused) {
    (void)unused;
    struct data empty[2] = {0}, caps[2];
    struct header leader = {V3, getpid()};
    CHECK(!SET(&self, empty));
    CHECK(!GET(&self, caps) && !memcmp(caps, empty, sizeof(caps)));
    CHECK(!GET(&leader, caps) && caps[0].effective);
    DENIED(SET(&leader, empty), EPERM);
    DENIED(SET(&self, caps), EPERM);
    // musl setuid broadcasts to peers. Exercise only this task here.
    DENIED(syscall(SYS_setuid, 1000), EPERM);
    CHECK(!CONTROL(PR_SET_NO_NEW_PRIVS, 1, 0));
    return NULL;
}

static void reap(pid_t pid) {
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
}

static void drop(void) {
    struct data caps[2], empty[2] = {0};
    CHECK(!GET(&self, caps));
    CHECK(!CONTROL(PR_SET_NO_NEW_PRIVS, 1, 0));
    CHECK(!SET(&self, empty));
    DENIED(SET(&self, caps), EPERM);
    DENIED(setuid(1000), EPERM);
    DENIED(setgid(1000), EPERM);
    DENIED(CONTROL(PR_CAPBSET_DROP, 0, 0), EPERM);
    DENIED(syscall(SYS_sethostname, "test", 4), EPERM);
    DENIED(syscall(SYS_syslog, 10, 0, 0), EPERM);
    DENIED(open("secret", O_RDONLY), EACCES);
    DENIED(chmod("secret", 0644), EPERM);
    DENIED(chown("secret", 0, 0), EPERM);
    int fd = open("/proc/self/status", O_RDONLY);
    char s[4096];
    ssize_t n = read(fd, s, sizeof(s)-1);
    CHECK(n > 0 && !close(fd));
    s[n] = 0;
    CHECK(strstr(s, "CapEff:\t0000000000000000") && strstr(s, "NoNewPrivs:\t1"));
    execl(program, program, "dropped", (char *)NULL);
    CHECK(0);
}

static void keep(void) {
    struct data one[2] = {{BIT(10), BIT(10), BIT(10)}}, caps[2];
    CHECK(!CONTROL(PR_SET_KEEPCAPS, 1, 0));
    CHECK(!setgid(1000) && !setuid(1000));
    CHECK(!GET(&self, caps) && !caps[0].effective && (caps[0].permitted & BIT(10)));
    CHECK(!SET(&self, one));
    CHECK(!CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 10));
    CHECK(CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 10) == 1);
    one[0].inheritable = 0;
    CHECK(!SET(&self, one));
    CHECK(!CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 10));
    DENIED(CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 10), EPERM);
    one[0].inheritable = BIT(10);
    CHECK(!SET(&self, one));
    CHECK(!CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 10));
    execl(program, program, "ambient", (char *)NULL);
    CHECK(0);
}

static void bound(void) {
    struct data caps[2];
    CHECK(!GET(&self, caps));
    CHECK(CONTROL(PR_CAPBSET_READ, 34, 0) == 1);
    CHECK(!CONTROL(PR_CAPBSET_DROP, 34, 0));
    CHECK(!CONTROL(PR_CAPBSET_READ, 34, 0));
    caps[1].inheritable |= BIT(2);
    DENIED(SET(&self, caps), EPERM);
    CHECK(!GET(&self, caps) && (caps[1].effective & BIT(2)));
    execl(program, program, "bounded", (char *)NULL);
    CHECK(0);
}

static void ordinary(void) {
    struct data caps[2], empty[2] = {0};
    CHECK(!setgid(1000) && !setuid(1000));
    CHECK(!GET(&self, caps) && !memcmp(caps, empty, sizeof(caps)));
    CHECK(!SET(&self, empty));
    caps[0].effective = BIT(7);
    DENIED(SET(&self, caps), EPERM);
    caps[0].permitted = BIT(7);
    DENIED(SET(&self, caps), EPERM);
    CHECK(!GET(&self, caps) && !memcmp(caps, empty, sizeof(caps)));
    DENIED(CONTROL(PR_SET_SECUREBITS, 1, 0), EPERM);
}

static void secure(void) {
    CHECK(!CONTROL(PR_SET_SECUREBITS, 3, 0)); // NOROOT and its lock
    CHECK(CONTROL(PR_GET_SECUREBITS, 0, 0) == 3);
    DENIED(CONTROL(PR_SET_SECUREBITS, 2, 0), EPERM);
    DENIED(CONTROL(PR_SET_SECUREBITS, 1, 0), EPERM);
}

int main(int argc, char **argv) {
    struct data caps[2], empty[2] = {0};
    if (argc > 1) {
        CHECK(!GET(&self, caps));
        if (!strcmp(argv[1], "dropped")) {
            CHECK(CONTROL(PR_GET_NO_NEW_PRIVS, 0, 0) == 1);
            CHECK(!memcmp(caps, empty, sizeof(caps)));
            DENIED(setuid(1000), EPERM);
        } else if (!strcmp(argv[1], "ambient")) {
            CHECK(!CONTROL(PR_GET_KEEPCAPS, 0, 0));
            CHECK(caps[0].effective == BIT(10) && caps[0].permitted == BIT(10));
            CHECK(!CONTROL(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0));
        } else {
            CHECK(!strcmp(argv[1], "bounded") && !(caps[1].permitted & BIT(2)));
            CHECK(!CONTROL(PR_CAPBSET_READ, 34, 0));
        }
        return 0;
    }
    abi();
    if (geteuid()) {
        puts("capabilities ABI test PASSED");
        return 0;
    }
    program = realpath(argv[0], NULL);
    CHECK(program != NULL);
    char dir[] = "/tmp/caps-XXXXXX";
    CHECK(mkdtemp(dir) && !chdir(dir));
    CHECK(!close(open("secret", O_CREAT|O_WRONLY, 0600)));
    CHECK(!chown("secret", 1000, 1000));
    pthread_t peer;
    CHECK(!pthread_create(&peer, NULL, worker, NULL));
    CHECK(!pthread_join(peer, NULL));
    CHECK(!CONTROL(PR_GET_NO_NEW_PRIVS, 0, 0));
    void (*cases[])(void) = {drop, keep, bound, ordinary, secure};
    for (unsigned i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) { cases[i](); _exit(0); }
        reap(child);
    }
    CHECK(!unlink("secret") && !chdir("/") && !rmdir(dir));
    puts("capabilities test PASSED");
    return 0;
}
