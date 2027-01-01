#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "dynamic test failed at line %d (%s), errno=%d\n", \
            __LINE__, #expr, errno); return 1; \
} } while (0)

extern const Elf64_Ehdr __ehdr_start;
extern const char _start[];
extern int neoos_next(void);

// Put the table past page one and refer to a relative interpreter in /tmp.
// Each failed exec must return to the same program with working TLS.
static int rejected_images(void) {
    CHECK(chdir("/tmp") == 0);
    char app[] = "app-XXXXXX", loader[] = "ld-XXXXXX";
    int fd = mkstemp(app), ld = mkstemp(loader);
    CHECK(fd >= 0 && ld >= 0 && fchmod(fd, 0700) == 0);
    CHECK(close(ld) == 0);

    Elf64_Ehdr elf = __ehdr_start;
    elf.e_phoff = 4096;
    elf.e_phnum = 3;
    elf.e_entry = 0;
    Elf64_Phdr ph[] = {
        {.p_type = PT_INTERP, .p_offset = 8192, .p_filesz = sizeof(loader)},
        {.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = 4096,
         .p_filesz = sizeof(ph[0]) * 3, .p_memsz = 4096, .p_align = 4096},
        {.p_type = PT_NULL},
    };
    CHECK(write(fd, &elf, sizeof(elf)) == sizeof(elf));
    CHECK(pwrite(fd, ph, sizeof(ph), elf.e_phoff) == sizeof(ph));
    CHECK(pwrite(fd, loader, sizeof(loader), 8192) == sizeof(loader));
    char *args[] = {app, NULL};
    CHECK(execv(app, args) == -1 && errno == EACCES);
    CHECK(chmod(loader, 0700) == 0);
    CHECK(execv(app, args) == -1 && errno == ELIBBAD);
    CHECK(unlink(loader) == 0);
    CHECK(execv(app, args) == -1 && errno == ENOENT);

    ph[2] = ph[0];
    CHECK(pwrite(fd, ph, sizeof(ph), elf.e_phoff) == sizeof(ph));
    CHECK(execv(app, args) == -1 && errno == EINVAL);
    ph[2].p_type = PT_NULL;
    ph[0].p_filesz--; // Missing trailing NUL.
    CHECK(pwrite(fd, ph, sizeof(ph), elf.e_phoff) == sizeof(ph));
    CHECK(execv(app, args) == -1 && errno == ENOEXEC);
    ph[0].p_filesz = sizeof(loader);
    ph[0].p_offset = UINT64_MAX;
    CHECK(pwrite(fd, ph, sizeof(ph), elf.e_phoff) == sizeof(ph));
    CHECK(execv(app, args) == -1 && errno == ENOEXEC);
    CHECK(close(fd) == 0 && unlink(app) == 0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--via-loader")) {
        // With an explicit loader the kernel's auxv describes musl itself.
        CHECK(__ehdr_start.e_type == ET_EXEC && neoos_next() == 42);
        return 0;
    }
    const Elf64_Ehdr *ld = (void *)getauxval(AT_BASE);
    CHECK(ld && !memcmp(ld->e_ident, ELFMAG, SELFMAG) && ld->e_type == ET_DYN);
    CHECK(getauxval(AT_ENTRY) == (unsigned long)_start);
    CHECK(getauxval(AT_PHDR) == (unsigned long)&__ehdr_start + __ehdr_start.e_phoff);
    CHECK(getauxval(AT_PHENT) == sizeof(Elf64_Phdr));
    CHECK(getauxval(AT_PHNUM) == __ehdr_start.e_phnum);
    CHECK(neoos_next() == 42);

    if (argc == 2) {
        CHECK(__ehdr_start.e_type == ET_EXEC);
        const char *filename = (void *)getauxval(AT_EXECFN);
        CHECK(!strcmp(argv[0], "alias"));
        CHECK(filename && !strcmp(filename, argv[1]));
        CHECK(getenv("DYNAMIC_CHILD") && !strcmp(getenv("DYNAMIC_CHILD"), "yes"));
        return 0;
    }
    CHECK(__ehdr_start.e_type == ET_DYN);
    // zlib is in the Alpine image and is not a startup dependency.
    void *lib = dlopen("libz.so.1", RTLD_NOW);
    CHECK(lib);
    const char *(*version)(void) = dlsym(lib, "zlibVersion");
    CHECK(version && version()[0] == '1');
    CHECK(dlclose(lib) == 0);

    CHECK(rejected_images() == 0);
    CHECK(neoos_next() == 43);
    char *args[] = {"alias", "/bin/dynamic_exec", NULL};
    char *env[] = {"DYNAMIC_CHILD=yes", NULL};
    pid_t child;
    int status;
    CHECK(posix_spawn(&child, args[1], NULL, NULL, args, env) == 0);
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    // musl must be able to map a non-PIE executable at its link address.
    char *direct[] = {"/lib/ld-musl-x86_64.so.1", args[1], "--via-loader", NULL};
    CHECK(posix_spawn(&child, direct[0], NULL, NULL, direct, env) == 0);
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    puts("dynamic test PASSED");
    return 0;
}
